//! WebRTC entry (decision W35): browsers deliver to the node over a WebRTC data channel instead
//! of HTTPS, so they need no CA certificate and no signalling server.
//!
//! - The node listens ICE-lite on one UDP port with a long-lived self-signed DTLS certificate.
//! - It publishes a wallet-signed endpoint statement (IP, port, DTLS fingerprint, expiry).
//! - The browser builds the node's SDP answer locally from that statement
//!   (`si_proto::webrtc::answer_sdp`), using one random `ufrag` as ICE username fragment and
//!   password on both sides. The node learns the `ufrag` from the first STUN binding request.
//! - The browser checks the DTLS fingerprint during the handshake, which ties the connection to
//!   the signed statement. The node does not check the browser's certificate (the requests carry
//!   their own authentication, as on `/post`).
//! - Every data channel the browser opens is one virtual connection carrying the same HTTP bytes
//!   as TCP :80, handed to `server::handle_webrtc`. So `/post`, SSE listens, voice and the exit behave
//!   as over TCP for those operations. The direct-peer address command requires TCP or TLS.
use crate::limits::ConnSlot;
use crate::server::{handle_webrtc, NodeCtx};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use si_proto::webrtc as w;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use str0m::channel::ChannelId;
use str0m::config::{CryptoProvider, DtlsCert};
use str0m::net::{DatagramRecv, Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, IceCreds, Input, Output, Rtc, RtcConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tracing::{debug, warn};

#[derive(Debug, Clone)]
pub struct WebRtcOpts {
    /// Address in the SDP and the endpoint statement (IPv4). Packets are fed to str0m as if
    /// addressed to it, so a node behind 1:1 NAT works with a private bind address.
    pub public: SocketAddr,
    pub max_sessions: usize,
    pub max_sessions_per_ip: usize,
    /// New sessions per IP per minute (token bucket, burst = this value).
    pub new_sessions_per_ip_per_min: u32,
    pub max_channels_per_session: usize,
    /// A session must finish ICE + DTLS within this time.
    pub handshake_timeout: Duration,
    /// A session with no datagram for this long is dropped.
    pub idle_timeout: Duration,
    /// Bytes from the browser waiting for a slow handler, per channel; more closes the channel.
    pub max_inbound_backlog: usize,
}

impl WebRtcOpts {
    pub fn new(public: SocketAddr) -> Self {
        Self {
            public,
            max_sessions: 1024,
            max_sessions_per_ip: 8,
            new_sessions_per_ip_per_min: 30,
            max_channels_per_session: 32,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            max_inbound_backlog: 1024 * 1024,
        }
    }
}

/// The node's DTLS identity for WebRTC.
pub struct Endpoint {
    provider: Arc<CryptoProvider>,
    cert: DtlsCert,
    fingerprint: String,
}

fn io_err(e: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

impl Endpoint {
    fn from_cert(provider: Arc<CryptoProvider>, cert: DtlsCert) -> std::io::Result<Self> {
        let mut probe = RtcConfig::new()
            .set_crypto_provider(provider.clone())
            .set_dtls_cert(cert.clone())
            .build(Instant::now());
        let fingerprint = probe.direct_api().local_dtls_fingerprint().to_string();
        if !w::valid_fingerprint(&fingerprint) {
            return Err(io_err(format!("unexpected fingerprint form {fingerprint}")));
        }
        Ok(Self {
            provider,
            cert,
            fingerprint,
        })
    }

    /// New certificate kept in memory only (tests).
    pub fn ephemeral() -> std::io::Result<Self> {
        let provider = Arc::new(str0m::crypto::from_feature_flags());
        let cert = provider
            .dtls_provider
            .generate_certificate()
            .ok_or_else(|| io_err("dtls certificate"))?;
        Self::from_cert(provider, cert)
    }

    /// Load the certificate from `path`, or create it there on first start (mode 0600). It
    /// must survive restarts: the fingerprint is part of the signed endpoint statement.
    pub fn load_or_create(path: &Path) -> std::io::Result<Self> {
        let provider = Arc::new(str0m::crypto::from_feature_flags());
        if let Ok(text) = std::fs::read_to_string(path) {
            let v: serde_json::Value = serde_json::from_str(&text).map_err(io_err)?;
            let field = |k: &str| -> std::io::Result<Vec<u8>> {
                B64.decode(v[k].as_str().unwrap_or_default())
                    .map_err(io_err)
            };
            let cert = DtlsCert {
                certificate: field("certificate")?,
                private_key: field("privateKey")?,
            };
            return Self::from_cert(provider, cert);
        }
        let ep = Self::ephemeral()?;
        let body = serde_json::json!({
            "certificate": B64.encode(&ep.cert.certificate),
            "privateKey": B64.encode(&ep.cert.private_key),
        })
        .to_string();
        write_private(path, body.as_bytes())?;
        Ok(ep)
    }

    /// `sha-256 AB:CD:…`
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

fn placeholder_fingerprint() -> str0m::config::Fingerprint {
    format!("sha-256 {}", ["00"; 32].join(":"))
        .parse()
        .expect("fingerprint literal")
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Signed endpoint statement as JSON, valid for `valid` from now.
pub fn statement(
    ctx: &NodeCtx,
    ep: &Endpoint,
    public: SocketAddr,
    valid: Duration,
) -> Result<String, String> {
    let IpAddr::V4(ip) = public.ip() else {
        return Err("WebRTC endpoint must be IPv4".into());
    };
    let expires = now_secs() + valid.as_secs() as i64;
    let ip = ip.to_string();
    let sig = ctx
        .notices
        .sign_webrtc_endpoint(&ctx.key_id, &ip, public.port(), &ep.fingerprint, expires)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "v": 1,
        "keyId": ctx.key_id.to_ascii_uppercase(),
        "wallet": ctx.wallet.address().to_ascii_lowercase(),
        "ip": ip,
        "port": public.port(),
        "fingerprint": ep.fingerprint,
        "expires": expires,
        "signature": sig,
    })
    .to_string())
}

/// What a browser must check before dialling: signature by the claimed wallet, valid fields,
/// not expired. Returns the wallet. (The wallet still has to match the node table.)
pub fn verify_statement(json: &str) -> Result<String, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    let port = v["port"].as_u64().unwrap_or(0);
    let expires = v["expires"].as_i64().unwrap_or(0);
    if v["v"] != 1
        || port == 0
        || port > u16::MAX as u64
        || !w::valid_fingerprint(&s("fingerprint"))
        || s("ip").parse::<std::net::Ipv4Addr>().is_err()
        || expires <= now_secs()
    {
        return Err("statement fields".into());
    }
    let text = w::endpoint_text(
        &s("keyId"),
        &s("wallet"),
        &s("ip"),
        port as u16,
        &s("fingerprint"),
        expires,
    );
    let signer =
        si_crypto::eth::recover_message(&text, &s("signature")).map_err(|e| e.to_string())?;
    if !signer.eq_ignore_ascii_case(&s("wallet")) {
        return Err("statement signer".into());
    }
    Ok(signer)
}

enum ToLoop {
    Data {
        peer: SocketAddr,
        cid: ChannelId,
        bytes: Vec<u8>,
        permit: OwnedSemaphorePermit,
    },
    Close {
        peer: SocketAddr,
        cid: ChannelId,
    },
}

struct Chan {
    /// Browser → handler.
    inbound: mpsc::Sender<Vec<u8>>,
    backlog: VecDeque<Vec<u8>>,
    backlog_bytes: usize,
    /// Handler → browser, waiting for SCTP buffer space. The permit limits the reader pump.
    outbound: VecDeque<(Vec<u8>, OwnedSemaphorePermit)>,
    /// The handler finished; close the channel once `outbound` is sent.
    closing: bool,
    _slot: ConnSlot,
}

struct Session {
    rtc: Rtc,
    ip: IpAddr,
    created: Instant,
    last_rx: Instant,
    next_timeout: Instant,
    chans: HashMap<ChannelId, Chan>,
    dead: bool,
}

struct Server {
    sock: Arc<UdpSocket>,
    ctx: Arc<NodeCtx>,
    ep: Arc<Endpoint>,
    opts: WebRtcOpts,
    tx: mpsc::Sender<ToLoop>,
    sessions: HashMap<SocketAddr, Session>,
    buckets: HashMap<IpAddr, (f64, Instant)>,
}

/// Handler → browser chunks in flight per channel (× MAX_MESSAGE bytes).
const OUT_PERMITS: usize = 64;
const INBOUND_QUEUE: usize = 64;
const PIPE_BYTES: usize = 64 * 1024;

pub async fn serve_webrtc(
    sock: UdpSocket,
    ctx: Arc<NodeCtx>,
    ep: Arc<Endpoint>,
    opts: WebRtcOpts,
) -> std::io::Result<()> {
    let (tx, mut rx) = mpsc::channel::<ToLoop>(4096);
    let mut srv = Server {
        sock: Arc::new(sock),
        ctx,
        ep,
        opts,
        tx,
        sessions: HashMap::new(),
        buckets: HashMap::new(),
    };
    let mut buf = vec![0u8; 2048];
    let mut last_sweep = Instant::now();
    loop {
        let now = Instant::now();
        let wake = srv
            .sessions
            .values()
            .map(|s| s.next_timeout)
            .min()
            .unwrap_or(now + Duration::from_secs(1))
            .min(now + Duration::from_secs(1))
            .max(now);
        tokio::select! {
            r = srv.sock.recv_from(&mut buf) => {
                match r {
                    Ok((n, src)) => srv.on_datagram(src, &buf[..n]),
                    // ICMP port unreachable surfaces here on some systems; not fatal.
                    Err(e) => debug!(?e, "webrtc recv"),
                }
            }
            Some(m) = rx.recv() => srv.on_loop(m),
            _ = tokio::time::sleep_until(wake.into()) => {}
        }
        let now = Instant::now();
        let due: Vec<SocketAddr> = srv
            .sessions
            .iter()
            .filter(|(_, s)| s.next_timeout <= now)
            .map(|(a, _)| *a)
            .collect();
        for peer in due {
            if let Some(s) = srv.sessions.get_mut(&peer) {
                if s.rtc.handle_input(Input::Timeout(now)).is_err() {
                    s.dead = true;
                }
            }
            srv.drive(peer);
        }
        if now.duration_since(last_sweep) >= Duration::from_secs(1) {
            last_sweep = now;
            srv.sweep(now);
        }
    }
}

impl Server {
    fn on_datagram(&mut self, src: SocketAddr, bytes: &[u8]) {
        let now = Instant::now();
        if !self.sessions.contains_key(&src) && !self.try_open(src, bytes, now) {
            return;
        }
        let Ok(contents) = DatagramRecv::try_from(bytes) else {
            return;
        };
        let input = Input::Receive(
            now,
            Receive {
                proto: Protocol::Udp,
                source: src,
                destination: self.opts.public,
                contents,
            },
        );
        let Some(s) = self.sessions.get_mut(&src) else {
            return;
        };
        s.last_rx = now;
        if s.rtc.accepts(&input) && s.rtc.handle_input(input).is_err() {
            s.dead = true;
        }
        self.drive(src);
    }

    /// First datagram from an address: only a STUN binding request with a valid `ufrag` opens a
    /// session, within the per-IP and global limits. Anything else is dropped silently.
    fn try_open(&mut self, src: SocketAddr, bytes: &[u8], now: Instant) -> bool {
        let Some(user) = w::stun_binding_username(bytes) else {
            return false;
        };
        let Some((local, remote)) = user.split_once(':') else {
            return false;
        };
        if !w::valid_ufrag(local) || local != remote {
            return false;
        }
        // Normalize the per-IP session/bucket key only. Keep `src` as the kernel SocketAddr so
        // dual-stack AF_INET6 UDP can still sendto the mapped peer (RNV-15).
        let ip = src.ip().to_canonical();
        if self.sessions.len() >= self.opts.max_sessions
            || self.sessions.values().filter(|s| s.ip == ip).count()
                >= self.opts.max_sessions_per_ip
            || !self.bucket_take(ip, now)
        {
            return false;
        }
        let creds = IceCreds {
            ufrag: local.to_string(),
            pass: local.to_string(),
        };
        let mut rtc = RtcConfig::new()
            .set_crypto_provider(self.ep.provider.clone())
            .set_dtls_cert(self.ep.cert.clone())
            .set_ice_lite(true)
            .set_fingerprint_verification(false)
            .set_local_ice_credentials(creds.clone())
            .build(now);
        let Ok(cand) = Candidate::host(self.opts.public, "udp") else {
            return false;
        };
        rtc.add_local_candidate(cand);
        let mut api = rtc.direct_api();
        api.set_remote_ice_credentials(creds);
        // str0m wants some remote fingerprint even with verification off; the browser's is
        // unknown here and not needed (see the module notes).
        api.set_remote_fingerprint(placeholder_fingerprint());
        api.set_ice_controlling(false);
        if api.start_dtls(false).is_err() {
            return false;
        }
        api.start_sctp(false);
        self.sessions.insert(
            src,
            Session {
                rtc,
                ip,
                created: now,
                last_rx: now,
                next_timeout: now,
                chans: HashMap::new(),
                dead: false,
            },
        );
        true
    }

    fn bucket_take(&mut self, ip: IpAddr, now: Instant) -> bool {
        let cap = self.opts.new_sessions_per_ip_per_min as f64;
        let (tokens, at) = self.buckets.entry(ip).or_insert((cap, now));
        let refill = now.duration_since(*at).as_secs_f64() * cap / 60.0;
        *tokens = (*tokens + refill).min(cap);
        *at = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn on_loop(&mut self, m: ToLoop) {
        let peer = match m {
            ToLoop::Data {
                peer,
                cid,
                bytes,
                permit,
            } => {
                if let Some(c) = self
                    .sessions
                    .get_mut(&peer)
                    .and_then(|s| s.chans.get_mut(&cid))
                {
                    c.outbound.push_back((bytes, permit));
                }
                peer
            }
            ToLoop::Close { peer, cid } => {
                if let Some(c) = self
                    .sessions
                    .get_mut(&peer)
                    .and_then(|s| s.chans.get_mut(&cid))
                {
                    c.closing = true;
                }
                peer
            }
        };
        self.drive(peer);
    }

    /// Poll str0m until it wants a timeout; handle events; move queued bytes both ways.
    fn drive(&mut self, peer: SocketAddr) {
        let Some(s) = self.sessions.get_mut(&peer) else {
            return;
        };
        let mut opened: Vec<ChannelId> = Vec::new();
        loop {
            // str0m only turns channel writes into SCTP packets on input; a timeout tick "now"
            // sends them at once instead of at the next scheduled timeout (up to ~200 ms).
            if Self::flush(s) && s.rtc.handle_input(Input::Timeout(Instant::now())).is_err() {
                s.dead = true;
            }
            match s.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    s.next_timeout = t;
                    break;
                }
                Ok(Output::Transmit(t)) => {
                    // UDP is lossy anyway: a full socket buffer drops the datagram.
                    let _ = self.sock.try_send_to(&t.contents, t.destination);
                }
                Ok(Output::Event(e)) => match e {
                    Event::ChannelOpen(cid, _) => opened.push(cid),
                    Event::ChannelData(d) => {
                        if let Some(c) = s.chans.get_mut(&d.id) {
                            c.backlog_bytes += d.data.len();
                            c.backlog.push_back(d.data);
                            if c.backlog_bytes > self.opts.max_inbound_backlog {
                                warn!("webrtc channel backlog over limit; closing");
                                s.chans.remove(&d.id);
                                s.rtc.direct_api().close_data_channel(d.id);
                            }
                        }
                    }
                    Event::ChannelClose(cid) => {
                        s.chans.remove(&cid);
                    }
                    Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                        s.dead = true;
                    }
                    _ => {}
                },
                Err(e) => {
                    debug!(?e, "webrtc session error");
                    s.dead = true;
                    break;
                }
            }
        }
        if !opened.is_empty() {
            for cid in opened {
                self.open_channel(peer, cid);
            }
            // Send the DCEP ACK now (the browser waits for it before sending), then move any
            // bytes the new channels already have.
            if let Some(s) = self.sessions.get_mut(&peer) {
                if s.rtc.handle_input(Input::Timeout(Instant::now())).is_err() {
                    s.dead = true;
                }
            }
            self.drive(peer);
        }
    }

    /// Move queued bytes both ways. True when something was written to str0m or closed.
    fn flush(s: &mut Session) -> bool {
        let mut progressed = false;
        let mut done: Vec<ChannelId> = Vec::new();
        for (cid, c) in s.chans.iter_mut() {
            while let Some(front) = c.backlog.front() {
                let len = front.len();
                match c.inbound.try_reserve() {
                    Ok(permit) => {
                        let bytes = c.backlog.pop_front().expect("front");
                        c.backlog_bytes -= len;
                        permit.send(bytes);
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => break,
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        c.backlog.clear();
                        c.backlog_bytes = 0;
                        break;
                    }
                }
            }
            let Some(mut ch) = s.rtc.channel(*cid) else {
                continue;
            };
            while let Some((bytes, _)) = c.outbound.front() {
                match ch.write(true, bytes) {
                    Ok(true) => {
                        c.outbound.pop_front();
                        progressed = true;
                    }
                    Ok(false) => break,
                    Err(_) => {
                        c.outbound.clear();
                        c.closing = true;
                        break;
                    }
                }
            }
            if c.closing && c.outbound.is_empty() {
                done.push(*cid);
            }
        }
        for cid in done {
            s.chans.remove(&cid);
            s.rtc.direct_api().close_data_channel(cid);
            progressed = true;
        }
        progressed
    }

    /// Address given to `handle_webrtc`: canonical session IP, kernel UDP port unchanged.
    /// `sessions` / `ToLoop::{Data,Close}` keep the original kernel `SocketAddr`.
    fn webrtc_handler_peer(session_ip: IpAddr, kernel: SocketAddr) -> SocketAddr {
        SocketAddr::new(session_ip, kernel.port())
    }

    fn open_channel(&mut self, peer: SocketAddr, cid: ChannelId) {
        self.open_channel_with(peer, cid, |conn, handler_peer, ctx| {
            tokio::spawn(async move { handle_webrtc(conn, handler_peer, ctx).await });
        });
    }

    fn open_channel_with(
        &mut self,
        peer: SocketAddr,
        cid: ChannelId,
        spawn_handler: impl FnOnce(crate::server::Conn, SocketAddr, Arc<NodeCtx>),
    ) {
        let Some(s) = self.sessions.get_mut(&peer) else {
            return;
        };
        let slot = if s.chans.len() < self.opts.max_channels_per_session {
            self.ctx
                .ip_limiter
                .admit(s.ip, self.ctx.routes.is_node_ip(s.ip))
        } else {
            None
        };
        let Some(slot) = slot else {
            s.rtc.direct_api().close_data_channel(cid);
            return;
        };
        if let Some(mut ch) = s.rtc.channel(cid) {
            ch.set_buffered_amount_low_threshold(w::MAX_MESSAGE * 4);
        }
        let (conn, pipe) = tokio::io::duplex(PIPE_BYTES);
        let (mut pipe_rd, mut pipe_wr) = tokio::io::split(pipe);
        let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(INBOUND_QUEUE);
        s.chans.insert(
            cid,
            Chan {
                inbound: in_tx,
                backlog: VecDeque::new(),
                backlog_bytes: 0,
                outbound: VecDeque::new(),
                closing: false,
                _slot: slot,
            },
        );
        let handler_peer = Self::webrtc_handler_peer(s.ip, peer);
        let ctx = self.ctx.clone();
        spawn_handler(Box::new(conn), handler_peer, ctx);
        // Browser → handler.
        tokio::spawn(async move {
            while let Some(bytes) = in_rx.recv().await {
                if pipe_wr.write_all(&bytes).await.is_err() {
                    return;
                }
            }
            let _ = pipe_wr.shutdown().await;
        });
        // Handler → browser, at most OUT_PERMITS chunks ahead of SCTP.
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let permits = Arc::new(Semaphore::new(OUT_PERMITS));
            let mut chunk = vec![0u8; w::MAX_MESSAGE];
            loop {
                let Ok(permit) = permits.clone().acquire_owned().await else {
                    break;
                };
                match pipe_rd.read(&mut chunk).await {
                    Ok(n) if n > 0 => {
                        let m = ToLoop::Data {
                            peer,
                            cid,
                            bytes: chunk[..n].to_vec(),
                            permit,
                        };
                        if tx.send(m).await.is_err() {
                            return;
                        }
                    }
                    _ => break,
                }
            }
            let _ = tx.send(ToLoop::Close { peer, cid }).await;
        });
    }

    fn sweep(&mut self, now: Instant) {
        let o = &self.opts;
        self.sessions.retain(|_, s| {
            let keep = !s.dead
                && s.rtc.is_alive()
                && (s.rtc.is_connected() || now.duration_since(s.created) < o.handshake_timeout)
                && now.duration_since(s.last_rx) < o.idle_timeout;
            if !keep {
                s.rtc.disconnect();
            }
            keep
        });
        let cap = o.new_sessions_per_ip_per_min as f64;
        self.buckets
            .retain(|_, (t, at)| *t + now.duration_since(*at).as_secs_f64() * cap / 60.0 < cap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::RouteTable;
    use crate::server::NodeCtx;
    use crate::store::MemoryStore;
    use si_core::{NodeNotices, RouteDecryptor, WalletSigner};
    use std::time::Duration;

    struct UnusedDeps;
    impl RouteDecryptor for UnusedDeps {
        fn decrypt(&self, _: &str) -> si_crypto::Result<Vec<u8>> {
            unreachable!()
        }
    }
    impl WalletSigner for UnusedDeps {
        fn address(&self) -> String {
            "0x0000000000000000000000000000000000000001".into()
        }
        fn sign_message(&self, _: &str) -> si_crypto::Result<String> {
            unreachable!()
        }
    }
    impl NodeNotices for UnusedDeps {
        fn sign_validator_heartbeat(&self, _: u64, _: &str) -> si_crypto::Result<String> {
            unreachable!()
        }
        fn sign_epoch(&self, _: u64) -> si_crypto::Result<String> {
            unreachable!()
        }
        fn sign_offline_chat(&self, _: &str, _: &str, _: u64) -> si_crypto::Result<String> {
            unreachable!()
        }
        fn sign_native_wakeable(&self, _: &str, _: u64) -> si_crypto::Result<String> {
            unreachable!()
        }
        fn sign_voice_call_push(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: i64,
            _: i64,
        ) -> si_crypto::Result<String> {
            unreachable!()
        }
        fn sign_webrtc_endpoint(
            &self,
            _: &str,
            _: &str,
            _: u16,
            _: &str,
            _: i64,
        ) -> si_crypto::Result<String> {
            unreachable!()
        }
        fn sign_acme_dns01(&self, _: &str, _: &str, _: &str, _: i64) -> si_crypto::Result<String> {
            unreachable!()
        }
    }

    fn stun_binding(username: &str) -> Vec<u8> {
        let user = username.as_bytes();
        let mut attr = vec![0x00, 0x06];
        attr.extend_from_slice(&(user.len() as u16).to_be_bytes());
        attr.extend_from_slice(user);
        while attr.len() % 4 != 0 {
            attr.push(0);
        }
        let mut p = vec![0x00, 0x01];
        p.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        p.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        p.extend_from_slice(&[7u8; 12]);
        p.extend_from_slice(&attr);
        p
    }

    #[tokio::test]
    async fn try_open_shares_session_cap_and_bucket_across_v4_and_mapped() {
        let deps: Arc<UnusedDeps> = Arc::new(UnusedDeps);
        let routes = Arc::new(RouteTable::new("own", Duration::from_secs(60)));
        let ctx = Arc::new(NodeCtx::new(
            "own".into(),
            deps.clone(),
            deps.clone(),
            deps,
            routes,
            Arc::new(MemoryStore::default()),
        ));
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let public = sock.local_addr().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let mut opts = WebRtcOpts::new(public);
        opts.max_sessions_per_ip = 2;
        opts.new_sessions_per_ip_per_min = 100;
        let mut srv = Server {
            sock,
            ctx,
            ep: Arc::new(Endpoint::ephemeral().unwrap()),
            opts,
            tx,
            sessions: HashMap::new(),
            buckets: HashMap::new(),
        };
        let ufrag = "conet1ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
        let pkt = stun_binding(&format!("{ufrag}:{ufrag}"));
        let v4: SocketAddr = "198.51.100.20:40001".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:198.51.100.20]:40002".parse().unwrap();
        let now = Instant::now();
        assert!(srv.try_open(v4, &pkt, now));
        assert!(srv.try_open(mapped, &pkt, now));
        assert!(!srv.try_open("198.51.100.20:40003".parse().unwrap(), &pkt, now));
        assert_eq!(srv.sessions.len(), 2);
        assert!(srv.sessions.contains_key(&v4));
        assert!(srv.sessions.contains_key(&mapped));
        let expect: IpAddr = "198.51.100.20".parse().unwrap();
        assert_eq!(srv.sessions[&v4].ip, expect);
        assert_eq!(srv.sessions[&mapped].ip, expect);
        assert_eq!(srv.buckets.len(), 1);
        assert!(srv.buckets.contains_key(&expect));
    }

    #[tokio::test]
    async fn try_open_v4_and_mapped_share_one_token_bucket() {
        let deps: Arc<UnusedDeps> = Arc::new(UnusedDeps);
        let routes = Arc::new(RouteTable::new("own", Duration::from_secs(60)));
        let ctx = Arc::new(NodeCtx::new(
            "own".into(),
            deps.clone(),
            deps.clone(),
            deps,
            routes,
            Arc::new(MemoryStore::default()),
        ));
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let public = sock.local_addr().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let mut opts = WebRtcOpts::new(public);
        opts.max_sessions_per_ip = 10;
        opts.new_sessions_per_ip_per_min = 2;
        let mut srv = Server {
            sock,
            ctx,
            ep: Arc::new(Endpoint::ephemeral().unwrap()),
            opts,
            tx,
            sessions: HashMap::new(),
            buckets: HashMap::new(),
        };
        let ufrag = "conet1ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
        let pkt = stun_binding(&format!("{ufrag}:{ufrag}"));
        let v4: SocketAddr = "198.51.100.20:40001".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:198.51.100.20]:40002".parse().unwrap();
        let now = Instant::now();
        assert!(srv.try_open(v4, &pkt, now));
        assert!(srv.try_open(mapped, &pkt, now));
        assert!(!srv.try_open("198.51.100.20:40003".parse().unwrap(), &pkt, now));
        assert!(!srv.try_open("[::ffff:198.51.100.20]:40004".parse().unwrap(), &pkt, now));
        let expect: IpAddr = "198.51.100.20".parse().unwrap();
        assert_eq!(srv.sessions.len(), 2);
        assert_eq!(srv.buckets.len(), 1);
        assert!(srv.buckets.contains_key(&expect));
    }

    #[test]
    fn webrtc_handler_peer_uses_canonical_session_ip_and_kernel_port() {
        let kernel: SocketAddr = "[::ffff:198.51.100.20]:40002".parse().unwrap();
        let session_ip = kernel.ip().to_canonical();
        let got = Server::webrtc_handler_peer(session_ip, kernel);
        assert_eq!(got.ip(), session_ip);
        assert_eq!(got.port(), kernel.port());
        assert_ne!(got, kernel);
        assert!(matches!(kernel.ip(), IpAddr::V6(_)));
        assert!(matches!(got.ip(), IpAddr::V4(_)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn open_channel_passes_canonical_peer_to_handler_and_keeps_kernel_to_loop_peer() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;
        use serde_json::{json, Value};
        use si_crypto::{eth::EthKey, opgp};

        let g: Value =
            serde_json::from_str(include_str!("../../../conformance/vectors/golden.json"))
                .expect("golden vectors");
        let (secret, key_id) = si_core::node::load_route(
            g["keys"]["nodeB"]["armoredPrivate"].as_str().unwrap(),
            g["keys"]["nodeB"]["passphrase"].as_str().unwrap(),
        )
        .unwrap();
        let node_wallet = Arc::new(
            EthKey::from_hex(g["wallets"]["nodeB"]["privateKey"].as_str().unwrap()).unwrap(),
        );
        let ctx = Arc::new(NodeCtx::new(
            key_id,
            Arc::new(secret),
            node_wallet.clone(),
            node_wallet,
            Arc::new(RouteTable::new("own", Duration::from_secs(60))),
            Arc::new(MemoryStore::default()),
        ));

        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let public = sock.local_addr().unwrap();
        let (tx, mut rx) = mpsc::channel(32);
        let mut srv = Server {
            sock,
            ctx,
            ep: Arc::new(Endpoint::ephemeral().unwrap()),
            opts: WebRtcOpts::new(public),
            tx,
            sessions: HashMap::new(),
            buckets: HashMap::new(),
        };
        let ufrag = "conet1ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
        let pkt = stun_binding(&format!("{ufrag}:{ufrag}"));
        let mapped: SocketAddr = "[::ffff:198.51.100.20]:40002".parse().unwrap();
        assert!(srv.try_open(mapped, &pkt, Instant::now()));
        assert!(srv.sessions.contains_key(&mapped));

        // 1. Direct proof that `open_channel_with` passes canonical V4:port to the handler.
        let cid_probe = srv
            .sessions
            .get_mut(&mapped)
            .unwrap()
            .rtc
            .direct_api()
            .create_data_channel(Default::default());
        let mut handed_peer = None;
        srv.open_channel_with(mapped, cid_probe, |_conn, handler_peer, _ctx| {
            handed_peer = Some(handler_peer);
        });
        assert_eq!(
            handed_peer,
            Some("198.51.100.20:40002".parse::<SocketAddr>().unwrap())
        );
        srv.sessions
            .get_mut(&mapped)
            .unwrap()
            .chans
            .remove(&cid_probe);

        // 2. End-to-end `open_channel` -> `handle_webrtc` -> `legacy_chat_listen` SSE + `ToLoop`.
        let cid = srv
            .sessions
            .get_mut(&mapped)
            .unwrap()
            .rtc
            .direct_api()
            .create_data_channel(Default::default());
        srv.open_channel(mapped, cid);
        assert!(srv.sessions.contains_key(&mapped));

        let client =
            EthKey::from_hex(g["wallets"]["client"]["privateKey"].as_str().unwrap()).unwrap();
        let cmd = json!({
            "command": "mining",
            "listenKind": "chat",
            "walletAddress": client.address(),
            "timestamp": 1_794_005_886u64,
        })
        .to_string();
        let sig = client.sign_message(&cmd).unwrap();
        let inner = B64.encode(json!({ "message": cmd, "signMessage": sig }).to_string());
        let to =
            opgp::PublicCert::from_armor(g["keys"]["nodeB"]["armoredPublic"].as_str().unwrap())
                .unwrap();
        let armor = opgp::encrypt(
            ChaCha20Rng::from_seed([11; 32]),
            inner.as_bytes(),
            &to,
            opgp::EncryptOpts {
                text: true,
                zlib: true,
                sign_with: None,
            },
        )
        .unwrap();
        let body = json!({ "data": armor }).to_string();
        let req = format!(
            "POST /post HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let inbound = srv.sessions[&mapped].chans[&cid].inbound.clone();
        inbound.send(req.into_bytes()).await.unwrap();

        let mut sse_buf = Vec::new();
        let sse_line = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                match rx.recv().await.expect("ToLoop message") {
                    ToLoop::Data {
                        peer,
                        cid: got_cid,
                        bytes,
                        ..
                    } => {
                        if got_cid == cid {
                            assert_eq!(peer, mapped, "ToLoop::Data must keep kernel SocketAddr");
                            sse_buf.extend_from_slice(&bytes);
                            if let Some(i) = sse_buf.windows(6).position(|w| w == b"data: ") {
                                if let Some(rel) = sse_buf[i + 6..].iter().position(|b| *b == b'\n')
                                {
                                    let raw = &sse_buf[i + 6..i + 6 + rel];
                                    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
                                    break String::from_utf8(raw.to_vec()).expect("sse json");
                                }
                            }
                        }
                    }
                    ToLoop::Close { peer, cid: got_cid } => {
                        assert_eq!(peer, mapped, "ToLoop::Close must keep kernel SocketAddr");
                        assert_ne!(got_cid, cid, "active channel closed before SSE data");
                    }
                }
            }
        })
        .await
        .expect("SSE response from handle_webrtc");
        let sse_json: Value = serde_json::from_str(&sse_line).expect("parse SSE json");
        assert_eq!(sse_json["ipaddress"], "198.51.100.20");

        drop(inbound);
        srv.sessions.get_mut(&mapped).unwrap().chans.remove(&cid);
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                match rx.recv().await.expect("ToLoop::Close") {
                    ToLoop::Close { peer, cid: got_cid } if got_cid == cid => {
                        assert_eq!(peer, mapped, "ToLoop::Close must keep kernel SocketAddr");
                        break;
                    }
                    ToLoop::Data { peer, .. } | ToLoop::Close { peer, .. } => {
                        assert_eq!(peer, mapped);
                    }
                }
            }
        })
        .await
        .expect("ToLoop::Close after closing data channel");
    }
}
