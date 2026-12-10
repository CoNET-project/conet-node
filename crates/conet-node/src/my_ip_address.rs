//! One-hop public address discovery over the existing signed and PGP-encrypted node wire.
use crate::chain::{ChainNode, DEFAULT_NODE_FORWARD_PORT};
use crate::server::{now_secs, NodeCtx};
use crate::watcher::MyIpPeers;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use futures_util::{stream::FuturesUnordered, StreamExt};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use si_crypto::{eth::EthKey, opgp};
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

const VERSION: u8 = 1;
const REQUEST_WINDOW: u64 = 60;
const MAX_RECENT_REQUESTS: usize = 8192;
const MAX_REPLY_BYTES: usize = 512;
const ATTEMPTS_PER_ROUND: usize = 4;
// Guardian V6 node IDs for the Rust rollout pilots. Each address and PGP public key
// comes from the same validated roster as the ordinary peers.
const PILOT_IDS: [u64; 3] = [179, 571, 250];
const INITIAL_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const REFRESH: Duration = Duration::from_secs(120);
const MAX_OBSERVATION_AGE: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(crate) struct Discovery {
    observed: Mutex<Option<Observation>>,
    recent_requests: Mutex<RecentRequests>,
}

#[derive(Clone, Copy)]
struct Observation {
    ip: Ipv4Addr,
    at: Instant,
}

#[derive(Default)]
struct RecentRequests {
    order: VecDeque<([u8; 16], Instant)>,
    nonces: HashSet<[u8; 16]>,
}

impl RecentRequests {
    fn accept(&mut self, nonce: [u8; 16], now: Instant) -> bool {
        // A request can arrive one window ahead of its signed clock and remain fresh for another.
        let retention = Duration::from_secs(2 * REQUEST_WINDOW + 1);
        while self
            .order
            .front()
            .is_some_and(|(_, at)| now.duration_since(*at) >= retention)
        {
            let (expired, _) = self.order.pop_front().expect("checked front");
            self.nonces.remove(&expired);
        }
        if self.nonces.len() >= MAX_RECENT_REQUESTS || !self.nonces.insert(nonce) {
            return false;
        }
        self.order.push_back((nonce, now));
        true
    }
}

impl Discovery {
    pub(crate) fn current(&self) -> Option<Ipv4Addr> {
        self.observed
            .lock()
            .expect("address observation")
            .filter(|entry| entry.at.elapsed() < MAX_OBSERVATION_AGE)
            .map(|entry| entry.ip)
    }

    pub(crate) fn record(&self, ip: Ipv4Addr) {
        *self.observed.lock().expect("address observation") = Some(Observation {
            ip,
            at: Instant::now(),
        });
    }

    pub(crate) fn answer(&self, key_id: &str, peer: IpAddr, command: Value) -> Option<String> {
        let request: Question = serde_json::from_value(command).ok()?;
        if request.version != VERSION
            || request.target_key_id != key_id
            || now_secs().abs_diff(request.issued_at) > REQUEST_WINDOW
        {
            return None;
        }
        let nonce = B64.decode(&request.nonce).ok()?.try_into().ok()?;
        let key = B64.decode(&request.reply_key).ok()?.try_into().ok()?;
        if !self
            .recent_requests
            .lock()
            .expect("address replay cache")
            .accept(nonce, Instant::now())
        {
            return None;
        }
        request.seal(&key, peer.to_canonical())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Question {
    command: String,
    version: u8,
    wallet_address: String,
    target_key_id: String,
    nonce: String,
    issued_at: i64,
    reply_key: String,
}

#[derive(Deserialize, Serialize)]
struct Reply {
    receipt: String,
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

fn ephemeral_wallet() -> EthKey {
    loop {
        // Reject zero and out-of-range scalars rather than biasing the private key.
        if let Ok(wallet) = EthKey::from_bytes(&random::<32>()) {
            return wallet;
        }
    }
}

impl Question {
    fn new(wallet: &EthKey, key_id: String, reply_key: &[u8; 32]) -> Self {
        Self {
            command: si_proto::MY_IP_ADDRESS_COMMAND.into(),
            version: VERSION,
            wallet_address: wallet.address(),
            target_key_id: key_id,
            nonce: B64.encode(random::<16>()),
            issued_at: now_secs(),
            reply_key: B64.encode(reply_key),
        }
    }

    fn aad(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            "conet.si.myIpAddress",
            self.version,
            &self.target_key_id,
            &self.nonce,
            self.issued_at,
        ))
        .expect("serialize IP address receipt context")
    }

    fn seal(&self, key: &[u8; 32], peer: IpAddr) -> Option<String> {
        let nonce = random::<12>();
        let ciphertext = Aes256Gcm::new(key.into())
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: peer.to_string().as_bytes(),
                    aad: &self.aad(),
                },
            )
            .ok()?;
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(&ciphertext);
        serde_json::to_string(&Reply {
            receipt: B64.encode(sealed),
        })
        .ok()
    }

    fn open(&self, key: &[u8; 32], response: &[u8]) -> Option<IpAddr> {
        if now_secs().abs_diff(self.issued_at) > REQUEST_WINDOW {
            return None;
        }
        let reply: Reply = serde_json::from_slice(response).ok()?;
        let sealed = B64.decode(reply.receipt).ok()?;
        let (nonce, ciphertext) = sealed.split_at_checked(12)?;
        let text = Aes256Gcm::new(key.into())
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &self.aad(),
                },
            )
            .ok()?;
        std::str::from_utf8(&text).ok()?.parse().ok()
    }

    fn post_body(&self, wallet: &EthKey, armor: &str) -> Option<String> {
        let cert = opgp::PublicCert::from_armor(armor).ok()?;
        if cert.enc_key_id().as_deref() != Some(self.target_key_id.as_str()) {
            return None;
        }
        let message = serde_json::to_string(self).ok()?;
        let signature = wallet.sign_message(&message).ok()?;
        let signed =
            B64.encode(json!({ "message": message, "signMessage": signature }).to_string());
        let armor = opgp::encrypt(
            OsRng,
            signed.as_bytes(),
            &cert,
            opgp::EncryptOpts {
                text: true,
                zlib: false,
                sign_with: None,
            },
        )
        .ok()?;
        Some(json!({ "data": armor }).to_string())
    }
}

fn http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .http1_only()
        .pool_max_idle_per_host(0)
        .connect_timeout(Duration::from_secs(2))
        .read_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .build()
}

#[derive(Clone, Copy, Debug)]
enum Failure {
    Request,
    Transport,
    Timeout,
    UnsupportedOrRefused,
    HttpStatus,
    InvalidReceipt,
}

async fn ask(
    client: &reqwest::Client,
    peer: SocketAddr,
    node: &ChainNode,
) -> Result<IpAddr, Failure> {
    let key = random::<32>();
    let armor = node.pgp_armored.clone();
    let key_id = node.key_id.to_ascii_uppercase();
    let mut preparation = tokio::task::JoinSet::new();
    preparation.spawn_blocking(move || {
        let wallet = ephemeral_wallet();
        let request = Question::new(&wallet, key_id, &key);
        let body = request.post_body(&wallet, &armor)?;
        Some((request, body))
    });
    let (request, body) = preparation
        .join_next()
        .await
        .and_then(Result::ok)
        .flatten()
        .ok_or(Failure::Request)?;
    let mut response = client
        .post(format!("http://{peer}/post"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(transport_failure)?;
    match response.status() {
        reqwest::StatusCode::OK => {}
        reqwest::StatusCode::NOT_FOUND => return Err(Failure::UnsupportedOrRefused),
        _ => return Err(Failure::HttpStatus),
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport_failure)? {
        if bytes.len() + chunk.len() > MAX_REPLY_BYTES {
            return Err(Failure::InvalidReceipt);
        }
        bytes.extend_from_slice(&chunk);
    }
    request.open(&key, &bytes).ok_or(Failure::InvalidReceipt)
}

fn transport_failure(error: reqwest::Error) -> Failure {
    if error.is_timeout() {
        Failure::Timeout
    } else {
        Failure::Transport
    }
}

fn public_ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip.to_canonical() {
        IpAddr::V4(ip) if crate::init_args::is_global_ipv4(ip) => Some(ip),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct Peer<'a> {
    node: &'a ChainNode,
    addr: SocketAddr,
    pilot: bool,
}

impl Peer<'_> {
    fn guardian_id(self) -> Option<u64> {
        self.pilot.then_some(self.node.id)
    }

    fn candidate_kind(self) -> &'static str {
        if self.pilot {
            "pilot_fallback"
        } else {
            "ordinary"
        }
    }
}

fn node_addr(node: &ChainNode) -> Option<SocketAddr> {
    if node
        .port
        .is_some_and(|port| port != DEFAULT_NODE_FORWARD_PORT)
    {
        return None;
    }
    let ip = node.ip.parse::<IpAddr>().ok()?.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    Some(SocketAddr::new(ip, DEFAULT_NODE_FORWARD_PORT))
}

struct RoundPeers<'a> {
    ordinary: Vec<Peer<'a>>,
    pilots: Vec<Peer<'a>>,
}

fn select_peers<'a>(
    ctx: &NodeCtx,
    snapshot: &'a MyIpPeers,
    preferred: Option<&str>,
    offset: &mut usize,
) -> RoundPeers<'a> {
    let is_self = |node: &ChainNode| {
        node.key_id.eq_ignore_ascii_case(&ctx.key_id)
            || ctx
                .old_key_ids
                .iter()
                .any(|key| node.key_id.eq_ignore_ascii_case(key))
    };
    let self_ips: HashSet<_> = snapshot
        .nodes
        .iter()
        .filter(|node| is_self(node))
        .filter_map(|node| node.ip.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
        .collect();
    let is_pilot_id = |node: &ChainNode| snapshot.conet_guardian && PILOT_IDS.contains(&node.id);
    let pilot_addrs: HashSet<_> = snapshot
        .nodes
        .iter()
        .filter(|node| is_pilot_id(node))
        .filter_map(node_addr)
        .collect();

    let pilot_keys: HashSet<_> = snapshot
        .nodes
        .iter()
        .filter(|node| is_pilot_id(node))
        .map(|node| node.key_id.to_ascii_uppercase())
        .collect();

    let eligible = |node| node_addr(node).filter(|addr| !self_ips.contains(&addr.ip()));
    let mut pilots = Vec::new();
    let mut selected_addrs = HashSet::new();
    let mut selected_keys = HashSet::new();
    let mut is_new_peer = |node: &ChainNode, addr| {
        !selected_addrs.contains(&addr)
            && selected_keys.insert(node.key_id.to_ascii_uppercase())
            && selected_addrs.insert(addr)
    };
    if snapshot.conet_guardian {
        for id in PILOT_IDS {
            let mut rows = snapshot.nodes.iter().filter(|node| node.id == id);
            let Some(node) = rows.next() else { continue };
            if rows.next().is_some() || is_self(node) {
                continue;
            }
            if let Some(addr) = eligible(node).filter(|addr| public_ipv4(addr.ip()).is_some()) {
                if is_new_peer(node, addr) {
                    pilots.push(Peer {
                        node,
                        addr,
                        pilot: true,
                    });
                }
            }
        }
    }

    let mut ordinary: Vec<_> = snapshot
        .nodes
        .iter()
        .filter(|node| !is_self(node) && !is_pilot_id(node))
        .filter_map(|node| {
            let addr = eligible(node)?;
            (!pilot_addrs.contains(&addr)
                && !pilot_keys.contains(&node.key_id.to_ascii_uppercase()))
            .then_some(Peer {
                node,
                addr,
                pilot: false,
            })
        })
        .collect();
    let first = ordinary
        .iter()
        .position(|peer| Some(peer.node.key_id.as_str()) == preferred)
        .map(|i| ordinary.swap_remove(i));
    ordinary.sort_unstable_by_key(|peer| &peer.node.key_id);
    if !ordinary.is_empty() {
        let rotate = *offset % ordinary.len();
        ordinary.rotate_left(rotate);
    }
    let limit = if pilots.is_empty() {
        ATTEMPTS_PER_ROUND
    } else {
        1
    };
    *offset = offset.wrapping_add(limit - usize::from(first.is_some()));

    let ordinary = first
        .into_iter()
        .chain(ordinary)
        .filter(|peer| is_new_peer(peer.node, peer.addr))
        .take(limit)
        .collect();
    RoundPeers { ordinary, pilots }
}

async fn ask_round<'a, F>(
    peers: RoundPeers<'a>,
    preferred: &mut Option<String>,
    query: impl Fn(Peer<'a>) -> F,
) -> Option<(Ipv4Addr, Peer<'a>)>
where
    F: std::future::Future<Output = Result<IpAddr, Failure>>,
{
    let observe = |peer: Peer<'a>| {
        let result = query(peer);
        async move {
            let candidate_kind = peer.candidate_kind();
            let guardian_id = peer.guardian_id();
            match result.await {
                Ok(ip) => {
                    if let Some(ip) = public_ipv4(ip) {
                        return Some((ip, peer));
                    }
                    debug!(
                        candidate_kind,
                        guardian_id, "myIpAddress peer observed an address unusable for mining"
                    );
                }
                Err(stage) => debug!(
                    candidate_kind,
                    guardian_id,
                    ?stage,
                    "myIpAddress attempt unavailable"
                ),
            }
            None
        }
    };

    for peer in peers.ordinary {
        if let Some(result) = observe(peer).await {
            *preferred = Some(peer.node.key_id.clone());
            return Some(result);
        }
    }
    // A failed preferred ordinary peer must not take the only ordinary slot indefinitely.
    *preferred = None;

    // Keep these HTTP futures in this scope so accepting one result drops the other requests.
    let mut in_flight: FuturesUnordered<_> = peers.pilots.into_iter().map(observe).collect();
    while let Some(result) = in_flight.next().await {
        if result.is_some() {
            return result;
        }
    }
    None
}

pub(crate) async fn discover(ctx: Arc<NodeCtx>) {
    let Ok(client) = http_client() else {
        warn!("myIpAddress HTTP transport unavailable");
        return;
    };
    let mut backoff = INITIAL_BACKOFF;
    let mut offset = OsRng.next_u32() as usize;
    let mut preferred = None;
    let mut reported_available = false;
    let mut prior_mismatch = None;
    info!("myIpAddress pending; mining heartbeat address unavailable");
    loop {
        let snapshot = ctx
            .chain
            .my_ip_peers
            .read()
            .expect("nodes for IP discovery")
            .clone();
        let candidates = select_peers(&ctx, &snapshot, preferred.as_deref(), &mut offset);
        let observed = ask_round(candidates, &mut preferred, |peer| {
            ask(&client, peer.addr, peer.node)
        })
        .await;
        if let Some((ip, peer)) = observed {
            let prior = ctx.my_ip_address.current();
            ctx.my_ip_address.record(ip);
            let registered_endpoint_mismatch = snapshot
                .nodes
                .iter()
                .find(|node| node.key_id.eq_ignore_ascii_case(&ctx.key_id))
                .and_then(|node| node.ip.parse::<IpAddr>().ok())
                .map(|registered| registered.to_canonical() != IpAddr::V4(ip));
            if prior != Some(ip) || prior_mismatch != registered_endpoint_mismatch {
                info!(
                    candidate_kind = peer.candidate_kind(),
                    guardian_id = peer.guardian_id(),
                    ?registered_endpoint_mismatch,
                    "myIpAddress confirmed a public IPv4"
                );
            }
            prior_mismatch = registered_endpoint_mismatch;
            reported_available = true;
            backoff = INITIAL_BACKOFF;
            tokio::time::sleep(REFRESH).await;
        } else {
            if reported_available && ctx.my_ip_address.current().is_none() {
                warn!("myIpAddress observation expired; mining heartbeat address unavailable");
                reported_available = false;
            }
            let jitter = Duration::from_millis(OsRng.next_u64() % 1000);
            tokio::time::sleep(backoff - jitter.min(backoff / 4)).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::RouteTable;
    use crate::server;
    use crate::store::MemoryStore;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;

    fn node() -> (NodeCtx, ChainNode) {
        let wallet = Arc::new(ephemeral_wallet());
        let (secret, pgp_armored, key_id) =
            opgp::generate_route_key(OsRng, &wallet.address()).unwrap();
        let record = ChainNode {
            id: 1,
            key_id: key_id.clone(),
            ip: "127.0.0.1".into(),
            pgp_armored,
            port: None,
            services: 0,
            mailbox: true,
            wallet: Some(wallet.address()),
        };
        let ctx = NodeCtx::new(
            key_id.clone(),
            Arc::new(opgp::SecretCert::from_armor(&secret, "").unwrap()),
            wallet.clone(),
            wallet,
            Arc::new(RouteTable::new(&key_id, Duration::from_secs(60))),
            Arc::new(MemoryStore::default()),
        );
        (ctx, record)
    }

    async fn serve(ctx: NodeCtx) -> (SocketAddr, JoinHandle<std::io::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (addr, tokio::spawn(server::serve(listener, Arc::new(ctx))))
    }

    async fn post(addr: SocketAddr, body: &str, headers: &str) -> (String, Vec<u8>) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "POST /post HTTP/1.1\r\nHost: {addr}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len(),
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        let response = String::from_utf8(response).unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        (
            headers.lines().next().unwrap().into(),
            body.as_bytes().to_vec(),
        )
    }

    #[tokio::test]
    async fn direct_socket_receipt_ignores_ip_claims_and_rejects_replay() {
        let (ctx, peer) = node();
        assert!(ctx.my_ip_address.current().is_none());
        let (addr, server) = serve(ctx).await;
        let wallet = ephemeral_wallet();
        let key = random();
        let request = Question::new(&wallet, peer.key_id.clone(), &key);
        let body = request.post_body(&wallet, &peer.pgp_armored).unwrap();
        let (status, response) = post(
            addr,
            &body,
            "Forwarded: for=192.0.2.77\r\nX-Forwarded-For: 198.51.100.4\r\n",
        )
        .await;
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(request.open(&key, &response), Some(addr.ip()));
        assert!(public_ipv4(request.open(&key, &response).unwrap()).is_none());
        assert!(post(addr, &body, "").await.0.starts_with("HTTP/1.1 404"));

        let mut response: Reply = serde_json::from_slice(&response).unwrap();
        let mut decoded = B64.decode(&response.receipt).unwrap();
        decoded[12] ^= 1;
        response.receipt = B64.encode(decoded);
        assert!(request
            .open(&key, &serde_json::to_vec(&response).unwrap())
            .is_none());

        let invalid = Question::new(&wallet, peer.key_id, &key);
        let bad_signature = invalid
            .post_body(&ephemeral_wallet(), &peer.pgp_armored)
            .unwrap();
        assert!(post(addr, &bad_signature, "")
            .await
            .0
            .starts_with("HTTP/1.1 404"));
        server.abort();
    }

    #[tokio::test]
    async fn forwards_hop_proof_but_destination_declines_forwarded_address_queries() {
        let (ctx, peer) = node();
        let (destination, destination_task) = serve(ctx).await;
        let (forwarder, _) = node();
        forwarder
            .routes
            .replace_nodes([(peer.key_id.clone(), destination)]);
        let (forwarder, forwarder_task) = serve(forwarder).await;
        let wallet = ephemeral_wallet();
        let key = random();
        let request = Question::new(&wallet, peer.key_id, &key);
        let body = request.post_body(&wallet, &peer.pgp_armored).unwrap();

        for header in ["X-CoNET-Hop-Sigs: \r\n", "X-CoNET-Hop-Sigs: []\r\n"] {
            assert!(post(destination, &body, header)
                .await
                .0
                .starts_with("HTTP/1.1 404"));
        }
        assert!(post(forwarder, &body, "")
            .await
            .0
            .starts_with("HTTP/1.1 404"));
        let (status, response) = post(destination, &body, "").await;
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(request.open(&key, &response), Some(destination.ip()));
        destination_task.abort();
        forwarder_task.abort();
    }

    #[tokio::test]
    async fn old_response_and_redirect_leave_real_transport_free_to_try_another_peer() {
        let (ctx, peer) = node();
        let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_addr = old.local_addr().unwrap();
        let redirect_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_location = redirect_target.local_addr().unwrap();
        let old_task = tokio::spawn(async move {
            for reply in [
                crate::http::not_found(),
                format!("HTTP/1.1 302 Found\r\nLocation: http://{redirect_location}/post\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes(),
            ] {
                let (mut stream, _) = old.accept().await.unwrap();
                let request = crate::http::read_request(&mut stream, &Default::default()).await.unwrap();
                assert_eq!(request.path, "/post");
                stream.write_all(&reply).await.unwrap();
            }
        });
        let client = http_client().unwrap();
        assert!(matches!(
            ask(&client, old_addr, &peer).await,
            Err(Failure::UnsupportedOrRefused)
        ));
        assert!(matches!(
            ask(&client, old_addr, &peer).await,
            Err(Failure::HttpStatus)
        ));
        old_task.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), redirect_target.accept())
                .await
                .is_err()
        );
        let (addr, server) = serve(ctx).await;
        assert_eq!(ask(&client, addr, &peer).await.unwrap(), addr.ip());
        server.abort();
    }

    fn test_record(own: &ChainNode, id: u64, key: &str, ip: &str) -> ChainNode {
        ChainNode {
            id,
            key_id: key.into(),
            ip: ip.into(),
            ..own.clone()
        }
    }

    #[test]
    fn candidate_batches_rotate_to_include_new_peers() {
        let (mut ctx, own) = node();
        ctx.old_key_ids = vec!["ALIAS".into()];
        let mut nodes = vec![own.clone()];
        for i in 0..10 {
            nodes.push(test_record(
                &own,
                i,
                &format!("OLD-{i}"),
                &format!("127.0.0.{}", i + 10),
            ));
        }
        nodes.push(test_record(&own, 12, "ALIAS", "127.0.0.2"));
        let mut wrong_port = test_record(&own, 13, "NOT-HTTP-80", "127.0.0.3");
        wrong_port.port = Some(8080);
        nodes.push(wrong_port);
        nodes.push(test_record(&own, 14, "NEW", "127.0.0.40"));

        let snapshot = MyIpPeers {
            nodes: nodes.into(),
            conet_guardian: false,
        };
        let mut offset = 0;
        let first = select_peers(&ctx, &snapshot, Some("OLD-9"), &mut offset);
        assert_eq!(first.ordinary.len(), ATTEMPTS_PER_ROUND);
        assert_eq!(first.ordinary[0].node.key_id, "OLD-9");
        assert!(first.ordinary.iter().all(|peer| peer.addr.port() == 80));
        assert!(first.pilots.is_empty());

        let mut visited = HashSet::new();
        for _ in 0..4 {
            let peers = select_peers(&ctx, &snapshot, Some("OLD-9"), &mut offset);
            assert_eq!(peers.ordinary.len(), ATTEMPTS_PER_ROUND);
            visited.extend(
                peers
                    .ordinary
                    .into_iter()
                    .map(|peer| peer.node.key_id.as_str()),
            );
        }
        assert_eq!(visited.len(), 11);
        assert!(visited.contains("NEW"));
    }

    #[test]
    fn official_pilots_exclude_self_aliases_duplicate_addresses_and_ambiguous_rows() {
        let (mut ctx, own) = node();
        ctx.old_key_ids = vec!["OLD-SELF".into()];
        let mut snapshot = MyIpPeers {
            nodes: vec![
                test_record(&own, 179, &own.key_id.to_ascii_lowercase(), "11.1.0.1"),
                test_record(&own, 571, "P571", "11.1.0.2"),
                test_record(&own, 250, "P250", "::ffff:11.1.0.2"),
                test_record(&own, 90, "ALIAS-P571", "11.1.0.2"),
                test_record(&own, 95, "p571", "11.1.0.8"),
                test_record(&own, 91, "ALIAS-SELF", "::ffff:11.1.0.1"),
                test_record(&own, 92, "old-self", "11.1.0.3"),
                test_record(&own, 93, "ALIAS-OLD-SELF", "11.1.0.3"),
                test_record(&own, 94, "ORDINARY", "11.1.0.4"),
            ]
            .into(),
            conet_guardian: true,
        };
        let peers = select_peers(&ctx, &snapshot, Some("ALIAS-P571"), &mut 0);
        assert_eq!(peers.ordinary.len(), 1);
        assert_eq!(peers.ordinary[0].node.key_id, "ORDINARY");
        assert_eq!(
            peers
                .pilots
                .iter()
                .map(|peer| peer.guardian_id())
                .collect::<Vec<_>>(),
            vec![Some(571)]
        );

        snapshot.conet_guardian = false;
        let peers = select_peers(&ctx, &snapshot, Some("P250"), &mut 0);
        assert!(peers.pilots.is_empty());
        assert_eq!(peers.ordinary[0].node.key_id, "P250");
        assert_eq!(peers.ordinary.len(), 3);

        snapshot.conet_guardian = true;
        snapshot.nodes = vec![
            test_record(&own, 179, "DUPLICATE-A", "11.1.0.5"),
            test_record(&own, 179, "DUPLICATE-B", "11.1.0.6"),
            test_record(&own, 571, "BAD-PUBLIC-IP", "127.0.0.1"),
            test_record(&own, 94, "ORDINARY", "11.1.0.4"),
        ]
        .into();
        let peers = select_peers(&ctx, &snapshot, Some("DUPLICATE-A"), &mut 0);
        assert!(peers.pilots.is_empty());
        assert_eq!(peers.ordinary.len(), 1);
        assert_eq!(peers.ordinary[0].node.key_id, "ORDINARY");
    }

    fn pilot_snapshot(own: &ChainNode) -> MyIpPeers {
        MyIpPeers {
            nodes: vec![
                test_record(own, 20, "OLD-ENTRY", "11.2.0.1"),
                test_record(own, 21, "ORDINARY", "11.2.0.2"),
                test_record(own, 179, "P179", "11.2.0.3"),
                test_record(own, 571, "P571", "11.2.0.4"),
                test_record(own, 250, "P250", "11.2.0.5"),
            ]
            .into(),
            conet_guardian: true,
        }
    }

    #[tokio::test]
    async fn ordinary_success_skips_every_pilot() {
        let (ctx, own) = node();
        let snapshot = pilot_snapshot(&own);
        let mut preferred = Some("ORDINARY".into());
        let peers = select_peers(&ctx, &snapshot, preferred.as_deref(), &mut 0);
        assert_eq!(peers.ordinary.len(), 1);
        assert_eq!(peers.pilots.len(), 3);
        let answer = "8.8.8.8".parse::<Ipv4Addr>().unwrap();
        let result = ask_round(peers, &mut preferred, |peer| async move {
            assert_eq!(peer.node.id, 21);
            Ok(answer.into())
        })
        .await
        .unwrap();
        assert_eq!(result.0, answer);
        assert_eq!(result.1.guardian_id(), None);
        assert_eq!(preferred.as_deref(), Some("ORDINARY"));
    }

    #[tokio::test]
    async fn unusable_ordinary_races_three_pilots_and_cancels_the_pending_peer() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::{Barrier, Notify};

        struct MarkCancelled<'a>(&'a AtomicBool);
        impl Drop for MarkCancelled<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let (ctx, own) = node();
        let snapshot = pilot_snapshot(&own);
        let answer = "8.8.8.8".parse::<Ipv4Addr>().unwrap();
        for ordinary_failure in [
            Err(Failure::UnsupportedOrRefused),
            Err(Failure::InvalidReceipt),
            Err(Failure::Timeout),
            Ok("10.0.0.1".parse().unwrap()),
        ] {
            let ordinary_failure = &ordinary_failure;
            let mut preferred = Some("OLD-ENTRY".into());
            let peers = select_peers(&ctx, &snapshot, preferred.as_deref(), &mut 0);
            let ordinary_attempted = AtomicBool::default();
            let cancelled = AtomicBool::default();
            let started = Barrier::new(3);
            let unusable = Notify::new();
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                ask_round(peers, &mut preferred, |peer| {
                    let (ordinary_attempted, cancelled, started, unusable) =
                        (&ordinary_attempted, &cancelled, &started, &unusable);
                    async move {
                        let peer = peer.node;
                        if peer.id == 20 {
                            ordinary_attempted.store(true, Ordering::Relaxed);
                            return *ordinary_failure;
                        }
                        assert!(ordinary_attempted.load(Ordering::Relaxed));
                        let _cancelled = (peer.id == 179).then(|| MarkCancelled(cancelled));
                        started.wait().await;
                        match peer.id {
                            179 => std::future::pending().await,
                            571 => {
                                unusable.notify_one();
                                Ok("127.0.0.1".parse().unwrap())
                            }
                            250 => {
                                unusable.notified().await;
                                Ok(answer.into())
                            }
                            _ => panic!("unexpected candidate"),
                        }
                    }
                }),
            )
            .await
            .expect("fallback must not wait for unanswered pilot")
            .unwrap();
            assert_eq!(result.0, answer);
            assert_eq!(result.1.guardian_id(), Some(250));
            assert!(cancelled.load(Ordering::Relaxed));
            assert_eq!(preferred, None);
        }
    }

    #[tokio::test]
    async fn all_failed_attempts_do_not_create_an_observation() {
        let (ctx, own) = node();
        let snapshot = pilot_snapshot(&own);
        let mut preferred = Some("OLD-ENTRY".into());
        let mut offset = 1;
        let peers = select_peers(&ctx, &snapshot, preferred.as_deref(), &mut offset);
        let tried = Mutex::new(HashSet::new());
        let result = ask_round(peers, &mut preferred, |peer| {
            let tried = &tried;
            async move {
                assert!(tried.lock().unwrap().insert(peer.node.id));
                match peer.node.id {
                    20 => Err(Failure::UnsupportedOrRefused),
                    179 => Err(Failure::Timeout),
                    571 => Err(Failure::InvalidReceipt),
                    250 => Ok("2001:db8::1".parse().unwrap()),
                    _ => panic!("unexpected candidate"),
                }
            }
        })
        .await;
        assert!(result.is_none());
        assert_eq!(
            tried.into_inner().unwrap(),
            HashSet::from([20, 179, 571, 250])
        );
        assert!(ctx.my_ip_address.current().is_none());

        assert_eq!(preferred, None);
        let next = select_peers(&ctx, &snapshot, preferred.as_deref(), &mut offset);
        assert_eq!(next.ordinary[0].node.key_id, "ORDINARY");
    }

    #[tokio::test]
    async fn webrtc_transport_and_retiring_recipient_cannot_answer() {
        let (ctx, peer) = node();
        let wallet = ephemeral_wallet();
        let key = random();
        let request = Question::new(&wallet, peer.key_id.clone(), &key);
        let body = request.post_body(&wallet, &peer.pgp_armored).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = Arc::new(ctx);
        let webrtc_ctx = ctx.clone();
        let virtual_transport = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            server::handle_webrtc(Box::new(stream), peer, webrtc_ctx).await;
        });
        assert!(post(addr, &body, "").await.0.starts_with("HTTP/1.1 404"));
        virtual_transport.await.unwrap();

        let mut ctx = Arc::try_unwrap(ctx).ok().unwrap();
        ctx.old_key_ids = vec![peer.key_id];
        ctx.key_id = "1234567890ABCDEF".into();
        let (addr, server) = serve(ctx).await;
        assert!(post(addr, &body, "").await.0.starts_with("HTTP/1.1 404"));
        server.abort();
    }

    #[test]
    fn receipt_binds_request_version_recipient_nonce_and_time() {
        let wallet = ephemeral_wallet();
        let key = random();
        let mut request = Question::new(&wallet, "1234567890ABCDEF".into(), &key);
        let response = request.seal(&key, "2001:db8::1".parse().unwrap()).unwrap();
        assert_eq!(
            request.open(&key, response.as_bytes()),
            Some("2001:db8::1".parse().unwrap())
        );

        request.version += 1;
        assert!(request.open(&key, response.as_bytes()).is_none());
        request.version -= 1;
        request.target_key_id.make_ascii_lowercase();
        assert!(request.open(&key, response.as_bytes()).is_none());
        request.target_key_id.make_ascii_uppercase();
        request.nonce = B64.encode(random::<16>());
        assert!(request.open(&key, response.as_bytes()).is_none());
        request.issued_at -= REQUEST_WINDOW as i64 + 1;
        assert!(request.open(&key, response.as_bytes()).is_none());

        assert_eq!(
            public_ipv4("::ffff:8.8.8.8".parse().unwrap()),
            Some(Ipv4Addr::new(8, 8, 8, 8))
        );
        for unusable in [
            "::ffff:10.2.3.4",
            "127.0.0.1",
            "100.64.1.1",
            "203.0.113.1",
            "2001:db8::1",
        ] {
            assert!(public_ipv4(unusable.parse().unwrap()).is_none());
        }
    }

    #[test]
    fn answer_canonicalizes_ipv4_mapped_peer() {
        let discovery = Discovery::default();
        let wallet = ephemeral_wallet();
        let key = random();
        let req_mapped = Question::new(&wallet, "1234567890ABCDEF".into(), &key);
        let reply_mapped = discovery
            .answer(
                "1234567890ABCDEF",
                "::ffff:203.0.113.50".parse().unwrap(),
                serde_json::to_value(&req_mapped).unwrap(),
            )
            .expect("mapped peer receipt");
        assert_eq!(
            req_mapped.open(&key, reply_mapped.as_bytes()),
            Some("203.0.113.50".parse().unwrap())
        );

        let req_v6 = Question::new(&wallet, "1234567890ABCDEF".into(), &key);
        let reply_v6 = discovery
            .answer(
                "1234567890ABCDEF",
                "2001:db8::1".parse().unwrap(),
                serde_json::to_value(&req_v6).unwrap(),
            )
            .expect("pure v6 peer receipt");
        assert_eq!(
            req_v6.open(&key, reply_v6.as_bytes()),
            Some("2001:db8::1".parse().unwrap())
        );
    }
}
