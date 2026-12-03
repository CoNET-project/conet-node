//! Stage A2 end-to-end: client → entry A → mailbox B, golden TEST keys, chain replaced by a double.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use conet_node::chain::{BoxFut, ChainError, UserRoutes};
use conet_node::evidence::EvidenceLog;
use conet_node::mailbox::Mailbox;
use conet_node::push::{Push, VoiceCall};
use conet_node::route::RouteTable;
use conet_node::server::{self, NodeCtx};
use conet_node::store::{armor_hash, MailboxStore, MemoryStore};
use conet_node::ts_mailbox_store::TsMailboxStore;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::{json, Value};
use si_crypto::{eth::EthKey, opgp};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn golden() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/vectors/golden.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn wallet(g: &Value, n: &str) -> EthKey {
    EthKey::from_hex(g["wallets"][n]["privateKey"].as_str().unwrap()).unwrap()
}
fn pubkey(g: &Value, n: &str) -> opgp::PublicCert {
    opgp::PublicCert::from_armor(g["keys"][n]["armoredPublic"].as_str().unwrap()).unwrap()
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Chain double: one user (golden "user" key, wallet "client") whose mailbox is node B.
struct Chain {
    user_key: String,
    user_wallet: String,
    node_b_key: String,
    node_b_wallet: String,
}

impl UserRoutes for Chain {
    fn route_of_user_key<'a>(
        &'a self,
        k: &'a str,
    ) -> BoxFut<'a, Result<Option<String>, ChainError>> {
        Box::pin(async move {
            Ok(k.eq_ignore_ascii_case(&self.user_key)
                .then(|| self.node_b_key.clone()))
        })
    }
    fn user_key_of_wallet<'a>(
        &'a self,
        w: &'a str,
    ) -> BoxFut<'a, Result<Option<String>, ChainError>> {
        Box::pin(async move {
            Ok(w.eq_ignore_ascii_case(&self.user_wallet)
                .then(|| self.user_key.clone()))
        })
    }
    fn wallet_of_user_key<'a>(
        &'a self,
        k: &'a str,
    ) -> BoxFut<'a, Result<Option<String>, ChainError>> {
        Box::pin(async move {
            Ok(k.eq_ignore_ascii_case(&self.user_key)
                .then(|| self.user_wallet.to_lowercase()))
        })
    }
    fn is_my_route<'a>(&'a self, u: &'a str, n: &'a str) -> BoxFut<'a, Result<bool, ChainError>> {
        Box::pin(async move {
            Ok(u.eq_ignore_ascii_case(&self.user_wallet)
                && n.eq_ignore_ascii_case(&self.node_b_wallet))
        })
    }
}

#[derive(Default)]
struct RecordingPush {
    offline: Mutex<Vec<String>>,
    devices: Mutex<Vec<Value>>,
}
impl Push for RecordingPush {
    fn voice_call(&self, _c: VoiceCall) {}
    fn offline_chat(&self, user_key: String) {
        self.offline.lock().unwrap().push(user_key);
    }
    fn native_wakeable<'a>(&'a self, _eoa: &'a str) -> BoxFut<'a, Option<bool>> {
        Box::pin(async { Some(true) })
    }
    fn register_device(&self, p: Value) {
        self.devices.lock().unwrap().push(p);
    }
}

struct Net {
    g: Value,
    a: SocketAddr,
    push: Arc<RecordingPush>,
    store_b: Arc<dyn MailboxStore>,
    user_key: String,
    health: SocketAddr,
    b_key: String,
    ev_a: std::path::PathBuf,
    ev_b: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

async fn start() -> Net {
    start_with_mailbox(None).await
}

async fn start_with_mailbox(ts_directory: Option<&Path>) -> Net {
    let g = golden();
    let (ka, ida) = si_core::node::load_route(
        g["keys"]["nodeA"]["armoredPrivate"].as_str().unwrap(),
        g["keys"]["nodeA"]["passphrase"].as_str().unwrap(),
    )
    .unwrap();
    let (kb, idb) = si_core::node::load_route(
        g["keys"]["nodeB"]["armoredPrivate"].as_str().unwrap(),
        g["keys"]["nodeB"]["passphrase"].as_str().unwrap(),
    )
    .unwrap();
    let la = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lb = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (aa, ab) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    let user_key = g["keys"]["user"]["encKeyId"].as_str().unwrap().to_string();
    let chain: Arc<dyn UserRoutes> = Arc::new(Chain {
        user_key: user_key.clone(),
        user_wallet: g["wallets"]["client"]["address"].as_str().unwrap().into(),
        node_b_key: idb.clone(),
        node_b_wallet: g["wallets"]["nodeB"]["address"].as_str().unwrap().into(),
    });
    let routes = |own: &str| {
        let r = RouteTable::new(own, Duration::from_secs(600));
        r.replace_nodes([(ida.clone(), aa), (idb.clone(), ab)]);
        Arc::new(r)
    };
    let mut ca = NodeCtx::new(
        ida.clone(),
        Arc::new(ka),
        Arc::new(wallet(&g, "nodeA")),
        Arc::new(wallet(&g, "nodeA")),
        routes(&ida),
        Arc::new(MemoryStore::default()),
    );
    let dir = tempfile::tempdir().unwrap();
    let (ev_a, ev_b) = (dir.path().join("a.jsonl"), dir.path().join("b.jsonl"));
    ca.user_routes = Some(chain.clone());
    ca.evidence = Some(Arc::new(EvidenceLog::open(&ev_a, &ida).unwrap()));
    let store_b: Arc<dyn MailboxStore> = match ts_directory {
        Some(path) => Arc::new(TsMailboxStore::open(path).unwrap()),
        None => Arc::new(MemoryStore::default()),
    };
    let push = Arc::new(RecordingPush::default());
    let mut cb = NodeCtx::new(
        idb.clone(),
        Arc::new(kb),
        Arc::new(wallet(&g, "nodeB")),
        Arc::new(wallet(&g, "nodeB")),
        routes(&idb),
        store_b.clone(),
    );
    cb.user_routes = Some(chain);
    cb.evidence = Some(Arc::new(EvidenceLog::open(&ev_b, &idb).unwrap()));
    cb.push = push.clone();
    cb.mailbox = Arc::new(Mailbox::new(store_b.clone(), push.clone()));
    let cb = Arc::new(cb);
    let lh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let health = lh.local_addr().unwrap();
    tokio::spawn(server::serve_health(lh, cb.clone()));
    tokio::spawn(server::serve(la, Arc::new(ca)));
    tokio::spawn(server::serve(lb, cb));
    Net {
        g,
        a: aa,
        push,
        store_b,
        user_key,
        health,
        b_key: idb.clone(),
        ev_a,
        ev_b,
        _dir: dir,
    }
}

fn enc(seed: u8, text: &str, to: &opgp::PublicCert) -> String {
    opgp::encrypt(
        ChaCha20Rng::from_seed([seed; 32]),
        text.as_bytes(),
        to,
        opgp::EncryptOpts {
            text: true,
            zlib: true,
            sign_with: None,
        },
    )
    .unwrap()
}

/// Signed command `{message, signMessage}` encrypted to node B, as clients build it.
fn command(g: &Value, signer: &str, cmd: Value, seed: u8) -> String {
    let message = cmd.to_string();
    let sig = wallet(g, signer).sign_message(&message).unwrap();
    enc(
        seed,
        &B64.encode(json!({ "message": message, "signMessage": sig }).to_string()),
        &pubkey(g, "nodeB"),
    )
}

async fn open(addr: SocketAddr, armor: &str) -> TcpStream {
    let body = json!({ "data": armor }).to_string();
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("POST /post HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
    s
}

async fn post(addr: SocketAddr, armor: &str) -> String {
    let mut s = open(addr, armor).await;
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out))
        .await
        .unwrap()
        .ok();
    let t = String::from_utf8_lossy(&out).into_owned();
    t.split("\r\n\r\n")
        .skip(1)
        .collect::<Vec<_>>()
        .join("\r\n\r\n")
}

/// A listen as the client sees it: SSE through the entry, frames opened with the stream key.
struct Listen {
    s: TcpStream,
    key: [u8; 32],
    buf: String,
}

impl Listen {
    async fn connect(n: &Net, seed: u8) -> Self {
        let key = [seed; 32];
        let cmd = json!({ "command": "mailbox_listen", "walletAddress": n.g["wallets"]["client"]["address"], "streamKey": B64.encode(key), "timestamp": now() });
        let s = open(n.a, &command(&n.g, "client", cmd, seed)).await;
        let mut l = Self {
            s,
            key,
            buf: String::new(),
        };
        let hs = l.next().await.expect("handshake");
        assert_eq!(hs["kind"], "mailbox");
        assert_eq!(
            hs["nodeWallet"],
            n.g["wallets"]["nodeB"]["address"]
                .as_str()
                .unwrap()
                .to_lowercase()
        );
        l
    }
    /// Next opened frame, or None after 2 s without one.
    async fn next(&mut self) -> Option<Value> {
        loop {
            let frame = self.buf.find("data: ").and_then(|i| {
                let rest = &self.buf[i + 6..];
                rest.find("\r\n")
                    .map(|end| (rest[..end].to_string(), rest[end..].to_string()))
            });
            if let Some((payload, rest)) = frame {
                self.buf = rest;
                let (json, len) =
                    si_core::open_mailbox(&payload, &self.key).expect("sealed frame opens");
                assert_eq!(len % 256, 0, "padded to 256");
                return Some(serde_json::from_str(&json).unwrap());
            }
            let mut chunk = [0u8; 8192];
            match tokio::time::timeout(Duration::from_secs(2), self.s.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => self.buf.push_str(&String::from_utf8_lossy(&chunk[..n])),
                _ => return None,
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ts_files_drive_the_real_ack_and_listen_reports_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let n = start_with_mailbox(Some(dir.path())).await;
    let pending = dir.path().join(format!("{}.json", n.user_key));
    let inflight = dir.path().join(format!("{}.inflight.json", n.user_key));
    let armor = enc(70, "replay from both TS files", &pubkey(&n.g, "user"));
    let raw = serde_json::to_vec(&[&armor]).unwrap();
    std::fs::write(&pending, &raw).unwrap();
    std::fs::write(&inflight, &raw).unwrap();

    let mut listen = Listen::connect(&n, 71).await;
    assert_eq!(listen.next().await.unwrap()["data"], armor);
    assert_eq!(std::fs::read(&pending).unwrap(), raw);
    assert_eq!(std::fs::read(&inflight).unwrap(), raw);
    drop(listen);
    let ack = json!({
        "command": "gossip_delivery_ack",
        "walletAddress": n.g["wallets"]["client"]["address"],
        "armorHash": armor_hash(&armor),
        "timestamp": now()
    });
    let reply = post(n.a, &command(&n.g, "client", ack, 72)).await;
    assert_eq!(
        serde_json::from_str::<Value>(&reply).unwrap(),
        json!({ "ok": true, "removed": true })
    );
    assert_eq!(std::fs::read(&pending).unwrap(), b"[]");
    assert_eq!(std::fs::read(&inflight).unwrap(), b"[]");

    std::fs::write(&inflight, b"malformed").unwrap();
    let request = json!({
        "command": "mailbox_listen",
        "walletAddress": n.g["wallets"]["client"]["address"],
        "streamKey": B64.encode([73u8; 32]),
        "timestamp": now()
    });
    let mut conn = open(n.a, &command(&n.g, "client", request, 73)).await;
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(10), conn.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    assert!(response.contains(r#""error":"store_failed""#), "{response}");
    assert_eq!(std::fs::read(&inflight).unwrap(), b"malformed");
}

#[tokio::test(flavor = "multi_thread")]
async fn ts_mailbox_preserves_multisession_delivery_and_ack_across_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let n = start_with_mailbox(Some(dir.path())).await;
    let user = pubkey(&n.g, "user");
    let offline = enc(74, "ordinary offline mail", &user);
    let live = enc(75, "ordinary live mail", &user);

    let reply = post(n.a, &offline).await;
    assert_eq!(
        serde_json::from_str::<Value>(&reply).unwrap(),
        json!({ "ok": true, "stored": true, "h": armor_hash(&offline) }),
    );

    let mut first = Listen::connect(&n, 76).await;
    let mut second = Listen::connect(&n, 77).await;
    assert_eq!(first.next().await.unwrap()["data"], offline);
    assert_eq!(second.next().await.unwrap()["data"], offline);

    let reply = post(n.a, &live).await;
    assert_eq!(
        serde_json::from_str::<Value>(&reply).unwrap(),
        json!({ "ok": true, "stored": true, "h": armor_hash(&live) }),
    );
    assert_eq!(first.next().await.unwrap()["data"], live);
    assert_eq!(second.next().await.unwrap()["data"], live);

    let ack = json!({
        "command": "gossip_delivery_ack",
        "walletAddress": n.g["wallets"]["client"]["address"],
        "armorHash": armor_hash(&offline),
        "timestamp": now()
    });
    let ack = command(&n.g, "client", ack, 78);
    for removed in [true, false] {
        let reply = post(n.a, &ack).await;
        assert_eq!(
            serde_json::from_str::<Value>(&reply).unwrap(),
            json!({ "ok": true, "removed": removed }),
        );
    }

    drop(first);
    drop(second);
    let mut resumed = Listen::connect(&n, 79).await;
    assert_eq!(resumed.next().await.unwrap()["data"], live);
    assert!(resumed.next().await.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn live_offline_ack_and_queries() {
    let n = start().await;
    let user = pubkey(&n.g, "user");

    // live delivery through entry A to the listen on B
    let mut l = Listen::connect(&n, 1).await;
    let m1 = enc(10, "first", &user);
    // the sender is told it was stored, with the digest of exactly what was stored
    assert_eq!(
        serde_json::from_str::<Value>(&post(n.a, &m1).await).unwrap(),
        json!({ "ok": true, "stored": true, "h": armor_hash(&m1) })
    );
    assert_eq!(l.next().await.unwrap()["data"], m1);
    assert_eq!(
        n.push.offline.lock().unwrap().as_slice(),
        std::slice::from_ref(&n.user_key),
        "push after durable save"
    );

    // presence while listening (asked by another wallet)
    let q = json!({ "command": "wallet_online_query", "walletAddress": n.g["wallets"]["other"]["address"], "targetWallet": n.g["wallets"]["client"]["address"], "timestamp": now() });
    let r: Value = serde_json::from_str(&post(n.a, &command(&n.g, "other", q, 20)).await).unwrap();
    assert_eq!(r["online"], true);
    assert_eq!(
        r["nodeWallet"],
        n.g["wallets"]["nodeB"]["address"]
            .as_str()
            .unwrap()
            .to_lowercase()
    );

    // offline: the listen goes away, a NoPush work item arrives, then the client listens again
    drop(l);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let m2 = enc(11, "second", &user);
    let work = enc(
        12,
        &json!({ "data": m2, "NoPush": true }).to_string(),
        &pubkey(&n.g, "nodeB"),
    );
    assert_eq!(
        serde_json::from_str::<Value>(&post(n.a, &work).await).unwrap(),
        json!({ "ok": true, "stored": true, "h": armor_hash(m2.trim_end()) })
    );
    assert_eq!(
        n.push.offline.lock().unwrap().len(),
        1,
        "NoPush skips the push"
    );
    let mut l2 = Listen::connect(&n, 2).await;
    let got: Vec<Value> = vec![
        l2.next().await.unwrap()["data"].clone(),
        l2.next().await.unwrap()["data"].clone(),
    ];
    assert_eq!(
        got,
        [json!(m1), json!(m2.trim_end())],
        "both unacked messages flushed in order"
    );

    // ACK the first one; a new listen only gets the second
    let ack = json!({ "command": "gossip_delivery_ack", "walletAddress": n.g["wallets"]["client"]["address"], "armorHash": armor_hash(&m1), "timestamp": now() });
    let r: Value =
        serde_json::from_str(&post(n.a, &command(&n.g, "client", ack, 21)).await).unwrap();
    assert_eq!(r, json!({ "ok": true, "removed": true }));
    drop(l2);
    let mut l3 = Listen::connect(&n, 3).await;
    assert_eq!(l3.next().await.unwrap()["data"], m2.trim_end());
    assert!(l3.next().await.is_none());
    assert_eq!(n.store_b.pending(&n.user_key).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn wake_query_device_register_and_route_checks() {
    let n = start().await;
    let client = n.g["wallets"]["client"]["address"].as_str().unwrap();
    let other = n.g["wallets"]["other"]["address"].as_str().unwrap();

    let q = json!({ "command": "wallet_native_wake_query", "walletAddress": other, "targetWallet": client, "timestamp": now() });
    let r: Value = serde_json::from_str(&post(n.a, &command(&n.g, "other", q, 30)).await).unwrap();
    assert_eq!(
        r,
        json!({ "ok": true, "wallet": client.to_lowercase(), "nativeWakeable": true })
    );

    // a wallet whose mailbox is elsewhere
    let q = json!({ "command": "wallet_online_query", "walletAddress": client, "targetWallet": other, "timestamp": now() });
    let r: Value = serde_json::from_str(&post(n.a, &command(&n.g, "client", q, 31)).await).unwrap();
    assert_eq!(r["error"], "not_my_route");

    // stale timestamp
    let q = json!({ "command": "wallet_online_query", "walletAddress": other, "targetWallet": client, "timestamp": now() - 3600 });
    let r: Value = serde_json::from_str(&post(n.a, &command(&n.g, "other", q, 32)).await).unwrap();
    assert_eq!(r["error"], "timestamp");

    let reg = json!({ "command": "push_device_register", "walletAddress": client, "deviceToken": "tok", "platform": "ios", "bundleId": "app.test", "registrationSignature": "0xsig", "timestamp": now() });
    let r: Value =
        serde_json::from_str(&post(n.a, &command(&n.g, "client", reg, 33)).await).unwrap();
    assert_eq!(r, json!({ "ok": true }));
    assert_eq!(n.push.devices.lock().unwrap()[0]["platform"], "ios");

    // unknown user key: no route (and A asks the chain double only once per minute)
    let stranger = enc(34, "x", &pubkey(&n.g, "user2"));
    assert!(post(n.a, &stranger).await.contains("no_route"));
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_chat_listen_marks_online_and_health_reports_it() {
    let n = start().await;
    let client = n.g["wallets"]["client"]["address"].as_str().unwrap();
    let other = n.g["wallets"]["other"]["address"].as_str().unwrap();
    let cmd = json!({ "command": "mining", "listenKind": "chat", "walletAddress": client });
    let mut legacy = open(n.a, &command(&n.g, "client", cmd, 40)).await;
    let mut buf = [0u8; 4096];
    let k = tokio::time::timeout(Duration::from_secs(5), legacy.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let head = String::from_utf8_lossy(&buf[..k]).to_string();
    assert!(
        head.contains("text/event-stream") && head.contains("\"status\":200"),
        "{head}"
    );

    let q = json!({ "command": "wallet_online_query", "walletAddress": other, "targetWallet": client, "timestamp": now() });
    let r: Value = serde_json::from_str(&post(n.a, &command(&n.g, "other", q, 41)).await).unwrap();
    assert_eq!(r["online"], true, "legacy listen counts as online");

    // Plain `mining` needs a discovered public address; the chat listen remains available.
    // `post()` strips the HTTP status line, so assert the complete error body.
    let cmd = json!({ "command": "mining", "walletAddress": client });
    let response: Value =
        serde_json::from_str(&post(n.a, &command(&n.g, "client", cmd, 42)).await).unwrap();
    assert_eq!(
        response,
        json!({ "ok": false, "error": "mining_liveness_unavailable" })
    );

    let mut h = TcpStream::connect(n.health).await.unwrap();
    h.write_all(b"GET /healthz HTTP/1.1\r\nHost: l\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    h.read_to_string(&mut out).await.unwrap();
    assert!(
        out.contains("ok ") && out.contains("nodes=2") && out.contains("listens=1"),
        "{out}"
    );

    drop(legacy);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let q = json!({ "command": "wallet_online_query", "walletAddress": other, "targetWallet": client, "timestamp": now() });
    let r: Value = serde_json::from_str(&post(n.a, &command(&n.g, "other", q, 43)).await).unwrap();
    assert_eq!(r["online"], false);
}

fn rows(p: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn evidence_rows_follow_one_message_through_entry_and_mailbox() {
    let n = start().await;
    let user = pubkey(&n.g, "user");
    let mut l = Listen::connect(&n, 1).await;
    // 1. A bare armor post (what live clients send for ordinary messages): stored byte for byte.
    let m1 = enc(10, "first", &user);
    let h1 = armor_hash(&m1);
    assert_eq!(
        serde_json::from_str::<Value>(&post(n.a, &m1).await).unwrap(),
        json!({ "ok": true, "stored": true, "h": h1 })
    );
    assert_eq!(l.next().await.unwrap()["data"], m1);
    // 2. Mailbox work (new clients): B stores the inner armor trimmed and cut after END.
    let m2 = enc(11, "second", &user);
    let work = enc(
        12,
        &json!({ "data": m2 }).to_string(),
        &pubkey(&n.g, "nodeB"),
    );
    let h2 = armor_hash(m2.trim());
    assert_ne!(h2, armor_hash(&m2), "the fixture armor ends with a newline");
    assert_eq!(
        serde_json::from_str::<Value>(&post(n.a, &work).await).unwrap(),
        json!({ "ok": true, "stored": true, "h": h2 })
    );
    assert_eq!(l.next().await.unwrap()["data"], m2.trim());
    // ACK of the first, presence query.
    let ack = json!({ "command": "gossip_delivery_ack", "walletAddress": n.g["wallets"]["client"]["address"], "armorHash": h1, "timestamp": now() });
    let r: Value =
        serde_json::from_str(&post(n.a, &command(&n.g, "client", ack, 21)).await).unwrap();
    assert_eq!(r["removed"], true);
    let q = json!({ "command": "wallet_online_query", "walletAddress": n.g["wallets"]["other"]["address"], "targetWallet": n.g["wallets"]["client"]["address"], "timestamp": now() });
    let _ = post(n.a, &command(&n.g, "other", q, 20)).await;

    let (a, b) = (rows(&n.ev_a), rows(&n.ev_b));
    // Entry A passed both armors on unchanged, to B's address.
    for (raw, trimmed) in [(&m1, m1.as_str()), (&work, work.trim())] {
        let fwd = a
            .iter()
            .find(|r| r["h_raw"] == json!(armor_hash(raw)))
            .expect("entry row");
        assert_eq!(
            (
                fwd["ev"].as_str(),
                fwd["role"].as_str(),
                fwd["forward"].as_str()
            ),
            (Some("post"), Some("entry"), Some("same_armor"))
        );
        assert_eq!(fwd["h_fwd"], fwd["h_raw"]);
        assert_eq!(
            fwd["h_recv"],
            json!(armor_hash(si_proto::as_pgp_message_armor(raw).unwrap()))
        );
        let _ = trimmed;
        // The next hop is named by its public route key ID, never by address.
        assert_eq!(fwd["next_node"], json!(n.b_key.to_uppercase()));
        assert_eq!(fwd["len_bucket"].as_u64().unwrap() % 256, 0);
    }
    // Mailbox B: the hash it stored is the one the client acknowledges, one live listen each time.
    let stores: Vec<&Value> = b.iter().filter(|r| r["ev"] == "store").collect();
    assert_eq!(stores.len(), 2);
    for (s, h) in stores.iter().zip([&h1, &h2]) {
        assert_eq!(
            (
                s["role"].as_str(),
                s["stored"].as_bool(),
                s["live_sessions"].as_u64(),
                s["push_enqueued"].as_bool()
            ),
            (Some("mailbox"), Some(true), Some(1), Some(true))
        );
        assert_eq!(s["h_in"], json!(h));
    }
    // For mailbox work, what B received (h_raw) is the work armor, not the inner one.
    assert_eq!(stores[1]["h_raw"], json!(armor_hash(&work)));
    assert_ne!(stores[1]["h_raw"], stores[1]["h_in"]);
    let ack_row = b.iter().find(|r| r["ev"] == "ack").expect("ack row");
    assert_eq!(
        (ack_row["h_in"].clone(), ack_row["removed"].as_bool()),
        (json!(h1), Some(true))
    );
    let attach = b
        .iter()
        .find(|r| r["ev"] == "listen_attach")
        .expect("listen row");
    assert_eq!(attach["sessions"], 1);
    assert_eq!(attach["instance"].as_str().unwrap().len(), 8);
    assert_eq!(
        b.iter().find(|r| r["ev"] == "online_query").unwrap()["online"],
        true
    );
    for r in a.iter().chain(b.iter()) {
        assert!(
            r["key_id"].as_str().unwrap().len() == 16 && r["utc"].as_str().unwrap().ends_with('Z')
        );
    }
    // Redaction: no wallet, no user key ID, no armor text, no stream key anywhere in either file.
    let text = format!(
        "{}{}",
        std::fs::read_to_string(&n.ev_a).unwrap(),
        std::fs::read_to_string(&n.ev_b).unwrap()
    )
    .to_lowercase();
    for secret in [
        n.g["wallets"]["client"]["address"]
            .as_str()
            .unwrap()
            .to_lowercase(),
        n.g["wallets"]["other"]["address"]
            .as_str()
            .unwrap()
            .to_lowercase(),
        n.user_key.to_lowercase(),
        "pgp message".to_string(),
        B64.encode([1u8; 32]).to_lowercase(),
        "127.0.0.1".to_string(),
    ] {
        assert!(!text.contains(&secret), "{secret}");
    }
}
