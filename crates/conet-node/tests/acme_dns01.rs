//! DNS-01 issuance against Pebble (Let's Encrypt's test CA) and pebble-challtestsrv (its mock
//! DNS), with a mock DNS daemon that checks the node's signed requests. No real DNS and no real
//! CA are touched. Needs `PEBBLE_BIN` and `PEBBLE_CHALLTESTSRV_BIN`. Without `CI` they are skipped
//! when unset; with `CI` set (to any value) the tests panic instead (CI installs both).
#[allow(dead_code)]
mod common;

use common::pebble::{bins, client, start, Pebble};
use conet_node::acme_dns::{
    self, issue, load_cached, verify_dns01_request, CertSlot, Dns01Opts, DnsDaemon, IssueError,
};
use conet_node::cert_status::{iso_utc, unix_now, CertStatus};
use serde_json::Value;
use si_crypto::eth::EthKey;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const KEY_ID: &str = "C0FFEE0123456789";

fn golden() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/vectors/golden.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn wallet(n: &str) -> EthKey {
    EthKey::from_hex(golden()["wallets"][n]["privateKey"].as_str().unwrap()).unwrap()
}

/// Mock DNS daemon: checks each signed request, requires `expect_wallet` for `KEY_ID`, then
/// sets or clears the TXT record in challtestsrv. Counts accepted requests.
async fn mock_daemon(
    chall_mgmt: String,
    expect_wallet: String,
    accepted: Arc<AtomicUsize>,
) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let http = reqwest::Client::new();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let (http, chall, expect, accepted) = (
                http.clone(),
                chall_mgmt.clone(),
                expect_wallet.clone(),
                accepted.clone(),
            );
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let body = loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if buf.len() >= end + 4 + len {
                        break String::from_utf8_lossy(&buf[end + 4..end + 4 + len]).to_string();
                    }
                };
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64;
                let ok = match verify_dns01_request(&body, now) {
                    Ok(r) if r.wallet.eq_ignore_ascii_case(&expect) && r.key_id == KEY_ID => {
                        let host = format!("{}.", r.name);
                        let rsp = if r.op == "set" {
                            http.post(format!("{chall}/set-txt"))
                                .json(&serde_json::json!({"host": host, "value": r.value}))
                                .send()
                                .await
                        } else {
                            http.post(format!("{chall}/clear-txt"))
                                .json(&serde_json::json!({"host": host}))
                                .send()
                                .await
                        };
                        rsp.map(|r| r.status().is_success()).unwrap_or(false)
                    }
                    _ => false,
                };
                if ok {
                    accepted.fetch_add(1, Ordering::SeqCst);
                }
                let status = if ok { "200 OK" } else { "403 Forbidden" };
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    url
}

fn opts(p: &Pebble, cache: PathBuf, daemon: &str) -> Dns01Opts {
    let mut o = Dns01Opts::new(
        conet_node::tls::node_domain(KEY_ID),
        cache,
        daemon.to_string(),
    );
    o.directory = p.directory.clone();
    o.directory_root = Some(p.ca_pem.clone());
    o.settle = Duration::from_millis(100);
    o
}

/// Renewal failures counted so far, from the status line.
fn failures(status: &CertStatus) -> u32 {
    status
        .render(unix_now())
        .split(' ')
        .find_map(|kv| kv.strip_prefix("cert_failures="))
        .and_then(|v| v.parse().ok())
        .expect("cert_failures in the status line")
}

/// Handshake against the served certificate, trusting Pebble's issuing root, by node name.
async fn handshake(slot: Arc<CertSlot>, root_pem: &[u8]) {
    served_leaf(slot, root_pem).await;
}

/// The handshake of `handshake`, returning the leaf certificate the node presented.
async fn served_leaf(slot: Arc<CertSlot>, root_pem: &[u8]) -> Vec<u8> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(root_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let ccfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let (a, b) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(conet_node::tls::dns01_config(slot));
    let server = tokio::spawn(async move { acceptor.accept(b).await.map(|_| ()) });
    let name = ServerName::try_from(conet_node::tls::node_domain(KEY_ID)).unwrap();
    // Keep the client side open until the server finishes (it writes session tickets).
    let client = tokio_rustls::TlsConnector::from(Arc::new(ccfg))
        .connect(name, a)
        .await
        .expect("client trusts the DNS-01 certificate for the node name");
    let leaf = client
        .get_ref()
        .1
        .peer_certificates()
        .expect("the server presented a certificate")[0]
        .as_ref()
        .to_vec();
    server.await.unwrap().unwrap();
    leaf
}

#[tokio::test(flavor = "multi_thread")]
async fn dns01_issues_through_the_daemon_and_renews_from_cache() {
    let Some((pebble, chall)) = bins() else {
        eprintln!("skipped: PEBBLE_BIN / PEBBLE_CHALLTESTSRV_BIN not set");
        return;
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path(), &pebble, &chall).await;
    let node = Arc::new(wallet("nodeA"));
    let accepted = Arc::new(AtomicUsize::new(0));
    let url = mock_daemon(p.chall_mgmt.clone(), node.address(), accepted.clone()).await;
    let cache = dir.path().join("cache");
    let o = opts(&p, cache.clone(), &url);

    // run(): no cache, so it issues and fills the slot.
    let slot = Arc::new(CertSlot::default());
    let status = Arc::new(CertStatus::default());
    let task = tokio::spawn(acme_dns::run_with_status(
        o.clone(),
        DnsDaemon::new(&url, KEY_ID, &node.address(), node.clone()),
        slot.clone(),
        status.clone(),
    ));
    for _ in 0..600 {
        if slot.get().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    task.abort();
    assert!(slot.get().is_some(), "certificate issued within 60 s");
    // one set and one delete, each signed and accepted
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    // The status shows the expiry of the certificate the cache holds, and no failures.
    let issued = load_cached(&o).expect("cached certificate for the node name");
    let line = status.render(unix_now());
    assert!(
        line.contains(&format!("cert_not_after={}", iso_utc(issued.not_after))),
        "{line}"
    );
    assert!(line.contains("cert_failures=0 "), "{line}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in ["dns01-key.pem", "dns01-account.json"] {
            let mode = std::fs::metadata(cache.join(f))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{f}");
        }
    }
    let root = client(&p.ca_pem)
        .get(format!("{}/roots/0", p.management))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    handshake(slot, &root).await;

    // Restart: the cached certificate is served at once, nothing is asked of the daemon.
    let cached = load_cached(&o).expect("cached certificate for the node name");
    assert!(cached.not_after > 0);
    let slot2 = Arc::new(CertSlot::default());
    let task = tokio::spawn(acme_dns::run(
        o.clone(),
        DnsDaemon::new(&url, KEY_ID, &node.address(), node.clone()),
        slot2.clone(),
    ));
    for _ in 0..50 {
        if slot2.get().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    task.abort();
    assert!(slot2.get().is_some());
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn daemon_refuses_another_wallet_and_issuance_fails() {
    let Some((pebble, chall)) = bins() else {
        eprintln!("skipped: PEBBLE_BIN / PEBBLE_CHALLTESTSRV_BIN not set");
        return;
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path(), &pebble, &chall).await;
    let registered = wallet("nodeA");
    let impostor = Arc::new(wallet("nodeB"));
    let accepted = Arc::new(AtomicUsize::new(0));
    let url = mock_daemon(p.chall_mgmt.clone(), registered.address(), accepted.clone()).await;
    let o = opts(&p, dir.path().join("cache"), &url);
    let err = issue(
        &o,
        &DnsDaemon::new(&url, KEY_ID, &impostor.address(), impostor.clone()),
    )
    .await
    .err()
    .expect("a wallet the daemon does not know for this key ID gets no TXT record");
    assert!(matches!(err, IssueError::Order(_)), "{err}");
    assert!(err.to_string().contains("dns daemon"), "{err}");
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    assert!(load_cached(&o).is_none());

    // The same refusal through the status path: the failure is counted, and no certificate is kept.
    let status = Arc::new(CertStatus::default());
    let slot = Arc::new(CertSlot::default());
    let task = tokio::spawn(acme_dns::run_with_status(
        o.clone(),
        DnsDaemon::new(&url, KEY_ID, &impostor.address(), impostor.clone()),
        slot.clone(),
        status.clone(),
    ));
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while failures(&status) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "no failure counted within 60 s"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    task.abort();
    let line = status.render(unix_now());
    assert!(line.contains("cert_last_error=acme_error"), "{line}");
    assert!(slot.get().is_none(), "no certificate is kept");
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
}

/// A certificate whose cache write fails is still served from memory: `cache_error` is set, a
/// handshake gets that very certificate, and the write is retried on the back-off without a new
/// issuance. The retry succeeds here, so the observation window spans the first back-off (60 s).
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_cache_write_serves_from_memory_and_does_not_issue_again() {
    let Some((pebble, chall)) = bins() else {
        eprintln!("skipped: PEBBLE_BIN / PEBBLE_CHALLTESTSRV_BIN not set");
        return;
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path(), &pebble, &chall).await;
    let node = Arc::new(wallet("nodeA"));
    let accepted = Arc::new(AtomicUsize::new(0));
    let url = mock_daemon(p.chall_mgmt.clone(), node.address(), accepted.clone()).await;
    let o = opts(&p, dir.path().join("cache"), &url);
    // A directory where the key file must go: the new key cannot be renamed onto it.
    let blocker = o.cache.join("dns01-key.pem");
    std::fs::create_dir_all(&blocker).unwrap();
    let daemon = || DnsDaemon::new(&url, KEY_ID, &node.address(), node.clone());
    let err = issue(&o, &daemon())
        .await
        .err()
        .expect("the key file cannot be written");
    assert!(matches!(err, IssueError::Cache(_)), "{err}");
    assert!(load_cached(&o).is_none());

    let slot = Arc::new(CertSlot::default());
    let status = Arc::new(CertStatus::default());
    let task = tokio::spawn(acme_dns::run_with_status(
        o.clone(),
        daemon(),
        slot.clone(),
        status.clone(),
    ));
    // (2) The failed first write sets `cache_error`.
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    while !status.cache_error() {
        assert!(
            std::time::Instant::now() < deadline,
            "no cache failure recorded within 120 s"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // (1) The certificate is served from memory, and a handshake gets exactly that certificate.
    let in_memory = slot
        .get()
        .expect("the issued certificate is served although its cache write failed");
    let root = client(&p.ca_pem)
        .get(format!("{}/roots/0", p.management))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let leaf = served_leaf(slot.clone(), &root).await;
    assert_eq!(
        leaf.as_slice(),
        in_memory.cert[0].as_ref(),
        "the handshake gets the in-memory certificate"
    );
    // (3) The observation window runs from here to the first retry, one back-off (60 s) later.
    let issued_before = accepted.load(Ordering::SeqCst);
    // Clear the blocker: the retry at the back-off writes the cache, with no new issuance.
    std::fs::remove_dir(&blocker).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(150);
    while status.cache_error() {
        assert!(
            std::time::Instant::now() < deadline,
            "the cache write was not retried successfully within 150 s"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        issued_before,
        "no certificate was issued again while the write was retried"
    );
    task.abort();
    assert!(load_cached(&o).is_some(), "the retry wrote the cache");
    let line = status.render(unix_now());
    assert!(line.contains("cert_failures=0 "), "{line}");
}

/// Request format checks; no Pebble needed.
#[tokio::test]
async fn signed_requests_verify_and_tampering_fails() {
    let node = Arc::new(wallet("nodeA"));
    let d = DnsDaemon::new("http://127.0.0.1:1", KEY_ID, &node.address(), node.clone());
    let v = "y".repeat(43);
    let body = d.request_body(&v, "set").await.unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let r = verify_dns01_request(&body, now).unwrap();
    assert_eq!(r.key_id, KEY_ID);
    assert_eq!(r.name, "_acme-challenge.c0ffee0123456789.conet.network");
    assert!(r.wallet.eq_ignore_ascii_case(&node.address()));
    // another value, another op, another key ID: signature no longer matches
    for (from, to) in [
        (v.as_str(), "z".repeat(43)),
        ("\"op\":\"set\"", "\"op\":\"delete\"".to_string()),
        (KEY_ID, "C0FFEE0123456780".to_string()),
    ] {
        let t = body.replacen(from, &to, 1);
        assert_ne!(t, body);
        assert!(verify_dns01_request(&t, now).is_err(), "{to}");
    }
    // stale request
    assert!(verify_dns01_request(&body, now + 400).is_err());
}
