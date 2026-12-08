//! TLS-ALPN-01 issuance, renewal and hot replacement against Pebble. Pebble's validator connects
//! to the node's own TLS port (`tlsPort`), the path Let's Encrypt takes, so the challenge runs
//! through the production code. Needs `PEBBLE_BIN` and `PEBBLE_CHALLTESTSRV_BIN`. Without `CI` they
//! are skipped when unset; with `CI` set (to any value) the tests panic instead (CI installs both).
#[allow(dead_code)]
mod common;

use common::pebble::{bins, free_port, root_pem, start_on, write_pki, Pebble};
use conet_node::cert_status::{iso_utc, leaf_window, unix_now};
use conet_node::route::RouteTable;
use conet_node::server::NodeCtx;
use conet_node::store::MemoryStore;
use conet_node::tls::{node_domain, prepare_tls_with, TlsSource, TlsTimeouts};
use rcgen::{date_time_ymd, BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use rustls_acme::caches::DirCache;
use rustls_acme::CertCache;
use si_crypto::eth::EthKey;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

fn golden() -> serde_json::Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/vectors/golden.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// A node context with the golden test identity, and the domain the node answers for.
fn node_ctx() -> (Arc<NodeCtx>, String) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let g = golden();
    let (k, id) = si_core::node::load_route(
        g["keys"]["nodeA"]["armoredPrivate"].as_str().unwrap(),
        g["keys"]["nodeA"]["passphrase"].as_str().unwrap(),
    )
    .unwrap();
    let wallet = || {
        Arc::new(EthKey::from_hex(g["wallets"]["nodeA"]["privateKey"].as_str().unwrap()).unwrap())
    };
    let routes = Arc::new(RouteTable::new(&id, Duration::from_secs(600)));
    let ctx = NodeCtx::new(
        id.clone(),
        Arc::new(k),
        wallet(),
        wallet(),
        routes,
        Arc::new(MemoryStore::default()),
    );
    (Arc::new(ctx), node_domain(&id))
}

/// The ACME source for the node: Pebble's directory, with its HTTPS trusted through `root`.
fn acme_source(domain: &str, cache: &Path, directory: &str, root: &Path) -> TlsSource {
    TlsSource::Acme {
        domain: domain.to_string(),
        cache: cache.to_path_buf(),
        contact: vec!["test@example.com".to_string()],
        production: false,
        directory: Some(directory.to_string()),
        directory_root: Some(root.to_path_buf()),
    }
}

/// Starts the node's TLS listener on `listener` with `src`, and returns its accept task.
fn serve(
    listener: TcpListener,
    ctx: Arc<NodeCtx>,
    src: TlsSource,
) -> JoinHandle<std::io::Result<()>> {
    let accept = prepare_tls_with(listener, ctx, src, TlsTimeouts::default()).unwrap();
    tokio::spawn(accept)
}

/// Calendar date `days` from now (UTC). rcgen takes day-precision validity.
fn date_from_now(days: i64) -> (i32, u8, u8) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let s = iso_utc(now + days * 86_400);
    (
        s[0..4].parse().unwrap(),
        s[5..7].parse().unwrap(),
        s[8..10].parse().unwrap(),
    )
}

/// What `preseed` left in the cache.
struct Preseeded {
    serial: String,
    /// Root of the issuer that signed the preseeded leaf, for clients during an outage.
    root_pem: String,
}

/// Puts a certificate for `domain` into the cache, as an earlier run would have: valid from 60
/// days ago until `days` from now, so renewal is due at once when `days` is small. The key goes
/// first in the PEM, as rustls-acme expects.
async fn preseed(cache: &Path, domain: &str, directory: &str, days: i64) -> Preseeded {
    std::fs::create_dir_all(cache).unwrap();
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "preseed root");
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![domain.to_string()]).unwrap();
    let (y, m, d) = date_from_now(-60);
    params.not_before = date_time_ymd(y, m, d);
    let (y, m, d) = date_from_now(days);
    params.not_after = date_time_ymd(y, m, d);
    let leaf = params.signed_by(&key, &issuer).unwrap();
    let pem = format!("{}{}", key.serialize_pem(), leaf.pem());
    DirCache::new(cache.to_path_buf())
        .store_cert(&[domain.to_string()], directory, pem.as_bytes())
        .await
        .unwrap();
    Preseeded {
        serial: leaf_window(pem.as_bytes()).expect("leaf").serial,
        root_pem: ca_cert.pem(),
    }
}

/// The cached certificate file (key and leaf PEM), if the cache holds one.
fn cached_cert(cache: &Path) -> Option<Vec<u8>> {
    let entry = std::fs::read_dir(cache)
        .ok()?
        .filter_map(Result::ok)
        .find(|e| e.file_name().to_string_lossy().starts_with("cached_cert_"))?;
    std::fs::read(entry.path()).ok()
}

fn cached_serial(cache: &Path) -> Option<String> {
    cached_cert(cache)
        .and_then(|pem| leaf_window(&pem))
        .map(|w| w.serial)
}

fn cache_has(cache: &Path, prefix: &str) -> bool {
    std::fs::read_dir(cache).is_ok_and(|rd| {
        rd.filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().starts_with(prefix))
    })
}

/// Serial number (hex) of a DER certificate.
fn der_serial(der: &[u8]) -> String {
    let (_, cert) = x509_parser::parse_x509_certificate(der).unwrap();
    hex::encode(cert.raw_serial())
}

/// A TLS handshake to the node on `port`, as a client that trusts `root_pem` only. Returns the
/// open stream (dropping it closes the connection) and the leaf certificate in DER.
async fn tls_handshake(
    port: u16,
    domain: &str,
    root_pem: &[u8],
) -> Result<(TlsStream<TcpStream>, Vec<u8>), String> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(root_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from(domain.to_string()).unwrap();
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let leaf = tls.get_ref().1.peer_certificates().unwrap()[0]
        .as_ref()
        .to_vec();
    Ok((tls, leaf))
}

/// Serial of the certificate served now; polls until a handshake that trusts `root` succeeds.
async fn served_serial(port: u16, domain: &str, root: &[u8], within: Duration) -> String {
    let deadline = Instant::now() + within;
    loop {
        match tls_handshake(port, domain, root).await {
            Ok((_, der)) => return der_serial(&der),
            Err(e) => assert!(
                Instant::now() < deadline,
                "no handshake within {within:?}: {e}"
            ),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Polls handshakes until the served serial differs from `old`. Err if that does not happen
/// within `within`.
async fn new_serial_within(
    port: u16,
    domain: &str,
    root: &[u8],
    old: &str,
    within: Duration,
) -> Result<String, String> {
    let deadline = Instant::now() + within;
    loop {
        let last = match tls_handshake(port, domain, root).await {
            Ok((_, der)) => {
                let serial = der_serial(&der);
                if serial != old {
                    return Ok(serial);
                }
                format!("still serving {old}")
            }
            Err(e) => e,
        };
        if Instant::now() >= deadline {
            return Err(format!("no new serial within {within:?} ({last})"));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn wait_for_cache(cache: &Path, within: Duration) {
    let deadline = Instant::now() + within;
    while cached_cert(cache).is_none() {
        assert!(
            Instant::now() < deadline,
            "no certificate cached within {within:?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn wait_for_cached_serial(cache: &Path, want: &str, within: Duration) {
    let deadline = Instant::now() + within;
    while cached_serial(cache).as_deref() != Some(want) {
        assert!(
            Instant::now() < deadline,
            "the cache did not hold serial {want} within {within:?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Renewal failures counted so far, from the status line that `/healthz` appends.
fn cert_failures(ctx: &NodeCtx) -> u32 {
    ctx.cert_status
        .render(unix_now())
        .split(' ')
        .find_map(|kv| kv.strip_prefix("cert_failures="))
        .and_then(|v| v.parse().ok())
        .expect("cert_failures in the status line")
}

/// Starts `serve_health` for `ctx` on loopback and returns its address.
async fn health_addr(ctx: &Arc<NodeCtx>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(conet_node::server::serve_health(listener, ctx.clone()));
    addr
}

/// `GET /healthz` over HTTP. Returns the body; the response must be 200.
async fn healthz(addr: SocketAddr) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: node\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .expect("/healthz answers within 5 s")
        .unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
    text.split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default()
}

/// The `key=value` fields of a `/healthz` body. The leading `ok <version>` has no `=` and is skipped.
fn healthz_fields(body: &str) -> HashMap<String, String> {
    body.split(' ')
        .filter_map(|field| field.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Polls `/healthz` until `done` holds for its fields. Panics with the last body after `within`.
async fn healthz_until(
    addr: SocketAddr,
    within: Duration,
    done: impl Fn(&HashMap<String, String>) -> bool,
) -> HashMap<String, String> {
    let deadline = Instant::now() + within;
    loop {
        let body = healthz(addr).await;
        let fields = healthz_fields(&body);
        if done(&fields) {
            return fields;
        }
        assert!(Instant::now() < deadline, "/healthz never matched: {body}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// The first handshake, retried until it succeeds: the listener may not have loaded its cache yet.
/// The connection is returned open.
async fn first_handshake(
    port: u16,
    domain: &str,
    root: &[u8],
    within: Duration,
) -> (TlsStream<TcpStream>, Vec<u8>) {
    let deadline = Instant::now() + within;
    loop {
        match tls_handshake(port, domain, root).await {
            Ok(hs) => return hs,
            Err(e) => assert!(
                Instant::now() < deadline,
                "no handshake within {within:?}: {e}"
            ),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Expiry of a DER certificate, in Unix seconds.
fn der_not_after(der: &[u8]) -> i64 {
    let (_, cert) = x509_parser::parse_x509_certificate(der).unwrap();
    cert.validity().not_after.timestamp()
}

/// Path of the cached certificate file.
fn cached_cert_path(cache: &Path) -> PathBuf {
    std::fs::read_dir(cache)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("cached_cert_"))
        })
        .expect("a cached certificate file")
}

/// Sets a file back to `mode` when dropped, so a test leaves nothing read-only behind.
struct RestoreMode {
    path: PathBuf,
    mode: u32,
}

impl Drop for RestoreMode {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(self.mode));
    }
}

/// A node whose cache holds a preseeded certificate, with Pebble running behind its TLS port.
struct Node {
    _pebble: Pebble,
    _dir: tempfile::TempDir,
    accept: JoinHandle<std::io::Result<()>>,
    ctx: Arc<NodeCtx>,
    port: u16,
    domain: String,
    cache: PathBuf,
    root: Vec<u8>,
    serial_a: String,
}

/// `days`: how long the preseeded certificate is valid from now. `wrong_port`: Pebble validates
/// against a port where nothing listens, instead of the node's own port. `read_only_cache`: the
/// cached certificate file is read-only before the node starts, so its renewal cannot be stored.
async fn preseeded_node(
    pebble_bin: &Path,
    chall_bin: &Path,
    days: i64,
    wrong_port: bool,
    read_only_cache: bool,
) -> Node {
    let dir = tempfile::tempdir().unwrap();
    let ca = write_pki(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls_port = if wrong_port { free_port() } else { port };
    let pebble = start_on(dir.path(), pebble_bin, chall_bin, free_port(), tls_port).await;
    let (ctx, domain) = node_ctx();
    let cache = dir.path().join("cache");
    let preseeded = preseed(&cache, &domain, &pebble.directory, days).await;
    if read_only_cache {
        let file = cached_cert_path(&cache);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    let accept = serve(
        listener,
        ctx.clone(),
        acme_source(&domain, &cache, &pebble.directory, &ca),
    );
    // Before renewal the preseeded root issued the leaf; after it, Pebble's root does.
    let mut root = preseeded.root_pem.clone().into_bytes();
    root.extend(root_pem(&pebble).await);
    Node {
        _pebble: pebble,
        _dir: dir,
        accept,
        port,
        domain,
        cache,
        root,
        serial_a: preseeded.serial,
        ctx,
    }
}

/// T-B1: with an empty cache, the node orders a certificate and Pebble validates it through the
/// node's own TLS port. The served certificate verifies against Pebble's root and is the one
/// in the cache.
#[tokio::test(flavor = "multi_thread")]
async fn first_issuance_is_verified_by_the_pebble_root() {
    let Some((pebble_bin, chall_bin)) = bins() else {
        eprintln!("skipped: PEBBLE_BIN / PEBBLE_CHALLTESTSRV_BIN not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let ca = write_pki(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let pebble = start_on(dir.path(), &pebble_bin, &chall_bin, free_port(), port).await;
    let (ctx, domain) = node_ctx();
    let cache = dir.path().join("cache");
    let accept = serve(
        listener,
        ctx,
        acme_source(&domain, &cache, &pebble.directory, &ca),
    );
    let root = root_pem(&pebble).await;

    wait_for_cache(&cache, Duration::from_secs(90)).await;
    let served = served_serial(port, &domain, &root, Duration::from_secs(30)).await;
    wait_for_cached_serial(&cache, &served, Duration::from_secs(30)).await;
    assert!(cache_has(&cache, "cached_account_"), "account cached");
    assert!(!accept.is_finished(), "the accept task is still running");
}

/// T-B2 (core): a preseeded certificate that is due for renewal is replaced by a new one, while
/// the same listener keeps running and a connection opened before the replacement still works.
#[tokio::test(flavor = "multi_thread")]
async fn renewal_replaces_the_certificate_and_open_connections_keep_working() {
    let Some((pebble_bin, chall_bin)) = bins() else {
        eprintln!("skipped: PEBBLE_BIN / PEBBLE_CHALLTESTSRV_BIN not set");
        return;
    };
    let node = preseeded_node(&pebble_bin, &chall_bin, 25, false, false).await;
    // Handshake #1 gets the preseeded certificate. C0 stays open across the replacement.
    let (mut c0, leaf) =
        first_handshake(node.port, &node.domain, &node.root, Duration::from_secs(30)).await;
    assert_eq!(
        der_serial(&leaf),
        node.serial_a,
        "handshake #1 serves the preseeded certificate"
    );
    let serial_b = new_serial_within(
        node.port,
        &node.domain,
        &node.root,
        &node.serial_a,
        Duration::from_secs(90),
    )
    .await
    .expect("the certificate was replaced");
    assert_ne!(serial_b, node.serial_a);

    // C0 still works after the replacement.
    c0.write_all(
        format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            node.domain
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        let mut buf = [0u8; 4096];
        loop {
            match c0.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    assert!(
        out.starts_with(b"HTTP/1.1 200"),
        "C0 answers after the replacement: {}",
        String::from_utf8_lossy(&out)
    );

    // The cache holds the new certificate, and the accept task was never rebuilt.
    wait_for_cached_serial(&node.cache, &serial_b, Duration::from_secs(30)).await;
    assert!(
        !node.accept.is_finished(),
        "the accept task was not rebuilt"
    );

    // /healthz, over HTTP, reports the renewal: the expiry of the new certificate as the handshake
    // shows it, renewal ok, no failures, and a last success.
    let addr = health_addr(&node.ctx).await;
    let (_, leaf_b) = tls_handshake(node.port, &node.domain, &node.root)
        .await
        .unwrap();
    assert_eq!(der_serial(&leaf_b), serial_b);
    let want = iso_utc(der_not_after(&leaf_b));
    let f = healthz_until(addr, Duration::from_secs(30), |fields| {
        fields.get("cert_not_after") == Some(&want)
    })
    .await;
    assert_eq!(f["cert_renew"], "ok");
    assert_eq!(f["cert_failures"], "0");
    assert_ne!(f["cert_last_ok"], "never");
}

/// Negative control N1: a certificate that is not yet due for renewal (valid for 100 days) must
/// not be replaced. T-B2's replacement check has to fail for this input, or it proves nothing.
#[tokio::test(flavor = "multi_thread")]
async fn negative_n1_a_certificate_not_yet_due_is_not_replaced() {
    let Some((pebble_bin, chall_bin)) = bins() else {
        eprintln!("skipped: PEBBLE_BIN / PEBBLE_CHALLTESTSRV_BIN not set");
        return;
    };
    let node = preseeded_node(&pebble_bin, &chall_bin, 100, false, false).await;
    let (_c, leaf) =
        first_handshake(node.port, &node.domain, &node.root, Duration::from_secs(30)).await;
    assert_eq!(der_serial(&leaf), node.serial_a);
    let outcome = new_serial_within(
        node.port,
        &node.domain,
        &node.root,
        &node.serial_a,
        Duration::from_secs(20),
    )
    .await;
    assert!(
        outcome.is_err(),
        "a certificate not yet due must not be replaced: {outcome:?}"
    );
}

/// Negative control N2: Pebble validates against the wrong port. The challenge cannot succeed,
/// so the served serial must not change.
#[tokio::test(flavor = "multi_thread")]
async fn negative_n2_a_wrong_validation_port_leaves_the_certificate_in_place() {
    let Some((pebble_bin, chall_bin)) = bins() else {
        eprintln!("skipped: PEBBLE_BIN / PEBBLE_CHALLTESTSRV_BIN not set");
        return;
    };
    let node = preseeded_node(&pebble_bin, &chall_bin, 25, true, false).await;
    let (_c, leaf) =
        first_handshake(node.port, &node.domain, &node.root, Duration::from_secs(30)).await;
    assert_eq!(der_serial(&leaf), node.serial_a);
    let outcome = new_serial_within(
        node.port,
        &node.domain,
        &node.root,
        &node.serial_a,
        Duration::from_secs(20),
    )
    .await;
    assert!(
        outcome.is_err(),
        "validation against the wrong port must not replace the certificate: {outcome:?}"
    );
}

/// T-B3: while the directory is unreachable, renewal fails and the node keeps serving the
/// preseeded certificate and counts the failures. When the directory comes back, a later retry
/// gets the new certificate and the failure count returns to zero.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_renewal_keeps_serving_and_recovers_when_the_directory_returns() {
    let Some((pebble_bin, chall_bin)) = bins() else {
        eprintln!("skipped: PEBBLE_BIN / PEBBLE_CHALLTESTSRV_BIN not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let ca = write_pki(dir.path());
    // Pebble is not running yet, so the directory port has nothing listening.
    let acme_port = free_port();
    let directory = format!("https://127.0.0.1:{acme_port}/dir");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (ctx, domain) = node_ctx();
    let cache = dir.path().join("cache");
    let preseeded = preseed(&cache, &domain, &directory, 25).await;
    let accept = serve(
        listener,
        ctx.clone(),
        acme_source(&domain, &cache, &directory, &ca),
    );
    let addr = health_addr(&ctx).await;

    // The outage: renewal fails, and the node keeps serving the preseeded certificate.
    let deadline = Instant::now() + Duration::from_secs(60);
    while cert_failures(&ctx) == 0 {
        assert!(Instant::now() < deadline, "no renewal failure within 60 s");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let during = served_serial(
        port,
        &domain,
        preseeded.root_pem.as_bytes(),
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(
        during, preseeded.serial,
        "during the outage the node serves the cached certificate"
    );
    assert!(!accept.is_finished(), "the accept task is still running");
    // /healthz during the outage: renewal is retrying, and the last error is a closed class.
    let f = healthz_fields(&healthz(addr).await);
    assert_eq!(f["cert_renew"], "retrying");
    assert_eq!(f["cert_last_error"], "acme_error");

    // The directory comes back. The next retry (1, 2, 4 ... s apart) gets the new certificate.
    let pebble = start_on(dir.path(), &pebble_bin, &chall_bin, acme_port, port).await;
    // Trust both roots: the outage certificate is the preseeded one, the new one is Pebble's.
    let mut root = preseeded.root_pem.clone().into_bytes();
    root.extend(root_pem(&pebble).await);
    let after = new_serial_within(
        port,
        &domain,
        &root,
        &preseeded.serial,
        Duration::from_secs(90),
    )
    .await
    .expect("renewal recovers once the directory answers");
    assert_ne!(after, preseeded.serial);
    let deadline = Instant::now() + Duration::from_secs(30);
    while cert_failures(&ctx) != 0 {
        assert!(
            Instant::now() < deadline,
            "cert_failures did not return to 0"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    wait_for_cached_serial(&cache, &after, Duration::from_secs(30)).await;
    // After the recovery the last error is cleared.
    let f = healthz_fields(&healthz(addr).await);
    assert_eq!(f["cert_last_error"], "none");
    assert_eq!(f["cert_failures"], "0");
}

/// Reads until the peer closes the connection (or errors).
async fn drain_to_eof(s: &mut TcpStream) {
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

/// A ClientHello that offers only `acme-tls/1` for `domain`, as the validator sends.
fn client_hello(domain: &str) -> Vec<u8> {
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let name = ServerName::try_from(domain.to_string()).unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
    let mut out = Vec::new();
    conn.write_tls(&mut out).unwrap();
    out
}

/// Accepts every connection Pebble's validator opens (it validates from several vantage points,
/// three by default) and reports each arrival on `entered`. Each one is held until `release`
/// turns true, then forwarded to the node.
async fn relay(
    listener: TcpListener,
    node_port: u16,
    entered: mpsc::UnboundedSender<()>,
    release: watch::Receiver<bool>,
) {
    while let Ok((mut from, _)) = listener.accept().await {
        let _ = entered.send(());
        let mut release = release.clone();
        tokio::spawn(async move {
            let _ = release.wait_for(|go| *go).await;
            if let Ok(mut to) = TcpStream::connect(("127.0.0.1", node_port)).await {
                let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
            }
        });
    }
}

/// T-C1: while a TLS-ALPN-01 challenge is pending (its certificate is attached), a client that
/// sends a ClientHello and then goes silent must be closed by the handshake timeout, so it
/// cannot hold a connection slot open for ever. The validation still completes afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_challenge_connection_is_closed_by_the_handshake_timeout() {
    let Some((pebble_bin, chall_bin)) = bins() else {
        eprintln!("skipped: PEBBLE_BIN / PEBBLE_CHALLTESTSRV_BIN not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let ca = write_pki(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Pebble's validator reaches the node through a relay that holds its connection until the
    // test releases it, so the challenge stays pending for as long as the test needs.
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_port = relay_listener.local_addr().unwrap().port();
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = watch::channel(false);
    tokio::spawn(relay(relay_listener, port, entered_tx, release_rx));
    let pebble = start_on(dir.path(), &pebble_bin, &chall_bin, free_port(), relay_port).await;
    let (ctx, domain) = node_ctx();
    let cache = dir.path().join("cache");
    let _accept = serve(
        listener,
        ctx,
        acme_source(&domain, &cache, &pebble.directory, &ca),
    );

    // 1. The validator has connected: the challenge is pending and its certificate is attached.
    tokio::time::timeout(Duration::from_secs(60), entered_rx.recv())
        .await
        .expect("the validator connects within 60 s")
        .expect("the relay is running");
    // 2. A client sends an acme-tls/1 ClientHello for the node name, then goes silent.
    let mut silent = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    silent.write_all(&client_hello(&domain)).await.unwrap();
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), silent.read_exact(&mut first))
        .await
        .expect("the node answers the ClientHello")
        .unwrap();
    assert_eq!(
        first[0], 0x16,
        "the challenge certificate is attached: a handshake record, not an alert"
    );
    // 3. The validator goes through, and the order completes.
    let _ = release_tx.send(true);
    wait_for_cache(&cache, Duration::from_secs(90)).await;
    // 4. The silent connection is closed by the handshake timeout (10 s), not held open.
    tokio::time::timeout(Duration::from_secs(15), drain_to_eof(&mut silent))
        .await
        .expect("the silent challenge connection was closed within 15 s");
    // 5. The node serves a normal client again.
    let root = root_pem(&pebble).await;
    let _ = served_serial(port, &domain, &root, Duration::from_secs(10)).await;
}

/// Cache write failure: the renewal succeeds in memory, its cache write fails because the cached
/// certificate file is read-only, and the node keeps serving the new certificate. The failure is
/// recorded in the status (`cache_error`); `/healthz` does not show it.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_cache_write_is_recorded_and_service_continues() {
    let Some((pebble_bin, chall_bin)) = bins() else {
        eprintln!("skipped: PEBBLE_BIN / PEBBLE_CHALLTESTSRV_BIN not set");
        return;
    };
    // Read-only before the node starts, so the write of the renewed certificate fails. A read-only
    // directory alone would not do it: an existing file can still be rewritten.
    let node = preseeded_node(&pebble_bin, &chall_bin, 25, false, true).await;
    let _restore = RestoreMode {
        path: cached_cert_path(&node.cache),
        mode: 0o644,
    };
    let serial_b = new_serial_within(
        node.port,
        &node.domain,
        &node.root,
        &node.serial_a,
        Duration::from_secs(90),
    )
    .await
    .expect("the renewed certificate is served although the cache write fails");
    // The service is not interrupted: a new handshake gets the renewed certificate.
    let (_c, leaf) = tls_handshake(node.port, &node.domain, &node.root)
        .await
        .unwrap();
    assert_eq!(der_serial(&leaf), serial_b);
    // The failed write is recorded; the cache file still holds the certificate from before.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !node.ctx.cert_status.cache_error() {
        assert!(
            Instant::now() < deadline,
            "the failed cache write was not recorded"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        cached_serial(&node.cache).as_deref(),
        Some(node.serial_a.as_str())
    );
    assert!(!node.accept.is_finished(), "the accept task keeps running");
    // /healthz must not report the window of the certificate before the failed write (J1263). The
    // cache cannot give the dates of the new certificate, so the dates show as unknown.
    let addr = health_addr(&node.ctx).await;
    let f = healthz_until(addr, Duration::from_secs(30), |fields| {
        fields.get("cert_not_after").map(String::as_str) == Some("unknown")
    })
    .await;
    assert_eq!(
        f["cert_not_after"], "unknown",
        "the old window is still reported"
    );
    assert_eq!(
        f["cert_renew_at"], "unknown",
        "the old renewal date is still reported"
    );
}

/// `/healthz` over HTTP, without Pebble: the existing fields are unchanged, and the certificate
/// fields follow them on the same line.
#[tokio::test(flavor = "multi_thread")]
async fn healthz_over_http_keeps_the_old_fields_and_adds_the_certificate_fields() {
    let (ctx, _domain) = node_ctx();
    let status = &ctx.cert_status;
    let day = conet_node::cert_status::DAY;
    let now = unix_now();
    status.set_mode(conet_node::cert_status::Mode::Alpn);
    status.set_window(now + 60 * day, now + 30 * day);
    status.renewed(now);
    let body = healthz(health_addr(&ctx).await).await;
    assert!(body.starts_with("ok "), "{body}");
    let f = healthz_fields(&body);
    for key in [
        "nodes",
        "listens",
        "mailbox_damaged",
        "mailbox_read_errors",
        "cert",
        "cert_not_after",
        "cert_days_left",
        "cert_renew_at",
        "cert_renew",
        "cert_failures",
        "cert_last_ok",
        "cert_last_error",
        "cert_alert",
        "acme_task",
    ] {
        assert!(f.contains_key(key), "{key} is missing: {body}");
    }
    assert_eq!(f["cert"], "alpn");
    assert_eq!(f["cert_renew"], "ok");
    assert_eq!(f["cert_failures"], "0");
    assert_eq!(f["acme_task"], "running");
}
