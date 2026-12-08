//! Pebble (Let's Encrypt's test CA) and pebble-challtestsrv (its mock DNS), shared by the ACME
//! tests. Both are real binaries named by `PEBBLE_BIN` and `PEBBLE_CHALLTESTSRV_BIN`; nothing
//! here reaches a real CA or a real DNS server.
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Pebble binaries from the environment. Locally a missing binary skips the test; with `CI` set
/// it fails instead, so CI can never pass without running the test (decision D12).
pub fn bins() -> Option<(PathBuf, PathBuf)> {
    match (
        std::env::var_os("PEBBLE_BIN"),
        std::env::var_os("PEBBLE_CHALLTESTSRV_BIN"),
    ) {
        (Some(pebble), Some(chall)) => Some((pebble.into(), chall.into())),
        _ if std::env::var_os("CI").is_some() => {
            panic!("CI is set but PEBBLE_BIN or PEBBLE_CHALLTESTSRV_BIN is missing")
        }
        _ => None,
    }
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Kids(Vec<Child>);

impl Drop for Kids {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// A running Pebble and its mock DNS. Dropping it stops both processes.
pub struct Pebble {
    _kids: Kids,
    /// The ACME directory URL.
    pub directory: String,
    /// The CA that signs Pebble's HTTPS certificate; the trust anchor for the directory.
    pub ca_pem: PathBuf,
    /// Pebble's management API; `{management}/roots/0` is the root that issues certificates.
    pub management: String,
    /// challtestsrv's management API.
    pub chall_mgmt: String,
}

/// Writes the test PKI for Pebble's HTTPS into `dir` (`ca.pem`, `leaf.pem`, `leaf.key`) and
/// returns the path of `ca.pem`. Must run before `start_on`.
pub fn write_pki(dir: &Path) -> PathBuf {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "pebble test root");
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let ca_pem = dir.join("ca.pem");
    std::fs::write(&ca_pem, ca_cert.pem()).unwrap();
    std::fs::write(dir.join("leaf.pem"), leaf.pem()).unwrap();
    std::fs::write(dir.join("leaf.key"), leaf_key.serialize_pem()).unwrap();
    ca_pem
}

/// Pebble and the mock DNS on random ports, with a random TLS-ALPN-01 port (DNS-01 tests).
pub async fn start(dir: &Path, pebble: &Path, chall: &Path) -> Pebble {
    write_pki(dir);
    start_on(dir, pebble, chall, free_port(), free_port()).await
}

/// Pebble on the ACME port `acme`, validating TLS-ALPN-01 against `tls_port` (its `tlsPort`), with
/// authorization reuse off. `write_pki` must have run for `dir`. Waits until the directory answers,
/// or gives up after 10 s.
pub async fn start_on(dir: &Path, pebble: &Path, chall: &Path, acme: u16, tls_port: u16) -> Pebble {
    start_on_with_authz_reuse(dir, pebble, chall, acme, tls_port, 0).await
}

/// As `start_on`, with Pebble's `PEBBLE_AUTHZREUSE` set to `reuse` (percent, 0 to 100): the share
/// of new orders for which Pebble reuses a valid authorization.
pub async fn start_on_with_authz_reuse(
    dir: &Path,
    pebble: &Path,
    chall: &Path,
    acme: u16,
    tls_port: u16,
    reuse: u8,
) -> Pebble {
    let (mgmt, dns, chall_mgmt) = (free_port(), free_port(), free_port());
    let cfg = serde_json::json!({"pebble": {
        "listenAddress": format!("127.0.0.1:{acme}"),
        "managementListenAddress": format!("127.0.0.1:{mgmt}"),
        "certificate": dir.join("leaf.pem"),
        "privateKey": dir.join("leaf.key"),
        "httpPort": free_port(),
        "tlsPort": tls_port,
        "ocspResponderURL": "",
        "externalAccountBindingRequired": false
    }});
    std::fs::write(dir.join("pebble.json"), cfg.to_string()).unwrap();
    let c = Command::new(chall)
        .args([
            "-dnsserver",
            &format!("127.0.0.1:{dns}"),
            "-management",
            &format!("127.0.0.1:{chall_mgmt}"),
            "-http01",
            "",
            "-https01",
            "",
            "-tlsalpn01",
            "",
            "-doh",
            "",
            // Validators must reach the node on 127.0.0.1 only: no AAAA answer, so no ::1.
            "-defaultIPv4",
            "127.0.0.1",
            "-defaultIPv6",
            "",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let p = Command::new(pebble)
        .args(["-config"])
        .arg(dir.join("pebble.json"))
        .args(["-dnsserver", &format!("127.0.0.1:{dns}")])
        .env("PEBBLE_VA_NOSLEEP", "1")
        .env("PEBBLE_WFE_NONCEREJECT", "0")
        // Pebble reuses a valid authorization for a new order by default. A reused authorization
        // sends no TXT record, so TXT-count assertions would wait for a challenge that never comes.
        .env("PEBBLE_AUTHZREUSE", reuse.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let kids = Kids(vec![c, p]);
    let ca_pem = dir.join("ca.pem");
    let http = client(&ca_pem);
    let directory = format!("https://127.0.0.1:{acme}/dir");
    for _ in 0..100 {
        if http.get(&directory).send().await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Pebble {
        _kids: kids,
        directory,
        ca_pem,
        management: format!("https://127.0.0.1:{mgmt}"),
        chall_mgmt: format!("http://127.0.0.1:{chall_mgmt}"),
    }
}

/// An HTTPS client that trusts only the CA in `ca_pem`.
pub fn client(ca_pem: &Path) -> reqwest::Client {
    let ca = reqwest::Certificate::from_pem(&std::fs::read(ca_pem).unwrap()).unwrap();
    reqwest::Client::builder()
        .tls_certs_only([ca])
        .build()
        .unwrap()
}

/// The PEM of the root that issues Pebble's certificates.
pub async fn root_pem(p: &Pebble) -> Vec<u8> {
    client(&p.ca_pem)
        .get(format!("{}/roots/0", p.management))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec()
}
