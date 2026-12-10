//! RNV-15 dual-stack admission: IPv4 clients against `[::]` listeners must share the same
//! node/client quotas after `IpAddr::to_canonical` (A+), including the TLS accept path (D2).
use conet_node::limits::{IpLimiter, IpPolicy};
use conet_node::route::RouteTable;
use conet_node::server::{self, NodeCtx};
use conet_node::store::MemoryStore;
use conet_node::tls::{self, TlsSource};
use serde_json::Value;
use si_crypto::eth::EthKey;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn golden() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/vectors/golden.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn tight_client_policy() -> IpPolicy {
    IpPolicy {
        client_max_conns: 2,
        node_max_conns: 32,
        client_rate: 0.0,
        client_burst: 2.0,
    }
}

async fn start_plain(register_loopback_as_node: bool) -> SocketAddr {
    let g = golden();
    let (k, id) = si_core::node::load_route(
        g["keys"]["nodeA"]["armoredPrivate"].as_str().unwrap(),
        g["keys"]["nodeA"]["passphrase"].as_str().unwrap(),
    )
    .unwrap();
    let wallet = || {
        Arc::new(EthKey::from_hex(g["wallets"]["nodeA"]["privateKey"].as_str().unwrap()).unwrap())
    };
    let listener = TcpListener::bind("[::]:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let routes = Arc::new(RouteTable::new(&id, Duration::from_secs(600)));
    if register_loopback_as_node {
        routes.replace_nodes([(id.clone(), "127.0.0.1:80".parse().unwrap())]);
    }
    let mut ctx = NodeCtx::new(
        id,
        Arc::new(k),
        wallet(),
        wallet(),
        routes,
        Arc::new(MemoryStore::default()),
    );
    ctx.ip_limiter = IpLimiter::new(tight_client_policy());
    tokio::spawn(server::serve(listener, Arc::new(ctx)));
    addr
}

async fn get_root(connect: SocketAddr) -> Option<u16> {
    let mut s = match TcpStream::connect(connect).await {
        Ok(s) => s,
        Err(_) => return None,
    };
    if s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .is_err()
    {
        return None;
    }
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    if out.is_empty() {
        return None;
    }
    let t = String::from_utf8_lossy(&out);
    t.split(' ').nth(1).and_then(|x| x.parse().ok())
}

/// Probe whether this OS dual-stack listener reports IPv4 peers as `::ffff:…`.
async fn observes_ipv4_mapped() -> bool {
    let probe = TcpListener::bind("[::]:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    let connect_to = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), addr.port());
    let join = tokio::spawn(async move {
        let (_s, peer) = probe.accept().await.unwrap();
        peer
    });
    let _c = TcpStream::connect(connect_to).await.unwrap();
    let peer = join.await.unwrap();
    matches!(peer.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

#[tokio::test(flavor = "multi_thread")]
async fn dual_stack_tcp_listener_admits_ipv4_node_above_client_limits() {
    let addr = start_plain(true).await;
    let mapped = observes_ipv4_mapped().await;
    #[cfg(target_os = "linux")]
    assert!(
        mapped,
        "Linux dual-stack TCP accept must observe ::ffff:127.0.0.1 (check net.ipv6.bindv6only=0)"
    );
    #[cfg(not(target_os = "linux"))]
    if !mapped {
        eprintln!("note: non-Linux OS did not return ::ffff:127.0.0.1 for IPv4->[::] TCP accept");
    }
    let connect = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), addr.port());
    let mut ok = 0usize;
    for _ in 0..10 {
        if get_root(connect).await == Some(200) {
            ok += 1;
        }
    }
    assert_eq!(ok, 10, "node IPv4 must clear client_burst/client_max_conns");

    let barrier = Arc::new(tokio::sync::Barrier::new(6));
    let mut handles = Vec::new();
    for _ in 0..5 {
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            let mut s = match TcpStream::connect(connect).await {
                Ok(s) => s,
                Err(_) => return None,
            };
            barrier.wait().await;
            if s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
                .await
                .is_err()
            {
                return None;
            }
            let mut out = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
            if out.is_empty() {
                return None;
            }
            let t = String::from_utf8_lossy(&out);
            t.split(' ').nth(1).and_then(|x| x.parse().ok())
        }));
    }
    barrier.wait().await;
    let mut concurrent_ok = 0usize;
    for h in handles {
        if h.await.unwrap() == Some(200) {
            concurrent_ok += 1;
        }
    }
    assert_eq!(concurrent_ok, 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn dual_stack_tcp_listener_still_rate_limits_non_node_ipv4_client() {
    let addr = start_plain(false).await;
    let connect = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), addr.port());
    let mut statuses = Vec::new();
    for _ in 0..5 {
        statuses.push(get_root(connect).await);
    }
    assert_eq!(statuses[0], Some(200));
    assert_eq!(statuses[1], Some(200));
    for s in &statuses[2..] {
        assert!(
            s.is_none(),
            "non-node must be silently dropped after burst: {s:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dual_stack_tls_listener_admits_ipv4_node_above_client_limits() {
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

    // Node path: loopback registered.
    let lt = TcpListener::bind("[::]:0").await.unwrap();
    let tls_addr = lt.local_addr().unwrap();
    let routes = Arc::new(RouteTable::new(&id, Duration::from_secs(600)));
    routes.replace_nodes([(id.clone(), "127.0.0.1:80".parse().unwrap())]);
    let mut ctx = NodeCtx::new(
        id.clone(),
        Arc::new(k),
        wallet(),
        wallet(),
        routes,
        Arc::new(MemoryStore::default()),
    );
    ctx.ip_limiter = IpLimiter::new(tight_client_policy());
    let domain = tls::node_domain(&id);
    let ck = rcgen::generate_simple_self_signed(vec![domain.clone()]).unwrap();
    let (cert_pem, key_pem) = (ck.cert.pem(), ck.signing_key.serialize_pem());
    tokio::spawn(tls::serve_tls(
        lt,
        Arc::new(ctx),
        TlsSource::Static {
            cert_pem: cert_pem.clone().into_bytes(),
            key_pem: key_pem.clone().into_bytes(),
        },
    ));

    async fn tls_get(addr: SocketAddr, domain: &str, cert_pem: &str) -> Option<u16> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, ServerName};
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap())
            .unwrap();
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connect = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), addr.port());
        let tcp = TcpStream::connect(connect).await.ok()?;
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from(domain.to_string()).unwrap(), tcp)
            .await
            .ok()?;
        tls.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut out)).await;
        if out.is_empty() {
            return None;
        }
        let t = String::from_utf8_lossy(&out);
        t.split(' ').nth(1).and_then(|x| x.parse().ok())
    }

    for _ in 0..5 {
        assert_eq!(tls_get(tls_addr, &domain, &cert_pem).await, Some(200));
    }

    // Non-node path: fresh listener, no loopback in the route table.
    let (k2, id2) = si_core::node::load_route(
        g["keys"]["nodeA"]["armoredPrivate"].as_str().unwrap(),
        g["keys"]["nodeA"]["passphrase"].as_str().unwrap(),
    )
    .unwrap();
    let lt2 = TcpListener::bind("[::]:0").await.unwrap();
    let tls_addr2 = lt2.local_addr().unwrap();
    let routes2 = Arc::new(RouteTable::new(&id2, Duration::from_secs(600)));
    let mut ctx2 = NodeCtx::new(
        id2.clone(),
        Arc::new(k2),
        wallet(),
        wallet(),
        routes2,
        Arc::new(MemoryStore::default()),
    );
    ctx2.ip_limiter = IpLimiter::new(tight_client_policy());
    let domain2 = tls::node_domain(&id2);
    let ck2 = rcgen::generate_simple_self_signed(vec![domain2.clone()]).unwrap();
    let (cert_pem2, key_pem2) = (ck2.cert.pem(), ck2.signing_key.serialize_pem());
    tokio::spawn(tls::serve_tls(
        lt2,
        Arc::new(ctx2),
        TlsSource::Static {
            cert_pem: cert_pem2.clone().into_bytes(),
            key_pem: key_pem2.into_bytes(),
        },
    ));
    assert_eq!(tls_get(tls_addr2, &domain2, &cert_pem2).await, Some(200));
    assert_eq!(tls_get(tls_addr2, &domain2, &cert_pem2).await, Some(200));
    assert!(tls_get(tls_addr2, &domain2, &cert_pem2).await.is_none());
}

#[tokio::test]
async fn dual_stack_udp_recv_from_observes_ipv4_mapped_and_canonicalizes() {
    let sock = UdpSocket::bind("[::]:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dest = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), addr.port());
    client.send_to(b"ping", dest).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, src) = sock.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping");
    let canonical = src.ip().to_canonical();
    assert_eq!(canonical, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    match src.ip() {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
            assert_eq!(v6.to_ipv4_mapped().unwrap(), std::net::Ipv4Addr::LOCALHOST);
            sock.send_to(b"pong", src).await.expect("sendto mapped src");
            let mut rbuf = [0u8; 16];
            let (rn, _) = client.recv_from(&mut rbuf).await.unwrap();
            assert_eq!(&rbuf[..rn], b"pong");
            let v4_peer = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), src.port());
            let err = sock
                .send_to(b"x", v4_peer)
                .await
                .expect_err("rewriting dual-stack IPv6 socket peer to pure V4 must fail sendto");
            let _ = err;
        }
        other => {
            #[cfg(target_os = "linux")]
            panic!("Linux dual-stack UDP recv_from must observe ::ffff:127.0.0.1, got {other}");
            #[cfg(not(target_os = "linux"))]
            {
                eprintln!(
                    "note: OS UDP recv_from returned {other} instead of ::ffff:127.0.0.1; \
                     to_canonical() still yields 127.0.0.1 (common on macOS / bindv6only=1)"
                );
                sock.send_to(b"pong", src)
                    .await
                    .expect("sendto original src");
            }
        }
    }
}
