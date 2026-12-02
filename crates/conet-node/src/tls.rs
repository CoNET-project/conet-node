//! HTTPS listener with in-process ACME (decision Q13): each node gets a certificate for
//! `{routeKeyID}.conet.network`, so nothing else (no certbot, no sudo, issue S4) is involved.
//! Browsers on HTTPS pages, browser SIs in particular, can only reach nodes this way. Behaviour
//! is identical to :80. Two ACME modes (Q74): TLS-ALPN-01 for a node that holds :443, DNS-01
//! through the DNS daemon (`acme_dns`, W42) for nodes on any other port.
use crate::server::{handle, NodeCtx};
use futures_util::StreamExt;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use rustls_acme::caches::DirCache;
use rustls_acme::{is_tls_alpn_challenge, AcmeConfig};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, info, warn};

pub enum TlsSource {
    /// Let's Encrypt via TLS-ALPN-01. `cache` keeps the account and certificate across restarts,
    /// so a restart never re-issues (rate limits).
    Acme {
        domain: String,
        cache: PathBuf,
        contact: Vec<String>,
        production: bool,
    },
    /// DNS-01 through the project's DNS daemon; any port.
    Dns01 {
        opts: crate::acme_dns::Dns01Opts,
        daemon: crate::acme_dns::DnsDaemon,
    },
    /// Fixed PEM files (tests, local networks).
    Static { cert_pem: Vec<u8>, key_pem: Vec<u8> },
}

/// Default certificate name: the route key ID, as live SI uses (`{keyID}.conet.network`).
pub fn node_domain(route_key_id: &str) -> String {
    format!("{}.conet.network", route_key_id.to_ascii_lowercase())
}

fn static_config(cert_pem: &[u8], key_pem: &[u8]) -> std::io::Result<Arc<ServerConfig>> {
    let bad = |e: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, e);
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| bad(e.to_string()))?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| bad(e.to_string()))?;
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| bad(e.to_string()))?;
    Ok(Arc::new(cfg))
}

/// Server config that serves whatever certificate the DNS-01 task has put in `slot`.
pub fn dns01_config(slot: Arc<crate::acme_dns::CertSlot>) -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(slot);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

pub async fn serve_tls(
    listener: TcpListener,
    ctx: Arc<NodeCtx>,
    src: TlsSource,
) -> std::io::Result<()> {
    prepare_tls(listener, ctx, src)?.await
}

/// Validate TLS setup before returning an accept loop to the managed caller.
pub fn prepare_tls(
    listener: TcpListener,
    ctx: Arc<NodeCtx>,
    src: TlsSource,
) -> std::io::Result<impl std::future::Future<Output = std::io::Result<()>>> {
    let (default_cfg, challenge_cfg) = match src {
        TlsSource::Static { cert_pem, key_pem } => (static_config(&cert_pem, &key_pem)?, None),
        TlsSource::Acme {
            domain,
            cache,
            contact,
            production,
        } => {
            let mut state = AcmeConfig::new([domain.clone()])
                .contact(contact.into_iter().map(|c| format!("mailto:{c}")))
                .cache(DirCache::new(cache))
                .directory_lets_encrypt(production)
                .state();
            let challenge = state.challenge_rustls_config();
            let default = state.default_rustls_config();
            tokio::spawn(async move {
                while let Some(ev) = state.next().await {
                    match ev {
                        Ok(ok) => info!(?ok, "acme"),
                        Err(err) => warn!(%err, "acme"),
                    }
                }
            });
            info!(%domain, production, "acme certificate management started");
            (default, Some(challenge))
        }
        TlsSource::Dns01 { opts, daemon } => {
            let slot = Arc::new(crate::acme_dns::CertSlot::default());
            info!(domain = %opts.domain, "acme dns-01 certificate management started");
            tokio::spawn(crate::acme_dns::run(opts, daemon, slot.clone()));
            (dns01_config(slot), None)
        }
    };
    Ok(accept_tls(listener, ctx, default_cfg, challenge_cfg))
}

async fn accept_tls(
    listener: TcpListener,
    ctx: Arc<NodeCtx>,
    default_cfg: Arc<ServerConfig>,
    challenge_cfg: Option<Arc<ServerConfig>>,
) -> std::io::Result<()> {
    let slots = Arc::new(Semaphore::new(ctx.max_connections));
    loop {
        let (tcp, peer) = listener.accept().await?;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let Some(slot) = ctx
            .ip_limiter
            .admit(peer.ip(), ctx.routes.is_node_ip(peer.ip()))
        else {
            continue;
        };
        let (ctx, default_cfg, challenge_cfg) =
            (ctx.clone(), default_cfg.clone(), challenge_cfg.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _slot = slot;
            let _ = tcp.set_nodelay(true);
            let start = match tokio::time::timeout(
                Duration::from_secs(10),
                LazyConfigAcceptor::new(Default::default(), tcp),
            )
            .await
            {
                Ok(Ok(s)) => s,
                _ => return,
            };
            if is_tls_alpn_challenge(&start.client_hello()) {
                if let Some(cfg) = challenge_cfg {
                    debug!("tls-alpn-01 validation");
                    if let Ok(mut s) = start.into_stream(cfg).await {
                        let _ = s.shutdown().await;
                    }
                }
                return;
            }
            match tokio::time::timeout(Duration::from_secs(10), start.into_stream(default_cfg))
                .await
            {
                Ok(Ok(tls)) => handle(Box::new(tls), peer, ctx).await,
                _ => debug!("tls handshake failed"),
            }
        });
    }
}
