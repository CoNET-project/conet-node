//! HTTPS listener with in-process ACME (decision Q13): each node gets a certificate for
//! `{routeKeyID}.conet.network` itself, so nothing else (no sudo, issue S4) is involved.
//! conet-node 不使用 certbot；从 TS 接管的主机可能残留 certbot 定时任务，须按 certbot-retire 停用。
//! Browsers on HTTPS pages, browser SIs in particular, can only reach nodes this way. Behaviour
//! is identical to :80. Two ACME modes (Q74): TLS-ALPN-01 for a node that holds :443, DNS-01
//! through the DNS daemon (`acme_dns`, W42) for nodes on any other port.
use crate::acme_dns::run_with_status;
use crate::cert_status::{self, CertStatus, FailureClass, Mode};
use crate::server::{handle, NodeCtx};
use futures_util::StreamExt;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use rustls_acme::caches::DirCache;
#[cfg(feature = "test-fault")]
use rustls_acme::rustls::{ClientConfig, RootCertStore};
use rustls_acme::{
    is_tls_alpn_challenge, AcmeConfig, AcmeState, CertCache, EventError, EventOk, OrderError,
};
#[cfg(feature = "test-fault")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, error, info, warn};

pub enum TlsSource {
    /// Let's Encrypt via TLS-ALPN-01. `cache` keeps the account and certificate across restarts,
    /// so a restart never re-issues (rate limits).
    Acme {
        domain: String,
        cache: PathBuf,
        contact: Vec<String>,
        production: bool,
        /// ACME directory URL. None = Let's Encrypt (production or staging, by `production`).
        /// Only test-fault builds set it; release builds always pass None.
        directory: Option<String>,
        /// PEM file of the CA that signs the directory's HTTPS (test servers only).
        directory_root: Option<PathBuf>,
    },
    /// DNS-01 through the project's DNS daemon; any port.
    Dns01 {
        opts: crate::acme_dns::Dns01Opts,
        daemon: crate::acme_dns::DnsDaemon,
    },
    /// Fixed PEM files (tests, local networks).
    Static { cert_pem: Vec<u8>, key_pem: Vec<u8> },
}

/// Timeouts on the accept path. `Default` is the production setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsTimeouts {
    /// Reading the ClientHello, for every connection.
    pub client_hello: Duration,
    /// The TLS handshake, for an ACME challenge connection and for a normal connection.
    pub handshake: Duration,
    /// Closing an ACME challenge connection after it was answered.
    pub shutdown: Duration,
}

impl Default for TlsTimeouts {
    fn default() -> Self {
        Self {
            client_hello: Duration::from_secs(10),
            handshake: Duration::from_secs(10),
            shutdown: Duration::from_secs(3),
        }
    }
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

/// Client TLS settings for the ACME directory, trusting the PEM roots in `root` only.
#[cfg(feature = "test-fault")]
fn directory_client_config(root: &Path) -> std::io::Result<Arc<ClientConfig>> {
    let bad = |e: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, e);
    let pem = std::fs::read(root)?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|e| bad(e.to_string()))?;
        roots.add(cert).map_err(|e| bad(e.to_string()))?;
    }
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// The ACME directory's class, for logs. A custom URL may carry credentials, so only the class is
/// logged, never the URL itself.
fn directory_class(url: &str) -> &'static str {
    if url == crate::acme_dns::LETS_ENCRYPT {
        "letsencrypt-production"
    } else if url == crate::acme_dns::LETS_ENCRYPT_STAGING {
        "letsencrypt-staging"
    } else {
        "custom"
    }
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
    prepare_tls_with(listener, ctx, src, TlsTimeouts::default())
}

/// `prepare_tls` with explicit accept-path timeouts (tests shorten them).
pub fn prepare_tls_with(
    listener: TcpListener,
    ctx: Arc<NodeCtx>,
    src: TlsSource,
    timeouts: TlsTimeouts,
) -> std::io::Result<impl std::future::Future<Output = std::io::Result<()>>> {
    let status = ctx.cert_status.clone();
    tokio::spawn(heartbeat(status.clone()));
    let (default_cfg, challenge_cfg) = match src {
        TlsSource::Static { cert_pem, key_pem } => {
            let cfg = static_config(&cert_pem, &key_pem)?;
            status.set_mode(Mode::Static);
            // Fixed files are not renewed here: renewal is due when they expire.
            if let Some(w) = cert_status::leaf_window(&cert_pem) {
                status.set_window(w.not_after, w.not_after);
            }
            (cfg, None)
        }
        TlsSource::Acme {
            domain,
            cache,
            contact,
            production,
            directory,
            directory_root,
        } => {
            status.set_mode(Mode::Alpn);
            #[cfg(feature = "test-fault")]
            let directory_url: String = match directory {
                Some(url) => url,
                None if production => crate::acme_dns::LETS_ENCRYPT.to_string(),
                None => crate::acme_dns::LETS_ENCRYPT_STAGING.to_string(),
            };
            // Release builds have no directory override; the field is always None there.
            #[cfg(not(feature = "test-fault"))]
            let directory_url: String = {
                let _ = directory;
                if production {
                    crate::acme_dns::LETS_ENCRYPT.to_string()
                } else {
                    crate::acme_dns::LETS_ENCRYPT_STAGING.to_string()
                }
            };
            let log_class = directory_class(&directory_url);
            let log_cache = cache.display().to_string();
            let acme = AcmeConfig::new([domain.clone()])
                .contact(contact.into_iter().map(|c| format!("mailto:{c}")))
                .cache(DirCache::new(cache.clone()))
                .directory(&directory_url);
            #[cfg(feature = "test-fault")]
            let acme = match &directory_root {
                Some(root) => acme.client_tls_config(directory_client_config(root)?),
                None => acme,
            };
            #[cfg(not(feature = "test-fault"))]
            let _ = directory_root;
            let state = acme.state();
            let challenge = state.challenge_rustls_config();
            let default = state.default_rustls_config();
            let names = vec![domain.clone()];
            let observer = follow_acme(
                state,
                DirCache::new(cache),
                names,
                directory_url,
                log_cache.clone(),
                status.clone(),
            );
            supervise("acme-tls-alpn01", tokio::spawn(observer), status.clone());
            info!(
                %domain,
                production,
                cache_dir = %log_cache,
                directory = log_class,
                "acme certificate management started"
            );
            (default, Some(challenge))
        }
        TlsSource::Dns01 { opts, daemon } => {
            status.set_mode(Mode::Dns01);
            let slot = Arc::new(crate::acme_dns::CertSlot::default());
            info!(domain = %opts.domain, "acme dns-01 certificate management started");
            let task = run_with_status(opts, daemon, slot.clone(), status.clone());
            supervise("acme-dns01", tokio::spawn(task), status.clone());
            (dns01_config(slot), None)
        }
    };
    Ok(accept_tls(
        listener,
        ctx,
        default_cfg,
        challenge_cfg,
        timeouts,
    ))
}

/// Follows rustls-acme's events and keeps the certificate status current. Dates come from the
/// cache file, the only place the served certificate is stored; keys and error text are not logged.
async fn follow_acme(
    mut state: AcmeState<std::io::Error, std::io::Error>,
    cache: DirCache<PathBuf>,
    names: Vec<String>,
    directory_url: String,
    cache_dir: String,
    status: Arc<CertStatus>,
) {
    while let Some(ev) = state.next().await {
        let now = cert_status::unix_now();
        match ev {
            Ok(EventOk::DeployedCachedCert) => {
                read_back(&cache, &names, &directory_url, &status, "cached").await;
            }
            Ok(EventOk::DeployedNewCert) => {
                status.renewed(now);
                info!("acme: new certificate issued");
            }
            Ok(EventOk::CertCacheStore) => {
                status.cache_write_succeeded();
                read_back(&cache, &names, &directory_url, &status, "stored").await;
            }
            Ok(EventOk::AccountCacheStore) => debug!("acme: account cached"),
            Err(EventError::Order(err)) => order_failed(&status, order_class(&err), now),
            Err(EventError::NewCertParse(_)) => {
                let n = status.failed(FailureClass::AcmeError);
                warn!(
                    consecutive_failures = n,
                    "acme: issued certificate unreadable"
                );
            }
            Err(EventError::CertCacheStore(_)) => {
                // The new certificate is already served from memory; only the cache copy is missing.
                status.cache_write_failed();
                status.forget_window();
                warn!(
                    class = "cache_store",
                    cache_dir = %cache_dir,
                    "acme: certificate cache write failed; the new certificate is served from memory only"
                );
            }
            Err(EventError::CertCacheLoad(_) | EventError::CachedCertParse(_)) => {
                status.forget_window();
                warn!(
                    class = "cache_load",
                    cache_dir = %cache_dir,
                    "acme: certificate cache read failed"
                );
            }
            Err(EventError::AccountCacheLoad(_) | EventError::AccountCacheStore(_)) => {
                warn!("acme: account cache failed");
            }
        }
    }
}

/// Reads the certificate back from the cache, so the status shows what the cache holds.
async fn read_back(
    cache: &DirCache<PathBuf>,
    names: &[String],
    directory_url: &str,
    status: &CertStatus,
    when: &'static str,
) {
    let now = cert_status::unix_now();
    let pem = match cache.load_cert(names, directory_url).await {
        Ok(Some(pem)) => pem,
        Ok(None) => {
            status.forget_window();
            warn!(when = when, "acme: certificate missing from cache");
            return;
        }
        Err(_) => {
            status.forget_window();
            warn!(when = when, "acme: certificate cache read failed");
            return;
        }
    };
    match cert_status::leaf_window(&pem) {
        Some(w) => {
            let renew_at = cert_status::renew_point(w.not_before, w.not_after);
            status.set_window(w.not_after, renew_at);
            info!(
                when = when,
                not_after = %cert_status::iso_utc(w.not_after),
                days_left = ?status.days_left(now),
                renew_at = %cert_status::iso_utc(renew_at),
                serial = %w.serial,
                "acme: certificate in cache"
            );
        }
        None => {
            status.forget_window();
            warn!(when = when, "acme: cached certificate unreadable");
        }
    }
}

/// One failed order. rustls-acme waits `1 << (n - 1)` seconds after the n-th failure, capped at
/// `1 << 16`, and logs nothing about it; this line carries the retry time.
fn order_failed(status: &CertStatus, class: FailureClass, now: i64) {
    let n = status.failed(class);
    let next_retry_in_s = 1u64 << (n - 1).min(16);
    let days_left = status.days_left(now);
    if status.escalate_due(now) {
        error!(
            class = class.as_str(),
            consecutive_failures = n,
            next_retry_in_s = next_retry_in_s,
            days_left = ?days_left,
            "acme: order failed and the certificate expires soon"
        );
    } else {
        warn!(
            class = class.as_str(),
            consecutive_failures = n,
            next_retry_in_s = next_retry_in_s,
            days_left = ?days_left,
            "acme: order failed"
        );
    }
}

fn order_class(err: &OrderError) -> FailureClass {
    match err {
        OrderError::Acme(_) => FailureClass::AcmeError,
        OrderError::Rcgen(_) => FailureClass::CsrError,
        OrderError::BadOrder(_) => FailureClass::BadOrder,
        OrderError::BadAuth(_) => FailureClass::BadAuth,
        OrderError::TooManyAttemptsAuth(_) => FailureClass::TooManyAuthAttempts,
        OrderError::ProcessingTimeout(_) => FailureClass::ProcessingTimeout,
    }
}

/// Watches an ACME task. When it ends, the end is logged and `acme_task=stopped` is reported. It
/// is not restarted: the node keeps serving the certificate it has (decision D11).
fn supervise(name: &'static str, task: JoinHandle<()>, status: Arc<CertStatus>) {
    tokio::spawn(async move {
        let reason = match task.await {
            Ok(()) => "finished",
            Err(err) if err.is_panic() => "panicked",
            Err(_) => "cancelled",
        };
        status.task_stopped();
        error!(
            task = name,
            reason = reason,
            "acme task stopped; the certificate is not renewed until restart"
        );
    });
}

/// Logs the certificate state once a day, so the journal always has a recent line to check.
async fn heartbeat(status: Arc<CertStatus>) {
    let first = tokio::time::Instant::now() + Duration::from_secs(60);
    let mut tick = tokio::time::interval_at(first, Duration::from_secs(86_400));
    loop {
        tick.tick().await;
        info!(
            "certificate heartbeat {}",
            status.render(cert_status::unix_now())
        );
    }
}

/// Shuts the stream down for at most `limit`. A peer that stops reading must not keep the
/// connection permit, so the wait is bounded.
async fn shutdown_bounded<S: AsyncWrite + Unpin>(stream: &mut S, limit: Duration) {
    let _ = tokio::time::timeout(limit, stream.shutdown()).await;
}

async fn accept_tls(
    listener: TcpListener,
    ctx: Arc<NodeCtx>,
    default_cfg: Arc<ServerConfig>,
    challenge_cfg: Option<Arc<ServerConfig>>,
    timeouts: TlsTimeouts,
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
                timeouts.client_hello,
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
                    let shake = tokio::time::timeout(timeouts.handshake, start.into_stream(cfg));
                    match shake.await {
                        Ok(Ok(mut s)) => shutdown_bounded(&mut s, timeouts.shutdown).await,
                        _ => debug!("tls-alpn-01 handshake failed or timed out"),
                    }
                }
                return;
            }
            let shake = tokio::time::timeout(timeouts.handshake, start.into_stream(default_cfg));
            match shake.await {
                Ok(Ok(tls)) => handle(Box::new(tls), peer, ctx).await,
                _ => debug!("tls handshake failed"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// A writer whose shutdown never completes, like a peer that stopped reading.
    struct Stuck;

    impl AsyncWrite for Stuck {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    #[test]
    fn directory_class_never_shows_a_custom_url() {
        assert_eq!(
            directory_class(crate::acme_dns::LETS_ENCRYPT),
            "letsencrypt-production"
        );
        assert_eq!(
            directory_class(crate::acme_dns::LETS_ENCRYPT_STAGING),
            "letsencrypt-staging"
        );
        let with_credentials = "https://user:secret@ca.test.invalid/dir";
        assert_eq!(directory_class(with_credentials), "custom");
    }

    #[test]
    fn default_timeouts_are_the_production_values() {
        let t = TlsTimeouts::default();
        assert_eq!(t.client_hello, Duration::from_secs(10));
        assert_eq!(t.handshake, Duration::from_secs(10));
        assert_eq!(t.shutdown, Duration::from_secs(3));
    }

    #[tokio::test]
    async fn shutdown_returns_within_the_limit_when_the_peer_never_completes() {
        let mut stuck = Stuck;
        tokio::time::timeout(
            Duration::from_secs(5),
            shutdown_bounded(&mut stuck, Duration::from_millis(50)),
        )
        .await
        .expect("shutdown_bounded must return within its limit");
    }
}
