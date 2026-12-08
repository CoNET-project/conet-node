//! Certificate status for `GET /healthz` and the ACME logs: which certificate the HTTPS listener
//! serves, when it expires, and whether renewal is working. It keeps dates, counters and a closed
//! set of failure classes only: never a key, PEM text or error message.
use rustls::pki_types::{pem::PemObject, CertificateDer};
use std::sync::{Mutex, MutexGuard};

/// Seconds in a day.
pub const DAY: i64 = 86_400;
/// `cert_alert=expiring` when this many days (or fewer) are left.
pub const EXPIRING_DAYS: i64 = 14;
/// `cert_alert=renew_failing` after this many failed orders in a row.
pub const RENEW_FAILING_AFTER: u32 = 3;
/// `error!` escalation when this many days (or fewer) are left.
pub const ESCALATE_DAYS: i64 = 10;
/// Minimum seconds between two escalations.
pub const ESCALATE_EVERY: i64 = 6 * 3600;
/// Renewal counts as overdue this long after its renewal point without a success since.
const OVERDUE: i64 = DAY;

/// How the HTTPS listener gets its certificate. `Off` means there is no listener.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Off,
    Static,
    Alpn,
    Dns01,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "none",
            Mode::Static => "static",
            Mode::Alpn => "alpn",
            Mode::Dns01 => "dns01",
        }
    }
}

/// Why an order failed. A closed set: error text can carry URLs, so it is never kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureClass {
    AcmeError,
    BadOrder,
    BadAuth,
    TooManyAuthAttempts,
    ProcessingTimeout,
    CsrError,
}

impl FailureClass {
    pub fn as_str(self) -> &'static str {
        match self {
            FailureClass::AcmeError => "acme_error",
            FailureClass::BadOrder => "bad_order",
            FailureClass::BadAuth => "bad_auth",
            FailureClass::TooManyAuthAttempts => "too_many_auth_attempts",
            FailureClass::ProcessingTimeout => "processing_timeout",
            FailureClass::CsrError => "csr_error",
        }
    }
}

#[derive(Debug, Default)]
struct State {
    mode: Mode,
    /// Expiry of the certificate being served; `None` when unknown.
    not_after: Option<i64>,
    /// When renewal should start; `None` when unknown.
    renew_at: Option<i64>,
    /// Last successful issuance in this process.
    last_ok_at: Option<i64>,
    /// Failed orders in a row.
    failures: u32,
    last_error: Option<FailureClass>,
    task_stopped: bool,
    /// The last certificate cache write failed; the next successful write clears it.
    cache_error: bool,
    last_escalation: Option<i64>,
}

/// One per node, shared by the TLS task, the DNS-01 task and `/healthz`.
#[derive(Debug, Default)]
pub struct CertStatus(Mutex<State>);

/// Validity of a leaf certificate, read from a PEM bundle.
#[derive(Debug, PartialEq, Eq)]
pub struct Window {
    pub not_before: i64,
    pub not_after: i64,
    /// Serial number in hex (public, as in Certificate Transparency logs).
    pub serial: String,
}

/// Renewal point of a certificate: one third of its lifetime before expiry (the rule rustls-acme
/// uses for TLS-ALPN-01).
pub fn renew_point(not_before: i64, not_after: i64) -> i64 {
    not_after - (not_after - not_before) / 3
}

/// Validity of the leaf in a PEM bundle. Only CERTIFICATE blocks are read, so a private key in
/// the same bundle is skipped and never returned.
pub fn leaf_window(pem: &[u8]) -> Option<Window> {
    let leaf: CertificateDer<'static> = CertificateDer::pem_slice_iter(pem).next()?.ok()?;
    let (_, x509) = x509_parser::parse_x509_certificate(&leaf).ok()?;
    Some(Window {
        not_before: x509.validity().not_before.timestamp(),
        not_after: x509.validity().not_after.timestamp(),
        serial: hex::encode(x509.raw_serial()),
    })
}

/// Current Unix time in seconds (0 if the clock is before 1970).
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `YYYY-MM-DDTHH:MM:SSZ` (UTC) for Unix seconds.
pub fn iso_utc(secs: i64) -> String {
    let days = secs.div_euclid(DAY);
    let rem = secs.rem_euclid(DAY);
    let (h, mi, se) = (rem / 3600, rem % 3600 / 60, rem % 60);
    // Civil date from day count (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{se:02}Z")
}

fn iso_or_unknown(secs: Option<i64>) -> String {
    secs.map_or_else(|| "unknown".to_string(), iso_utc)
}

impl CertStatus {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn set_mode(&self, mode: Mode) {
        self.lock().mode = mode;
    }

    /// A certificate is being served, expiring at `not_after`, renewal due at `renew_at`.
    pub fn set_window(&self, not_after: i64, renew_at: i64) {
        let mut s = self.lock();
        s.not_after = Some(not_after);
        s.renew_at = Some(renew_at);
    }

    /// The dates of the served certificate cannot be read back; show them as unknown.
    pub fn forget_window(&self) {
        let mut s = self.lock();
        s.not_after = None;
        s.renew_at = None;
    }

    /// A certificate was issued: renewal works again.
    pub fn renewed(&self, now: i64) {
        let mut s = self.lock();
        s.last_ok_at = Some(now);
        s.failures = 0;
        s.last_error = None;
    }

    /// One failed order. Returns the failures in a row, this one included.
    pub fn failed(&self, class: FailureClass) -> u32 {
        let mut s = self.lock();
        s.failures = s.failures.saturating_add(1);
        s.last_error = Some(class);
        s.failures
    }

    /// The ACME task ended and will not run again until the process restarts.
    pub fn task_stopped(&self) {
        self.lock().task_stopped = true;
    }

    /// A certificate could not be written to the cache. The certificate in memory is unaffected.
    pub fn cache_write_failed(&self) {
        self.lock().cache_error = true;
    }

    /// The cache accepted a write again.
    pub fn cache_write_succeeded(&self) {
        self.lock().cache_error = false;
    }

    /// Whether the last cache write failed. `/healthz` does not show it.
    pub fn cache_error(&self) -> bool {
        self.lock().cache_error
    }

    /// Days left (rounded down, may be negative); `None` when the expiry is unknown.
    pub fn days_left(&self, now: i64) -> Option<i64> {
        self.lock().not_after.map(|na| (na - now).div_euclid(DAY))
    }

    /// True at most once per `ESCALATE_EVERY` while the certificate is `ESCALATE_DAYS` or less
    /// from expiry. Used to choose `error!` over `warn!` for failed orders.
    pub fn escalate_due(&self, now: i64) -> bool {
        let mut s = self.lock();
        let near = s
            .not_after
            .is_some_and(|na| na - now <= ESCALATE_DAYS * DAY);
        if !near {
            return false;
        }
        if s.last_escalation.is_some_and(|t| now - t < ESCALATE_EVERY) {
            return false;
        }
        s.last_escalation = Some(now);
        true
    }

    /// The `/healthz` suffix: `key=value` pairs separated by spaces. Always returns, never fails.
    pub fn render(&self, now: i64) -> String {
        let s = self.lock();
        let remaining = s.not_after.map(|na| na - now);
        let days_left = remaining.map(|r| r.div_euclid(DAY).to_string());
        let days_left = days_left.as_deref().unwrap_or("unknown");
        let renewed_since = |r: i64| matches!(s.last_ok_at, Some(ok) if ok >= r);
        let renew = match (s.not_after, s.renew_at) {
            (_, Some(r)) if now < r => "ok",
            _ if s.failures > 0 => "retrying",
            (Some(_), _) => "due",
            (None, _) => "none",
        };
        let overdue = s
            .renew_at
            .is_some_and(|r| now >= r + OVERDUE && !renewed_since(r));
        let alert = if remaining.is_some_and(|r| r <= 0) {
            "expired"
        } else if s.failures >= RENEW_FAILING_AFTER || overdue {
            "renew_failing"
        } else if remaining.is_some_and(|r| r <= EXPIRING_DAYS * DAY) {
            "expiring"
        } else {
            "none"
        };
        format!(
            "cert={} cert_not_after={} cert_days_left={} cert_renew_at={} cert_renew={} \
             cert_failures={} cert_last_ok={} cert_last_error={} cert_alert={} acme_task={}",
            s.mode.as_str(),
            iso_or_unknown(s.not_after),
            days_left,
            iso_or_unknown(s.renew_at),
            renew,
            s.failures,
            s.last_ok_at.map_or_else(|| "never".to_string(), iso_utc),
            s.last_error.map_or("none", FailureClass::as_str),
            alert,
            if s.task_stopped { "stopped" } else { "running" },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 951_782_400; // 2000-02-29T00:00:00Z

    #[test]
    fn iso_matches_known_instants() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(-1), "1969-12-31T23:59:59Z");
        assert_eq!(iso_utc(NOW), "2000-02-29T00:00:00Z");
        assert_eq!(iso_utc(1_000_000_000), "2001-09-09T01:46:40Z");
    }

    #[test]
    fn days_left_rounds_down_and_goes_negative() {
        let s = CertStatus::default();
        s.set_window(NOW + DAY - 1, NOW);
        assert_eq!(s.days_left(NOW), Some(0), "23:59:59 left is zero days");
        s.set_window(NOW - 1, NOW);
        assert_eq!(s.days_left(NOW), Some(-1), "expired one second ago");
        s.set_window(NOW + 3 * DAY, NOW);
        assert_eq!(s.days_left(NOW), Some(3));
        s.forget_window();
        assert_eq!(s.days_left(NOW), None);
    }

    #[test]
    fn render_fixed_values() {
        let s = CertStatus::default();
        s.set_mode(Mode::Alpn);
        s.set_window(NOW + 20 * DAY, NOW + 5 * DAY);
        assert_eq!(
            s.render(NOW),
            "cert=alpn cert_not_after=2000-03-20T00:00:00Z cert_days_left=20 \
             cert_renew_at=2000-03-05T00:00:00Z cert_renew=ok cert_failures=0 \
             cert_last_ok=never cert_last_error=none cert_alert=none acme_task=running"
        );
    }

    #[test]
    fn render_without_certificate_is_unknown() {
        let s = CertStatus::default();
        assert_eq!(
            s.render(NOW),
            "cert=none cert_not_after=unknown cert_days_left=unknown \
             cert_renew_at=unknown cert_renew=none cert_failures=0 cert_last_ok=never \
             cert_last_error=none cert_alert=none acme_task=running"
        );
    }

    #[test]
    fn expired_certificate_alerts_expired() {
        let s = CertStatus::default();
        s.set_mode(Mode::Dns01);
        s.set_window(NOW - 1, NOW - 30 * DAY);
        assert!(s
            .render(NOW)
            .ends_with("cert_alert=expired acme_task=running"));
    }

    #[test]
    fn expiring_threshold_is_fourteen_days() {
        let s = CertStatus::default();
        s.set_mode(Mode::Alpn);
        s.set_window(NOW + 14 * DAY, NOW + 20 * DAY);
        assert!(s.render(NOW).contains("cert_alert=expiring"));
        s.set_window(NOW + 15 * DAY, NOW + 20 * DAY);
        assert!(s.render(NOW).contains("cert_alert=none"));
    }

    #[test]
    fn three_failures_mean_retrying_and_renew_failing() {
        let s = CertStatus::default();
        s.set_mode(Mode::Alpn);
        s.set_window(NOW + 60 * DAY, NOW - 1);
        assert_eq!(s.failed(FailureClass::AcmeError), 1);
        assert_eq!(s.failed(FailureClass::AcmeError), 2);
        assert!(
            s.render(NOW).contains("cert_alert=none"),
            "two failures are not yet an alert"
        );
        assert_eq!(s.failed(FailureClass::BadAuth), 3);
        let line = s.render(NOW);
        assert!(line.contains("cert_renew=retrying"), "{line}");
        assert!(line.contains("cert_failures=3"), "{line}");
        assert!(line.contains("cert_last_error=bad_auth"), "{line}");
        assert!(line.contains("cert_alert=renew_failing"), "{line}");
    }

    #[test]
    fn success_clears_failures() {
        let s = CertStatus::default();
        s.set_mode(Mode::Alpn);
        s.set_window(NOW + 60 * DAY, NOW - 1);
        for _ in 0..3 {
            s.failed(FailureClass::AcmeError);
        }
        s.renewed(NOW);
        s.set_window(NOW + 90 * DAY, NOW + 60 * DAY);
        let line = s.render(NOW);
        assert!(line.contains("cert_failures=0"), "{line}");
        assert!(line.contains("cert_last_error=none"), "{line}");
        assert!(line.contains("cert_last_ok=2000-02-29T00:00:00Z"), "{line}");
        assert!(line.contains("cert_renew=ok"), "{line}");
        assert!(line.contains("cert_alert=none"), "{line}");
    }

    #[test]
    fn renewal_overdue_for_a_day_is_renew_failing_even_without_counted_failures() {
        let s = CertStatus::default();
        s.set_mode(Mode::Alpn);
        s.set_window(NOW + 60 * DAY, NOW - 2 * DAY);
        let line = s.render(NOW);
        assert!(line.contains("cert_renew=due"), "{line}");
        assert!(line.contains("cert_alert=renew_failing"), "{line}");
    }

    #[test]
    fn stopped_task_is_reported() {
        let s = CertStatus::default();
        s.task_stopped();
        assert!(s.render(NOW).ends_with("acme_task=stopped"));
    }

    #[test]
    fn cache_error_is_set_by_a_failed_write_and_cleared_by_the_next_success() {
        let s = CertStatus::default();
        s.set_mode(Mode::Alpn);
        s.set_window(NOW + 60 * DAY, NOW + 30 * DAY);
        assert!(!s.cache_error());
        s.cache_write_failed();
        assert!(s.cache_error());
        // Not a new key on /healthz, and not a new alert value.
        let line = s.render(NOW);
        assert!(!line.contains("cache"), "{line}");
        assert!(line.contains("cert_alert=none"), "{line}");
        s.cache_write_succeeded();
        assert!(!s.cache_error());
    }

    #[test]
    fn escalation_is_rate_limited() {
        let s = CertStatus::default();
        s.set_window(NOW + 5 * DAY, NOW);
        assert!(s.escalate_due(NOW));
        assert!(!s.escalate_due(NOW + 60));
        assert!(s.escalate_due(NOW + ESCALATE_EVERY));
        let far = CertStatus::default();
        far.set_window(NOW + 60 * DAY, NOW);
        assert!(!far.escalate_due(NOW));
    }

    #[test]
    fn leaf_window_reads_only_the_certificate() {
        let names = vec!["node.conet.network".to_string()];
        let ck = rcgen::generate_simple_self_signed(names).unwrap();
        let bundle = format!("{}{}", ck.signing_key.serialize_pem(), ck.cert.pem());
        let w = leaf_window(bundle.as_bytes()).expect("leaf");
        assert!(w.not_before < w.not_after);
        assert!(!w.serial.is_empty());
        assert_eq!(leaf_window(b"not a certificate"), None);
        assert_eq!(leaf_window(ck.signing_key.serialize_pem().as_bytes()), None);
    }

    #[test]
    fn renew_point_is_two_thirds_into_the_lifetime() {
        assert_eq!(renew_point(0, 90 * DAY), 60 * DAY);
    }
}
