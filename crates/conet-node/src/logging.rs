//! Log filter for the node binary. Without `RUST_LOG` the node logs errors everywhere, and info
//! for the TLS and ACME modules, so certificate issuance and renewal reach the journal. A
//! `RUST_LOG` set by the operator replaces this default completely.
use tracing_subscriber::EnvFilter;

/// Default directives when `RUST_LOG` is unset or empty.
pub const DEFAULT_FILTER: &str =
    "error,conet_node::tls=info,conet_node::acme_dns=info,rustls_acme=info";

/// The filter for `tracing_subscriber::fmt().with_env_filter(..)`.
pub fn env_filter() -> EnvFilter {
    filter_from(std::env::var("RUST_LOG").ok().as_deref())
}

fn filter_from(rust_log: Option<&str>) -> EnvFilter {
    match rust_log.map(str::trim).filter(|s| !s.is_empty()) {
        Some(directives) => EnvFilter::try_new(directives).unwrap_or_else(|_| {
            eprintln!("RUST_LOG is not a valid filter; using the default");
            EnvFilter::new(DEFAULT_FILTER)
        }),
        None => EnvFilter::new(DEFAULT_FILTER),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_and_empty_use_the_default() {
        let default = EnvFilter::new(DEFAULT_FILTER).to_string();
        assert_eq!(filter_from(None).to_string(), default);
        assert_eq!(filter_from(Some("")).to_string(), default);
        assert_eq!(filter_from(Some("   ")).to_string(), default);
    }

    #[test]
    fn operator_setting_replaces_the_default() {
        let default = EnvFilter::new(DEFAULT_FILTER).to_string();
        let chosen = filter_from(Some("debug")).to_string();
        assert_ne!(chosen, default);
        assert!(chosen.contains("debug"), "{chosen}");
    }

    #[test]
    fn default_keeps_acme_visible_at_info() {
        assert!(DEFAULT_FILTER.starts_with("error,"));
        assert!(DEFAULT_FILTER.contains("conet_node::tls=info"));
        assert!(DEFAULT_FILTER.contains("conet_node::acme_dns=info"));
        assert!(DEFAULT_FILTER.contains("rustls_acme=info"));
    }
}
