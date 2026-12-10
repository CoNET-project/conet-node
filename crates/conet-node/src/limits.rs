//! Per-IP admission (requirement R9): concurrent connections and a request token bucket.
//! Other nodes forward everyone's traffic, so known node IPs get a much higher connection cap
//! and no rate limit; everything else is treated as a client.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct IpPolicy {
    pub client_max_conns: u32,
    pub node_max_conns: u32,
    /// Requests per second refilled into a client's bucket.
    pub client_rate: f64,
    pub client_burst: f64,
}

impl Default for IpPolicy {
    fn default() -> Self {
        Self {
            client_max_conns: 64,
            node_max_conns: 4096,
            client_rate: 20.0,
            client_burst: 60.0,
        }
    }
}

#[derive(Default)]
struct Inner {
    conns: HashMap<IpAddr, u32>,
    buckets: HashMap<IpAddr, (f64, Instant)>,
}

pub struct IpLimiter {
    policy: IpPolicy,
    inner: Mutex<Inner>,
}

/// Held while a connection is open; releases its slot on drop.
pub struct ConnSlot {
    ip: IpAddr,
    limiter: Arc<IpLimiter>,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        let mut g = self.limiter.inner.lock().expect("limiter");
        if let Some(c) = g.conns.get_mut(&self.ip) {
            *c -= 1;
            if *c == 0 {
                g.conns.remove(&self.ip);
            }
        }
    }
}

impl IpLimiter {
    pub fn new(policy: IpPolicy) -> Arc<Self> {
        Arc::new(Self {
            policy,
            inner: Mutex::new(Inner::default()),
        })
    }

    /// Admit a new connection: a free connection slot and (for clients) one token.
    pub fn admit(self: &Arc<Self>, ip: IpAddr, is_node: bool) -> Option<ConnSlot> {
        // Keep IPv4 and ::ffff:a.b.c.d in one bucket (RNV-15).
        let ip = ip.to_canonical();
        let mut g = self.inner.lock().expect("limiter");
        let cap = if is_node {
            self.policy.node_max_conns
        } else {
            self.policy.client_max_conns
        };
        let open = g.conns.get(&ip).copied().unwrap_or(0);
        if open >= cap {
            return None;
        }
        if !is_node {
            if g.buckets.len() > 200_000 {
                // Forget idle buckets rather than grow without bound.
                let now = Instant::now();
                g.buckets
                    .retain(|_, (_, t)| now.duration_since(*t).as_secs() < 60);
            }
            let (rate, burst) = (self.policy.client_rate, self.policy.client_burst);
            let now = Instant::now();
            let b = g.buckets.entry(ip).or_insert((burst, now));
            b.0 = (b.0 + now.duration_since(b.1).as_secs_f64() * rate).min(burst);
            b.1 = now;
            if b.0 < 1.0 {
                return None;
            }
            b.0 -= 1.0;
        }
        *g.conns.entry(ip).or_insert(0) += 1;
        Some(ConnSlot {
            ip,
            limiter: self.clone(),
        })
    }

    pub fn open_connections(&self, ip: IpAddr) -> u32 {
        self.inner
            .lock()
            .expect("limiter")
            .conns
            .get(&ip.to_canonical())
            .copied()
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_connections_and_rate() {
        let l = IpLimiter::new(IpPolicy {
            client_max_conns: 2,
            node_max_conns: 3,
            client_rate: 0.0,
            client_burst: 3.0,
        });
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let a = l.admit(ip, false).unwrap();
        let _b = l.admit(ip, false).unwrap();
        assert!(l.admit(ip, false).is_none(), "connection cap");
        drop(a);
        let _c = l.admit(ip, false).unwrap();
        assert_eq!(l.open_connections(ip), 2);
        drop(_c);
        assert!(
            l.admit(ip, false).is_none(),
            "bucket empty after 3 requests"
        );
        // nodes: no rate limit, higher cap
        let n: IpAddr = "198.51.100.9".parse().unwrap();
        let s: Vec<_> = (0..3).map(|_| l.admit(n, true).unwrap()).collect();
        assert!(l.admit(n, true).is_none());
        drop(s);
        assert_eq!(l.open_connections(n), 0);
    }

    #[test]
    fn admit_shares_connection_cap_and_token_bucket_across_v4_and_mapped() {
        let l = IpLimiter::new(IpPolicy {
            client_max_conns: 2,
            node_max_conns: 8,
            client_rate: 0.0,
            client_burst: 3.0,
        });
        let v4: IpAddr = "203.0.113.50".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.50".parse().unwrap();
        let a = l.admit(v4, false).unwrap();
        let b = l.admit(mapped, false).unwrap();
        assert_eq!(l.open_connections(v4), 2);
        assert_eq!(l.open_connections(mapped), 2);
        assert!(l.admit(v4, false).is_none(), "shared connection cap");
        assert!(l.admit(mapped, false).is_none(), "mapped sees same cap");
        drop(a);
        assert_eq!(l.open_connections(mapped), 1);
        let _c = l.admit(mapped, false).unwrap();
        drop(b);
        drop(_c);
        assert_eq!(l.open_connections(v4), 0);
        // Shared token bucket: burst 3 already consumed by the three admits above.
        assert!(
            l.admit(v4, false).is_none(),
            "shared bucket empty after three client admits"
        );
    }

    #[test]
    fn non_node_mapped_ip_still_hits_client_rate_limit() {
        let l = IpLimiter::new(IpPolicy {
            client_max_conns: 32,
            node_max_conns: 8,
            client_rate: 0.0,
            client_burst: 2.0,
        });
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        let a = l.admit(mapped, false).unwrap();
        let b = l.admit(mapped, false).unwrap();
        assert!(
            l.admit(mapped, false).is_none(),
            "non-node mapped must hit client_burst"
        );
        drop(a);
        drop(b);
        // Same address as a node: rate limit waived up to node_max_conns.
        let slots: Vec<_> = (0..8).map(|_| l.admit(mapped, true).unwrap()).collect();
        assert!(l.admit(mapped, true).is_none());
        drop(slots);
    }

    #[test]
    fn pure_ipv6_node_and_client_unaffected() {
        let l = IpLimiter::new(IpPolicy {
            client_max_conns: 2,
            node_max_conns: 3,
            client_rate: 0.0,
            client_burst: 2.0,
        });
        let node6: IpAddr = "2001:db8::1".parse().unwrap();
        let client6: IpAddr = "2001:db8::2".parse().unwrap();
        let ns: Vec<_> = (0..3).map(|_| l.admit(node6, true).unwrap()).collect();
        assert!(l.admit(node6, true).is_none());
        assert_eq!(l.open_connections(node6), 3);
        let c1 = l.admit(client6, false).unwrap();
        let c2 = l.admit(client6, false).unwrap();
        assert!(l.admit(client6, false).is_none());
        assert_eq!(l.open_connections(client6), 2);
        // Node and client IPv6 addresses must not share a bucket.
        assert_eq!(l.open_connections(node6), 3);
        drop(ns);
        drop(c1);
        drop(c2);
        assert_eq!(l.open_connections(node6), 0);
        assert_eq!(l.open_connections(client6), 0);
    }
}
