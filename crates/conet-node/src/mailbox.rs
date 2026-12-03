//! Mailbox B: durable store plus live listen sessions (SI `mailbox_listen`).
//!
//! Every frame on a listen is sealed with that listen's `streamKey`, so the entry relaying the
//! stream sees no key ID, wallet or frame type. A wallet may hold several listens (phone,
//! desktop, browser), each a separate delivery target.
use crate::push::Push;
use crate::store::{armor_hash, MailboxStore, SaveResult, StorageFailed, Stored};
use rand_core::{OsRng, RngCore};
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;
use tokio::sync::{mpsc, oneshot};

/// Frames queued per listen before it is treated as stuck and dropped.
pub const LISTEN_QUEUE: usize = 256;
const DELIVERY_SHARDS: usize = 64;

pub struct Listener {
    pub id: u64,
    pub wallet: String,
    pub user_key: Option<String>,
    pub stream_key: [u8; 32],
    pub tx: mpsc::Sender<Vec<u8>>,
    pub connected_at: Instant,
    /// Legacy `mining` + `listenKind:"chat"` listen: presence only, no deliveries, one per wallet.
    pub legacy: bool,
}

struct RegisteredListener {
    listener: Listener,
    replay: Option<InitialReplay>,
}

struct InitialReplay {
    hashes: HashSet<String>,
    // Dropping this sender wakes an initializing stream when its queue is dropped.
    _registered: oneshot::Sender<()>,
}

pub(crate) struct Subscription {
    mailbox: Arc<Mailbox>,
    id: u64,
    removed: oneshot::Receiver<()>,
}

impl Subscription {
    pub(crate) async fn removed(&mut self) {
        let _ = (&mut self.removed).await;
    }

    pub(crate) fn activate(&self) -> bool {
        let mut listeners = self.mailbox.listeners.lock().expect("listeners");
        let Some(session) = listeners.iter_mut().find(|s| s.listener.id == self.id) else {
            return false;
        };
        session.listener.connected_at = Instant::now();
        session.replay = None;
        true
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.mailbox.remove(self.id);
    }
}

/// What one delivery did: stored newly, push queued, live listens written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliverReport {
    /// What the store did with this armor; `fresh` is `outcome == Stored`.
    pub outcome: SaveResult,
    pub fresh: bool,
    pub push_enqueued: bool,
    pub live_sessions: u32,
}

impl DeliverReport {
    /// The reply body a mailbox gives the sender for a post: `h` is the keccak256 of the armor exactly as stored (the `gossip_delivery_ack` hash).
    /// Old senders only look for `ok:false`, so a stored or duplicate armor is `ok:true` and a storage failure is `ok:false`.
    pub fn ack_body(&self, h: &str) -> String {
        match self.outcome {
            SaveResult::Stored => {
                serde_json::json!({ "ok": true, "stored": true, "h": h }).to_string()
            }
            SaveResult::Duplicate => {
                serde_json::json!({ "ok": true, "duplicate": true, "h": h }).to_string()
            }
            SaveResult::Failed => {
                serde_json::json!({ "ok": false, "error": STORE_FAILED }).to_string()
            }
        }
    }
}

/// The reply error when the armor could not be stored; the sender may retry the same armor.
pub const STORE_FAILED: &str = "store_failed";

pub struct Mailbox {
    pub store: Arc<dyn MailboxStore>,
    pub push: Arc<dyn Push>,
    listeners: Mutex<Vec<RegisteredListener>>,
    delivery_order: [Mutex<()>; DELIVERY_SHARDS],
    next_id: AtomicU64,
}

/// `data: base64(iv ‖ AES-GCM(json padded to 256)) \r\n\r\n` (SI `mailboxSseFrame`).
pub fn sealed_frame(json: &str, key: &[u8; 32]) -> Vec<u8> {
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    let sealed = si_core::seal_mailbox(json, key, &iv).expect("aes-gcm with a 32-byte key");
    format!("data: {sealed}\r\n\r\n").into_bytes()
}

impl Mailbox {
    pub fn new(store: Arc<dyn MailboxStore>, push: Arc<dyn Push>) -> Self {
        Self {
            store,
            push,
            listeners: Mutex::new(vec![]),
            delivery_order: std::array::from_fn(|_| Mutex::new(())),
            next_id: AtomicU64::new(1),
        }
    }

    pub fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn order_delivery(&self, key: &str) -> MutexGuard<'_, ()> {
        let mut hasher = DefaultHasher::new();
        for byte in key.bytes() {
            hasher.write_u8(byte.to_ascii_uppercase());
        }
        let shard = hasher.finish() as usize % self.delivery_order.len();
        self.delivery_order[shard].lock().expect("delivery order")
    }

    /// Store first and queue for every live listen of that key, then push unless NoPush.
    /// Returns true when the armor was newly stored.
    pub fn deliver(&self, user_key: &str, item: Stored) -> bool {
        self.deliver_report(user_key, item).fresh
    }

    /// Same as [`deliver`], with what happened (for the evidence log).
    pub fn deliver_report(&self, user_key: &str, item: Stored) -> DeliverReport {
        let armor = item.armor.clone();
        let no_push = item.no_push;
        let (outcome, live_sessions) = {
            // Order persistence and queueing against the initial snapshot for this key.
            let _order = self.order_delivery(user_key);
            let outcome = self.store.save_result(user_key, item);
            let live = if outcome == SaveResult::Failed {
                0
            } else {
                self.enqueue_live(user_key, &armor, outcome)
            };
            (outcome, live)
        };
        let fresh = outcome == SaveResult::Stored;
        let push_enqueued = fresh && !no_push;
        if push_enqueued {
            self.push.offline_chat(user_key.to_uppercase());
        }
        DeliverReport {
            outcome,
            fresh,
            push_enqueued,
            live_sessions,
        }
    }

    pub(crate) async fn deliver_async(
        self: &Arc<Self>,
        user_key: String,
        item: Stored,
    ) -> DeliverReport {
        let mailbox = self.clone();
        match tokio::task::spawn_blocking(move || mailbox.deliver_report(&user_key, item)).await {
            Ok(report) => report,
            Err(error) => {
                tracing::error!(%error, "mailbox delivery task could not be confirmed");
                DeliverReport {
                    outcome: SaveResult::Failed,
                    fresh: false,
                    push_enqueued: false,
                    live_sessions: 0,
                }
            }
        }
    }

    fn enqueue_live(&self, user_key: &str, armor: &str, outcome: SaveResult) -> u32 {
        let frame_json = serde_json::json!({ "data": armor }).to_string();
        let duplicate = (outcome == SaveResult::Duplicate).then(|| armor_hash(armor));
        let mut live_sessions = 0;
        let mut listeners = self.listeners.lock().expect("listeners");
        listeners.retain(|session| {
            let listener = &session.listener;
            if listener.legacy
                || !listener
                    .user_key
                    .as_deref()
                    .is_some_and(|key| key.eq_ignore_ascii_case(user_key))
            {
                return true;
            }
            if let (Some(replay), Some(hash)) = (&session.replay, &duplicate) {
                if replay.hashes.contains(hash) {
                    return !listener.tx.is_closed();
                }
            }
            // A full or closed queue drops only this connection. The message stays stored.
            let sent = listener
                .tx
                .try_send(sealed_frame(&frame_json, &listener.stream_key))
                .is_ok();
            if sent {
                live_sessions += 1;
            }
            sent
        });
        live_sessions
    }

    /// Read the current backlog and register the listener in the same delivery order.
    pub(crate) fn start_replay(
        self: &Arc<Self>,
        listener: Listener,
    ) -> Result<(Vec<Stored>, Subscription), StorageFailed> {
        let key = listener.user_key.as_deref();
        let _order = key.map(|key| self.order_delivery(key));
        let pending = match key {
            Some(key) => self.store.pending_result(key)?,
            None => Vec::new(),
        };
        let hashes = pending.iter().map(|item| armor_hash(&item.armor)).collect();
        let (registered, removed) = oneshot::channel();
        let id = listener.id;
        self.listeners
            .lock()
            .expect("listeners")
            .push(RegisteredListener {
                listener,
                replay: Some(InitialReplay {
                    hashes,
                    _registered: registered,
                }),
            });
        Ok((
            pending,
            Subscription {
                mailbox: self.clone(),
                id,
                removed,
            },
        ))
    }

    pub fn register(&self, listener: Listener) {
        let mut listeners = self.listeners.lock().expect("listeners");
        if listener.legacy {
            // SI keeps one legacy listen per wallet and ends the older one.
            listeners.retain(|session| {
                let old = &session.listener;
                !(old.legacy && old.wallet.eq_ignore_ascii_case(&listener.wallet))
            });
        }
        listeners.push(RegisteredListener {
            listener,
            replay: None,
        });
    }

    pub fn remove(&self, id: u64) {
        self.listeners
            .lock()
            .expect("listeners")
            .retain(|session| session.listener.id != id);
    }

    /// Oldest live listen of a wallet (SI `wallet_online_query`).
    pub fn online_since(&self, wallet: &str) -> Option<Instant> {
        self.listeners
            .lock()
            .expect("listeners")
            .iter()
            .filter(|session| session.replay.is_none())
            .map(|session| &session.listener)
            .filter(|listener| {
                listener.wallet.eq_ignore_ascii_case(wallet) && !listener.tx.is_closed()
            })
            .map(|listener| listener.connected_at)
            .min()
    }

    pub fn listener_count(&self) -> usize {
        self.listeners
            .lock()
            .expect("listeners")
            .iter()
            .filter(|session| session.replay.is_none())
            .count()
    }
}

pub fn random_instance_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::NoPush;
    use crate::store::MemoryStore;
    use crate::ts_mailbox_store::TsMailboxStore;
    use tokio::sync::mpsc::error::TryRecvError;

    const KEY: &str = "ABCDEF01456789FF";
    const OTHER: &str = "ABCDEF01456789FE";
    const WALLET: &str = "wallet-a";

    fn item(armor: &str) -> Stored {
        Stored {
            armor: armor.into(),
            no_push: true,
            hop_bytes: 0,
            hops: 0,
        }
    }

    fn subscribe(
        mailbox: &Arc<Mailbox>,
        user_key: &str,
        wallet: &str,
        stream_key: [u8; 32],
        capacity: usize,
    ) -> (Vec<Stored>, Subscription, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(capacity);
        let (backlog, subscription) = mailbox
            .start_replay(Listener {
                id: mailbox.next_id(),
                wallet: wallet.into(),
                user_key: Some(user_key.into()),
                stream_key,
                tx,
                connected_at: Instant::now(),
                legacy: false,
            })
            .unwrap();
        (backlog, subscription, rx)
    }

    fn assert_frame(rx: &mut mpsc::Receiver<Vec<u8>>, key: &[u8; 32], armor: &str) {
        let frame = String::from_utf8(rx.try_recv().unwrap()).unwrap();
        let body = frame
            .strip_prefix("data: ")
            .unwrap()
            .strip_suffix("\r\n\r\n")
            .unwrap();
        let (payload, _) = si_core::open_mailbox(body, key).unwrap();
        let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(value["data"], armor);
    }

    #[test]
    fn replay_overlap_is_suppressed_only_for_the_initializing_connection() {
        let mailbox = Arc::new(Mailbox::new(
            Arc::new(MemoryStore::default()),
            Arc::new(NoPush),
        ));
        let first_key = [1; 32];
        let second_key = [2; 32];
        let (_, active, mut live) = subscribe(&mailbox, KEY, WALLET, first_key, 8);
        assert!(active.activate());
        assert!(mailbox.deliver(KEY, item("already stored")));
        assert_frame(&mut live, &first_key, "already stored");

        let (backlog, initializing, mut queued) =
            subscribe(&mailbox, &KEY.to_ascii_lowercase(), WALLET, second_key, 8);
        let (_, other, mut unrelated) = subscribe(&mailbox, OTHER, "wallet-b", [3; 32], 8);
        assert_eq!(backlog, [item("already stored")]);
        assert_eq!(mailbox.listener_count(), 1);
        assert!(mailbox.online_since("wallet-b").is_none());
        assert!(other.activate());

        let repeated = mailbox.deliver_report(KEY, item("already stored"));
        assert_eq!(repeated.outcome, SaveResult::Duplicate);
        assert_eq!(repeated.live_sessions, 1);
        assert_frame(&mut live, &first_key, "already stored");
        assert_eq!(queued.try_recv(), Err(TryRecvError::Empty));

        let new = mailbox.deliver_report(KEY, item("newly stored"));
        assert_eq!(new.outcome, SaveResult::Stored);
        assert_eq!(new.live_sessions, 2);
        assert_frame(&mut live, &first_key, "newly stored");
        assert!(initializing.activate());
        assert_eq!(mailbox.listener_count(), 3);
        assert_frame(&mut queued, &second_key, "newly stored");

        let repeated = mailbox.deliver_report(KEY, item("already stored"));
        assert_eq!(repeated.live_sessions, 2);
        assert_frame(&mut live, &first_key, "already stored");
        assert_frame(&mut queued, &second_key, "already stored");
        assert_eq!(unrelated.try_recv(), Err(TryRecvError::Empty));

        drop(initializing);
        assert_eq!(mailbox.listener_count(), 2);
        assert!(mailbox.online_since(WALLET).is_some());
    }

    #[test]
    fn an_ack_removes_backlog_and_the_same_armor_can_be_stored_again() {
        let dir = tempfile::tempdir().unwrap();
        let mailbox = Arc::new(Mailbox::new(
            Arc::new(TsMailboxStore::open(dir.path()).unwrap()),
            Arc::new(NoPush),
        ));
        let key = [4; 32];
        let same = item("repeatable armor");
        assert!(mailbox.deliver(KEY, same.clone()));
        let (backlog, initial, mut queued) = subscribe(&mailbox, KEY, WALLET, key, 8);
        assert_eq!(
            backlog
                .iter()
                .map(|item| item.armor.as_str())
                .collect::<Vec<_>>(),
            [same.armor.as_str()]
        );

        let hash = armor_hash(&same.armor);
        assert_eq!(mailbox.store.remove_result(KEY, &hash), Ok(true));
        assert_eq!(mailbox.store.remove_result(KEY, &hash), Ok(false));
        let (next_backlog, next, _) = subscribe(&mailbox, KEY, WALLET, key, 8);
        assert!(next_backlog.is_empty());
        drop(next);

        let new = mailbox.deliver_report(KEY, same.clone());
        assert_eq!(new.outcome, SaveResult::Stored);
        assert_eq!(new.live_sessions, 1);
        assert_frame(&mut queued, &key, &same.armor);
        drop(initial);
        drop(mailbox);

        let reopened = Arc::new(Mailbox::new(
            Arc::new(TsMailboxStore::open(dir.path()).unwrap()),
            Arc::new(NoPush),
        ));
        let (backlog, _, _) = subscribe(&reopened, KEY, WALLET, key, 8);
        assert_eq!(
            backlog
                .iter()
                .map(|item| item.armor.as_str())
                .collect::<Vec<_>>(),
            [same.armor.as_str()]
        );
    }

    #[tokio::test]
    async fn a_full_initial_queue_only_closes_that_subscription_and_keeps_mail() {
        let mailbox = Arc::new(Mailbox::new(
            Arc::new(MemoryStore::default()),
            Arc::new(NoPush),
        ));
        let (_, mut slow, _slow_rx) = subscribe(&mailbox, KEY, WALLET, [5; 32], 1);
        let key = [6; 32];
        let (_, fast, mut live) = subscribe(&mailbox, KEY, WALLET, key, 4);
        assert!(fast.activate());

        assert_eq!(mailbox.deliver_report(KEY, item("one")).live_sessions, 2);
        assert_eq!(mailbox.deliver_report(KEY, item("two")).live_sessions, 1);
        tokio::time::timeout(std::time::Duration::from_secs(1), slow.removed())
            .await
            .unwrap();
        assert!(!slow.activate());
        assert_eq!(mailbox.listener_count(), 1);
        assert_frame(&mut live, &key, "one");
        assert_frame(&mut live, &key, "two");

        let (backlog, _, _) = subscribe(&mailbox, KEY, WALLET, [7; 32], 4);
        assert_eq!(backlog, [item("one"), item("two")]);
    }
}
