//! Live access to the TS mailbox files. The systemd entry gives this process
//! exclusive service ownership of the original directory.
use crate::store::{
    armor_hash, MailboxStore, Offer, OfferStore, SaveResult, StorageFailed, StoreHealth, Stored,
};
use rand_core::{OsRng, RngCore};
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{self, Access, AtFlags, FileType, Gid, Mode, OFlags, Stat};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

const VOICE_DIR: &str = "voice-offers";
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub struct TsMailboxStore {
    directory: OwnedFd,
    keys: [Mutex<()>; 64],
    voice: Mutex<()>,
    read_errors: AtomicU64,
}

struct JsonFile<T> {
    data: T,
    metadata: Stat,
}

impl TsMailboxStore {
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TS mailbox directory must be absolute",
            ));
        }
        let directory = fs::open(path, DIR_FLAGS, Mode::empty())?;
        fs::accessat(
            &directory,
            ".",
            Access::READ_OK | Access::WRITE_OK | Access::EXEC_OK,
            AtFlags::empty(),
        )?;
        Ok(Self {
            directory,
            keys: std::array::from_fn(|_| Mutex::new(())),
            voice: Mutex::new(()),
            read_errors: AtomicU64::new(0),
        })
    }

    /// Recipient IDs are fixed-width OpenPGP KeyIDs. Reject other input before
    /// touching the directory so sanitization cannot alias another mailbox.
    fn lock_key(&self, key: &str) -> io::Result<(String, MutexGuard<'_, ()>)> {
        if key.len() != 16 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid mailbox KeyID",
            ));
        }
        let shard = usize::from_str_radix(&key[14..], 16).expect("validated hex") % self.keys.len();
        let lock = self.keys[shard]
            .lock()
            .map_err(|_| io::Error::other("mailbox lock poisoned"))?;
        Ok((key.to_ascii_uppercase(), lock))
    }

    fn read_mail(&self, name: &str) -> io::Result<Option<JsonFile<Vec<String>>>> {
        let result = read_json(&self.directory, name);
        if result.is_err() {
            self.read_errors.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn append(&self, key: &str, armor: String) -> io::Result<SaveResult> {
        let (key, _lock) = self.lock_key(key)?;
        let pending_name = format!("{key}.json");
        let inflight = self.read_mail(&format!("{key}.inflight.json"))?;
        let pending = self.read_mail(&pending_name)?;
        if inflight
            .iter()
            .chain(&pending)
            .any(|file| file.data.contains(&armor))
        {
            // A previous rename may have succeeded before its directory sync failed.
            fs::fsync(&self.directory)?;
            return Ok(SaveResult::Duplicate);
        }
        let (mut items, metadata) =
            pending.map_or((Vec::new(), None), |file| (file.data, Some(file.metadata)));
        items.push(armor);
        replace_json(&self.directory, &pending_name, &items, metadata.as_ref())?;
        Ok(SaveResult::Stored)
    }

    fn read_pending(&self, key: &str) -> io::Result<Vec<Stored>> {
        let (key, _lock) = self.lock_key(key)?;
        let inflight = self.read_mail(&format!("{key}.inflight.json"))?;
        let pending = self.read_mail(&format!("{key}.json"))?;
        let mut seen = HashSet::new();
        let items = inflight
            .iter()
            .chain(&pending)
            .flat_map(|file| &file.data)
            .filter(|armor| seen.insert(armor.as_str()))
            .map(|armor| Stored {
                armor: armor.clone(),
                // TS files keep only the armor. Replay neither pushes nor meters it.
                no_push: false,
                hop_bytes: 0,
                hops: 0,
            })
            .collect();
        Ok(items)
    }

    fn acknowledge(
        &self,
        key: &str,
        hash: &str,
        replace: impl Fn(&OwnedFd, &str, &[String], Option<&Stat>) -> io::Result<()>,
    ) -> io::Result<bool> {
        let (key, _lock) = self.lock_key(key)?;
        let pending = format!("{key}.json");
        let inflight = format!("{key}.inflight.json");
        // Validate both sources before touching either. If the second write
        // fails, a retry reads both actual versions and removes what remains.
        let files = [
            (&pending, self.read_mail(&pending)?),
            (&inflight, self.read_mail(&inflight)?),
        ];
        let mut removed = false;
        for (name, file) in files {
            let Some(JsonFile { mut data, metadata }) = file else {
                continue;
            };
            let before = data.len();
            data.retain(|armor| !armor_hash(armor).eq_ignore_ascii_case(hash));
            if before != data.len() {
                replace(&self.directory, name, &data, Some(&metadata))?;
                removed = true;
            }
        }
        if !removed {
            // Also durably confirm an idempotent retry after a visible rename.
            fs::fsync(&self.directory)?;
        }
        Ok(removed)
    }

    fn voice_directory(&self) -> rustix::io::Result<OwnedFd> {
        fs::openat(&self.directory, VOICE_DIR, DIR_FLAGS, Mode::empty())
    }

    fn write_offer(&self, record: &TsOffer) -> io::Result<()> {
        let _lock = self
            .voice
            .lock()
            .map_err(|_| io::Error::other("voice offer lock poisoned"))?;
        let dir = match self.voice_directory() {
            Ok(dir) => dir,
            Err(rustix::io::Errno::NOENT) => {
                match fs::mkdirat(&self.directory, VOICE_DIR, Mode::from_raw_mode(0o750)) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(err) => return Err(err.into()),
                }
                self.voice_directory()?
            }
            Err(err) => return Err(err.into()),
        };
        let name = voice_file_name(&record.call_id, &record.session_id);
        let prior = read_voice(&dir, &name, &record.call_id, &record.session_id)?;
        replace_json(
            &dir,
            &name,
            record,
            prior.as_ref().map(|file| &file.metadata),
        )?;
        // If this call created the voice directory, sync its entry as well.
        fs::fsync(&self.directory)?;
        Ok(())
    }

    fn read_offer(&self, call_id: &str, session_id: &str, now: i64) -> io::Result<Option<Offer>> {
        if call_id.is_empty() || session_id.is_empty() {
            return Ok(None);
        }
        let _lock = self
            .voice
            .lock()
            .map_err(|_| io::Error::other("voice offer lock poisoned"))?;
        let dir = match self.voice_directory() {
            Ok(dir) => dir,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let name = voice_file_name(call_id, session_id);
        let Some(JsonFile { data, .. }) = read_voice(&dir, &name, call_id, session_id)? else {
            return Ok(None);
        };
        let expires_at = data
            .expires_at
            .as_f64()
            .ok_or_else(|| io::Error::other("invalid voice offer expiry"))?;
        Ok((expires_at > now as f64).then_some(Offer {
            call_id: data.call_id,
            session_id: data.session_id,
            offer_armor: data.offer_armor,
            expires_at: expires_at.ceil() as i64,
        }))
    }
}

impl MailboxStore for TsMailboxStore {
    fn save(&self, user_key: &str, item: Stored) -> bool {
        self.save_result(user_key, item) == SaveResult::Stored
    }

    fn save_result(&self, user_key: &str, item: Stored) -> SaveResult {
        self.append(user_key, item.armor).unwrap_or_else(|error| {
            tracing::error!(kind = ?error.kind(), "mailbox save failed");
            SaveResult::Failed
        })
    }

    fn pending(&self, user_key: &str) -> Vec<Stored> {
        self.pending_result(user_key).unwrap_or_default()
    }

    fn pending_result(&self, user_key: &str) -> Result<Vec<Stored>, StorageFailed> {
        self.read_pending(user_key).map_err(|error| {
            tracing::error!(kind = ?error.kind(), "mailbox read failed");
            StorageFailed
        })
    }

    fn remove_by_hash(&self, user_key: &str, hash: &str) -> bool {
        self.remove_result(user_key, hash).unwrap_or(false)
    }

    fn remove_result(&self, user_key: &str, hash: &str) -> Result<bool, StorageFailed> {
        self.acknowledge(user_key, hash, replace_json)
            .map_err(|error| {
                tracing::error!(kind = ?error.kind(), "mailbox acknowledgement failed");
                StorageFailed
            })
    }

    fn health(&self) -> StoreHealth {
        StoreHealth {
            read_errors: self.read_errors.load(Ordering::Relaxed),
            ..StoreHealth::default()
        }
    }
}

fn read_json<T: DeserializeOwned>(dir: impl AsFd, name: &str) -> io::Result<Option<JsonFile<T>>> {
    let handle = match fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(handle) => handle,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let metadata = fs::fstat(&handle)?;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected regular store file",
        ));
    }
    let data = serde_json::from_reader(io::BufReader::new(File::from(handle)))?;
    Ok(Some(JsonFile { data, metadata }))
}

fn replace_json(
    dir: &OwnedFd,
    name: &str,
    data: &(impl Serialize + ?Sized),
    previous: Option<&Stat>,
) -> io::Result<()> {
    let mut random = [0u8; 16];
    OsRng.fill_bytes(&mut random);
    let temp = format!(".conet-store-{}.tmp", hex::encode(random));
    let handle = fs::openat(
        dir,
        temp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    let result = (|| -> io::Result<()> {
        let mut file = File::from(handle);
        if let Some(previous) = previous {
            let created = fs::fstat(&file)?;
            if created.st_uid != previous.st_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "cannot retain original store file owner",
                ));
            }
            if created.st_gid != previous.st_gid {
                fs::fchown(&file, None, Some(Gid::from_raw(previous.st_gid)))?;
            }
        }
        serde_json::to_writer_pretty(&mut file, data)?;
        if let Some(previous) = previous {
            let mode = Mode::from_raw_mode(previous.st_mode);
            fs::fchmod(&file, mode)?;
            if Mode::from_raw_mode(fs::fstat(&file)?.st_mode) != mode {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "cannot retain original store file permissions",
                ));
            }
        }
        file.sync_all()?;
        fs::renameat(dir, temp.as_str(), dir, name)?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = fs::unlinkat(dir, temp.as_str(), AtFlags::empty());
        return Err(err);
    }
    fs::fsync(dir)?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TsOffer {
    call_id: String,
    session_id: String,
    offer_armor: String,
    expires_at: serde_json::Number,
    stored_at: i64,
}

fn voice_file_name(call_id: &str, session_id: &str) -> String {
    let key = format!("{}|{}", call_id.to_lowercase(), session_id.to_lowercase());
    let safe: String = key
        .encode_utf16()
        .map(|unit| {
            let b = u8::try_from(unit).unwrap_or_default();
            if b.is_ascii_alphanumeric() || b"._|-".contains(&b) {
                char::from(b)
            } else {
                '_'
            }
        })
        .collect();
    format!("{safe}.json")
}

fn read_voice(
    dir: &OwnedFd,
    name: &str,
    call_id: &str,
    session_id: &str,
) -> io::Result<Option<JsonFile<TsOffer>>> {
    let result: Option<JsonFile<TsOffer>> = read_json(dir, name)?;
    if result.as_ref().is_some_and(|file| {
        file.data.call_id.trim().to_lowercase() != call_id.to_lowercase()
            || file.data.session_id.trim().to_lowercase() != session_id.to_lowercase()
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "voice offer identifiers do not match",
        ));
    }
    Ok(result)
}

impl OfferStore for TsMailboxStore {
    fn put(&self, call_id: &str, session_id: &str, armor: &str, expires_at: i64, now: i64) -> bool {
        let record = TsOffer {
            call_id: call_id.into(),
            session_id: session_id.into(),
            offer_armor: armor.into(),
            expires_at: expires_at.into(),
            stored_at: now,
        };
        self.write_offer(&record)
            .map_err(|error| {
                tracing::error!(kind = ?error.kind(), "voice offer write failed");
            })
            .is_ok()
    }

    fn get(&self, call_id: &str, session_id: &str, now: i64) -> Option<Offer> {
        self.read_offer(call_id, session_id, now)
            .unwrap_or_else(|error| {
                tracing::error!(kind = ?error.kind(), "voice offer read failed");
                None
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs as stdfs;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    const KEY: &str = "ABCDEF01456789FF";
    const PENDING: &str = "ABCDEF01456789FF.json";
    const INFLIGHT: &str = "ABCDEF01456789FF.inflight.json";

    fn item(armor: &str) -> Stored {
        Stored {
            armor: armor.into(),
            no_push: true,
            hop_bytes: 128,
            hops: 2,
        }
    }

    fn armors(store: &TsMailboxStore) -> Vec<String> {
        store
            .pending_result(KEY)
            .unwrap()
            .into_iter()
            .map(|item| item.armor)
            .collect()
    }

    #[test]
    fn raw_arrays_merge_inflight_first_and_keep_only_unacked_armors_on_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let pending = dir.path().join(PENDING);
        let inflight = dir.path().join(INFLIGHT);
        let old_pending = br#"["pending", "both"]"#;
        let old_inflight = br#"["both", "inflight"]"#;
        stdfs::write(&pending, old_pending).unwrap();
        stdfs::write(&inflight, old_inflight).unwrap();
        stdfs::set_permissions(&pending, stdfs::Permissions::from_mode(0o640)).unwrap();
        let old = stdfs::metadata(&pending).unwrap();

        let store = TsMailboxStore::open(dir.path()).unwrap();
        assert_eq!(armors(&store), ["both", "inflight", "pending"]);
        assert_eq!(stdfs::read(&pending).unwrap(), old_pending);
        assert_eq!(stdfs::read(&inflight).unwrap(), old_inflight);
        assert_eq!(
            store.save_result(KEY, item("inflight")),
            SaveResult::Duplicate
        );
        assert_eq!(
            store.save_result(&KEY.to_ascii_lowercase(), item("new\narmor")),
            SaveResult::Stored
        );
        let raw: Vec<String> = serde_json::from_slice(&stdfs::read(&pending).unwrap()).unwrap();
        assert_eq!(raw, ["pending", "both", "new\narmor"]);
        let current = stdfs::metadata(&pending).unwrap();
        assert_eq!(
            (current.uid(), current.gid(), current.mode()),
            (old.uid(), old.gid(), old.mode())
        );

        let ack = armor_hash("both");
        assert_eq!(store.remove_result(KEY, &ack), Ok(true));
        drop(store);
        let store = TsMailboxStore::open(dir.path()).unwrap();
        assert_eq!(armors(&store), ["inflight", "pending", "new\narmor"]);
        assert_eq!(store.remove_result(KEY, &ack), Ok(false));
        assert_eq!(store.remove_result(KEY, &armor_hash("inflight")), Ok(true));
        assert_eq!(stdfs::read(&inflight).unwrap(), b"[]");
        assert_eq!(stdfs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn malformed_and_symlink_files_never_become_empty_or_get_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let store = TsMailboxStore::open(dir.path()).unwrap();
        assert!(armors(&store).is_empty());
        let pending = dir.path().join(PENDING);
        let inflight = dir.path().join(INFLIGHT);
        stdfs::write(&pending, br#"["keep"]"#).unwrap();
        stdfs::write(&inflight, br#"["good", false]"#).unwrap();
        assert_eq!(store.pending_result(KEY), Err(StorageFailed));
        assert_eq!(store.save_result(KEY, item("other")), SaveResult::Failed);
        assert_eq!(
            store.remove_result(KEY, &armor_hash("keep")),
            Err(StorageFailed)
        );
        assert_eq!(stdfs::read(&pending).unwrap(), br#"["keep"]"#);
        assert_eq!(stdfs::read(&inflight).unwrap(), br#"["good", false]"#);
        assert_eq!(store.health().read_errors, 3);

        stdfs::remove_file(&inflight).unwrap();
        symlink(dir.path().join("missing-target"), &inflight).unwrap();
        assert_eq!(store.pending_result(KEY), Err(StorageFailed));
        assert_eq!(store.save_result(KEY, item("other")), SaveResult::Failed);
        assert!(stdfs::symlink_metadata(inflight).unwrap().is_symlink());
        assert_eq!(store.pending_result("../not-a-key"), Err(StorageFailed));
        assert!(TsMailboxStore::open(&dir.path().join("unavailable")).is_err());
    }

    #[test]
    fn partial_ack_failure_does_not_confirm_and_can_be_retried() {
        let dir = tempfile::tempdir().unwrap();
        stdfs::write(dir.path().join(PENDING), br#"["ack", "pending"]"#).unwrap();
        stdfs::write(dir.path().join(INFLIGHT), br#"["ack", "inflight"]"#).unwrap();
        let store = TsMailboxStore::open(dir.path()).unwrap();
        let hash = armor_hash("ack");
        let result = store.acknowledge(KEY, &hash, |dir, name, items, prev| {
            if name == INFLIGHT {
                return Err(io::Error::other("synthetic second replacement failure"));
            }
            replace_json(dir, name, items, prev)
        });
        assert!(result.is_err());
        assert_eq!(armors(&store), ["ack", "inflight", "pending"]);
        drop(store);

        let store = TsMailboxStore::open(dir.path()).unwrap();
        assert_eq!(store.remove_result(KEY, &hash), Ok(true));
        assert_eq!(store.remove_result(KEY, &hash), Ok(false));
        assert_eq!(armors(&store), ["inflight", "pending"]);
    }

    #[test]
    fn concurrent_posts_keep_one_copy_of_each_armor() {
        let dir = tempfile::tempdir().unwrap();
        let store = TsMailboxStore::open(dir.path()).unwrap();
        std::thread::scope(|scope| {
            let store = &store;
            for i in 0..8 {
                scope.spawn(move || {
                    assert_eq!(
                        store.save_result(KEY, item(&i.to_string())),
                        SaveResult::Stored
                    );
                    assert_eq!(
                        store.save_result(KEY, item(&i.to_string())),
                        SaveResult::Duplicate
                    );
                });
            }
        });
        assert_eq!(armors(&store).len(), 8);
    }

    #[test]
    fn voice_records_use_the_ts_path_fields_and_millisecond_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let voice_dir = dir.path().join(VOICE_DIR);
        stdfs::create_dir(&voice_dir).unwrap();
        let session = "SESSION00000000001";
        let existing = voice_dir.join("old_call|session00000000001.json");
        let old_bytes = br#"{"callId":"Old/Call","sessionId":"SESSION00000000001","offerArmor":"existing","expiresAt":1001.5,"storedAt":900}"#;
        stdfs::write(&existing, old_bytes).unwrap();
        let store = TsMailboxStore::open(dir.path()).unwrap();
        let old = store.get("OLD/CALL", session, 1001).unwrap();
        assert_eq!(old.offer_armor, "existing");
        assert!(store.get("old/call", session, 1002).is_none());
        assert!(!store.put(
            "old_call",
            session,
            "must not alias the TS record",
            3000,
            1000
        ));
        assert_eq!(stdfs::read(existing).unwrap(), old_bytes);

        assert!(store.put("New:Call", session, "new offer", 2000, 1000));
        drop(store);
        let value: serde_json::Value = serde_json::from_slice(
            &stdfs::read(voice_dir.join("new_call|session00000000001.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(value["callId"], "New:Call");
        assert_eq!(value["offerArmor"], "new offer");
        assert_eq!(value["expiresAt"], 2000);
        assert_eq!(value["storedAt"], 1000);
        let store = TsMailboxStore::open(dir.path()).unwrap();
        assert_eq!(
            store.get("new:call", session, 1999).unwrap().offer_armor,
            "new offer"
        );
        assert!(store.get("new:call", session, 2000).is_none());
    }
}
