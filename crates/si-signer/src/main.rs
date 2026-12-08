//! `conet-signer init|serve`.
//!
//! keygen: generate a new wallet and route key inside the signer and seal them (no shell, no
//!        passphrase); prints only the public values for registration.
//! init:  seal an existing wallet key and route PGP key into a keystore file.
//!        Secrets come from environment variables, never argv:
//!        CONET_INIT_WALLET_KEY (0x hex), CONET_INIT_PGP_PASS (may be empty); the armored
//!        key from `--pgp-key <file>`.
//! import-ts-setup: seal the node identity a CoNET-SI (TS) node already has, read from its
//!        `nodeSetup.json` (`--setup <path>`, may be `/dev/fd/3`), checked against the PUBLIC wallet and
//!        route encryption sub-key ID the caller expects (`--expect-wallet`, `--expect-key-id`, both
//!        required). Keys never touch argv, environment or output; only public values are printed.
//! first-start: (root) the non-interactive first start under systemd: checks the node's init.json,
//!        makes sure the KEK credential exists, and runs `first-start-seal` as the signer account.
//!        See `first_start.rs`; the identity is created once and an existing one is never replaced.
//! first-start-seal: (signer account) reuse, generate or import the node identity, atomically.
//! serve: open the keystore and answer the network process on a Unix socket.
//!        `--quota-state <file>` (required with `--anchor-node-id`) keeps the daily quota ledger;
//!        `--quota-config <json>` overrides the defaults (see quota.example.json).
//!        `--topup-config <json>` with `--topup-state <file>` enables the approved main-wallet
//!        topUp entry for AUTO-TOPUP (see topup.example.json); both or neither.
//! The KEK comes from systemd-creds (`$CREDENTIALS_DIRECTORY/conet-node-kek`).
//! An explicit local fixture file is available only with the `test-fault` feature.
use si_signer::{atomic, first_start, init_config, kek, keystore, server, service_ready, ts_setup};
use std::path::PathBuf;
use std::sync::Arc;
use zeroize::Zeroizing;

/// The value of flag `name`: the token after it. A flag with no value never takes the next flag
/// (`--…`) as its value; that is what an empty `${VAR}` expanded by systemd looks like.
fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    arg_in(&a, name)
}
fn arg_in(args: &[String], name: &str) -> Option<String> {
    let i = args.iter().position(|x| x == name)?;
    let v = args.get(i + 1)?;
    (!v.starts_with("--")).then(|| v.clone())
}
/// The value flags this binary reads through `arg()`. `--allow-bind` is a switch (`flag()`).
/// A release build reads the unconditional entries only; the test-fault entries are compiled out.
const VALUE_FLAGS: &[&str] = &[
    "--allow-uid",
    "--anchor-node-id",
    "--create",
    "--expect-key-id",
    "--expect-wallet",
    "--init-config",
    #[cfg(feature = "test-fault")]
    "--insecure-kek-file",
    "--kek-credential",
    "--keystore",
    #[cfg(feature = "test-fault")]
    "--passwd-file",
    "--pgp-key",
    #[cfg(feature = "test-fault")]
    "--proc-dir",
    "--quota-config",
    "--quota-state",
    "--setup",
    "--socket",
    #[cfg(feature = "test-fault")]
    "--systemd-creds",
    #[cfg(feature = "test-fault")]
    "--systemd-run",
    "--topup-config",
    "--topup-state",
    #[cfg(feature = "test-fault")]
    "--ts-home-base",
    #[cfg(feature = "test-fault")]
    "--ts-root-home",
    #[cfg(feature = "test-fault")]
    "--ts-unit-dirs",
    "--verifying-contract",
];

/// The switches (flags that take no value) this binary reads through `flag()`.
#[cfg_attr(feature = "test-fault", allow(dead_code))]
const SWITCHES: &[&str] = &["--allow-bind"];

/// Usage flags. 45c5ab32 answered each with the usage line and exit status 0 (the fall-through arm
/// of `run`); they keep that behavior, so they belong to the release table as well.
#[cfg_attr(feature = "test-fault", allow(dead_code))]
const USAGE_FLAGS: &[&str] = &["--help", "-h", "--version"];

/// Flags that exist only so tests can point `first-start` at a scratch host (a fake passwd file, a
/// stand-in `systemd-run`, a fake `/proc`, ...). A release build does not contain them and refuses
/// them like any other unknown option: the program that runs as root must not be steerable away
/// from the real system files. They exist only in builds with the `test-fault` feature, which this
/// package enables for its own tests through a dev-dependency.
#[cfg(feature = "test-fault")]
#[cfg_attr(feature = "test-fault", allow(dead_code))]
const TEST_HOOK_FLAGS: [&str; 7] = [
    "--passwd-file",
    "--proc-dir",
    "--systemd-creds",
    "--systemd-run",
    "--ts-home-base",
    "--ts-root-home",
    "--ts-unit-dirs",
];

/// The first test-hook flag present in `args`, by name.
#[cfg(feature = "test-fault")]
#[cfg_attr(feature = "test-fault", allow(dead_code))]
fn test_hook_flag(args: &[String]) -> Option<&'static str> {
    TEST_HOOK_FLAGS
        .iter()
        .copied()
        .find(|f| args.iter().any(|a| a == f))
}

/// True when a value is present and usable: not missing, not another flag, not blank.
fn has_value(v: Option<&String>) -> bool {
    v.is_some_and(|v| !v.starts_with("--") && !v.trim().is_empty())
}

/// The first value flag that appears without a usable value. Returns the flag name only.
fn valueless_flag(args: &[String]) -> Option<&'static str> {
    VALUE_FLAGS.iter().copied().find(|f| {
        args.iter()
            .enumerate()
            .any(|(i, a)| a == f && !has_value(args.get(i + 1)))
    })
}

/// True when `args` (after the program name) holds a `--` option that is in none of `known`. Values
/// never start with `--` (`arg()` refuses them), so a `--` token is always an option. Only the fact
/// is reported: the caller prints a fixed message, never the token, which could carry a secret.
/// Single-dash tokens are not options here, as before.
#[cfg_attr(feature = "test-fault", allow(dead_code))]
fn has_unknown_option(args: &[String], known: &[&[&str]]) -> bool {
    args.iter()
        .skip(1)
        .any(|a| a.starts_with("--") && !known.iter().any(|t| t.contains(&a.as_str())))
}

/// `--allow-uid`: the only peer uid the signer accepts. Required for `serve`. Missing, empty,
/// non-numeric, negative or above u32 refuses to start; the check is never skipped.
fn allow_uid_from(value: Option<&str>) -> Result<u32, String> {
    let v = value.ok_or_else(|| "--allow-uid <uid> is required".to_string())?;
    v.trim()
        .parse::<u32>()
        .map_err(|_| "--allow-uid must be a uid (0 to 4294967295)".to_string())
}

/// `--quota-state` and `--quota-config` go together. There is no built-in config. Neither flag:
/// no quota ledger, so quota-gated requests are refused.
fn quota_flags<'a>(
    state: Option<&'a str>,
    config: Option<&'a str>,
) -> Result<Option<(&'a str, &'a str)>, String> {
    match (state, config) {
        (None, None) => Ok(None),
        (Some(s), Some(c)) => Ok(Some((s, c))),
        (Some(_), None) => {
            Err("--quota-state needs --quota-config (no default quota is used)".into())
        }
        (None, Some(_)) => Err("--quota-config needs --quota-state".into()),
    }
}

fn flag(name: &str) -> bool {
    std::env::args().any(|a| a == name)
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("Error: {e}");
        // First-start refusals carry a fixed, distinguishable status (see `first_start.rs`).
        let code = e
            .downcast_ref::<first_start::FirstStartError>()
            .map_or(1, first_start::FirstStartError::exit_code);
        std::process::exit(code);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    // Fail closed: a value flag given without a usable value stops the start. Nothing falls back
    // to a default or to "not configured". Only the flag name is printed, never a value.
    let argv: Vec<String> = std::env::args().collect();
    if let Some(flag) = valueless_flag(&argv) {
        return Err(format!("{flag} is given without a value; refusing to start").into());
    }
    // A release build reads only its formal options and the usage flags. Any other `--` option stops
    // the start: a stray test flag (for example `--passwd-file`) must never be ignored, because
    // first-start would then run against the real system. The message names neither the option nor
    // its value.
    #[cfg(not(feature = "test-fault"))]
    if has_unknown_option(&argv, &[VALUE_FLAGS, SWITCHES, USAGE_FLAGS]) {
        return Err("unknown option; this build refuses options it does not read".into());
    }
    // The KEK is read only by the commands that open or seal a keystore (not by `first-start`,
    // which runs as root before the KEK credential may even exist).
    let load_kek = || -> Result<Zeroizing<[u8; 32]>, Box<dyn std::error::Error>> {
        #[cfg(feature = "test-fault")]
        let result = match arg("--insecure-kek-file") {
            Some(path) => {
                eprintln!(
                    "WARNING: --insecure-kek-file is for tests only; production uses systemd-creds"
                );
                kek::load_test_file(std::path::Path::new(&path))
            }
            None => kek::load(),
        };
        #[cfg(not(feature = "test-fault"))]
        let result = kek::load();
        result.map_err(|e| {
            let d = match e {
                kek::KekError::NotProvided => "not_provided",
                kek::KekError::Read(_) => "read",
                kek::KekError::Format => "format",
            };
            first_start::FirstStartError(format!("KEK_UNDECRYPTABLE:{d}")).into()
        })
    };
    match std::env::args().nth(1).as_deref() {
        Some("first-start") => {
            // The stand-in system paths exist only in test-fault builds. A release build always uses
            // the real system paths; its unit never passes these options (see `has_unknown_option`).
            #[cfg(feature = "test-fault")]
            let (home_base, root_home, passwd, systemd_run, systemd_creds, unit_dirs, proc_dir) = (
                PathBuf::from(arg("--ts-home-base").unwrap_or_else(|| "/home".into())),
                PathBuf::from(arg("--ts-root-home").unwrap_or_else(|| "/root".into())),
                PathBuf::from(arg("--passwd-file").unwrap_or_else(|| "/etc/passwd".into())),
                arg("--systemd-run").unwrap_or_else(|| "systemd-run".into()),
                arg("--systemd-creds").unwrap_or_else(|| "systemd-creds".into()),
                arg("--ts-unit-dirs")
                    .unwrap_or_else(|| {
                        "/etc/systemd/system:/usr/lib/systemd/system:/lib/systemd/system".into()
                    })
                    .split(':')
                    .map(PathBuf::from)
                    .collect::<Vec<PathBuf>>(),
                PathBuf::from(arg("--proc-dir").unwrap_or_else(|| "/proc".into())),
            );
            #[cfg(not(feature = "test-fault"))]
            let (home_base, root_home, passwd, systemd_run, systemd_creds, unit_dirs, proc_dir) = (
                PathBuf::from("/home"),
                PathBuf::from("/root"),
                PathBuf::from("/etc/passwd"),
                "systemd-run".to_string(),
                "systemd-creds".to_string(),
                "/etc/systemd/system:/usr/lib/systemd/system:/lib/systemd/system"
                    .split(':')
                    .map(PathBuf::from)
                    .collect::<Vec<PathBuf>>(),
                PathBuf::from("/proc"),
            );
            let init_cfg = PathBuf::from(
                arg("--init-config").unwrap_or_else(|| init_config::DEFAULT_PATH.into()),
            );
            let keystore_path = PathBuf::from(
                arg("--keystore").unwrap_or_else(|| "/var/lib/conet-signer/keystore.json".into()),
            );
            let kek_cred = PathBuf::from(
                arg("--kek-credential")
                    .unwrap_or_else(|| "/etc/credstore.encrypted/conet-node-kek".into()),
            );
            let exe = std::env::current_exe()?;
            first_start::stage_a(&first_start::StageA {
                init_config: &init_cfg,
                keystore: &keystore_path,
                kek_credential: &kek_cred,
                exe: &exe,
                systemd_run: &systemd_run,
                systemd_creds: &systemd_creds,
                ts_home_base: &home_base,
                ts_root_home: &root_home,
                ts_unit_dirs: &unit_dirs,
                proc_dir: &proc_dir,
                passwd: &passwd,
            })?;
        }
        Some("first-start-seal") => {
            let kek = load_kek()?;
            let keystore_path = PathBuf::from(arg("--keystore").ok_or("--keystore <path>")?);
            let expect = match (arg("--expect-wallet"), arg("--expect-key-id")) {
                (Some(w), Some(k)) => Some((w, k)),
                (None, None) => None,
                _ => return Err("--expect-wallet and --expect-key-id go together".into()),
            };
            let create = match arg("--create").as_deref() {
                Some("refuse") => first_start::Create::Refuse,
                Some("generate") => first_start::Create::Generate,
                Some("ts-import") => {
                    let (w, k) = expect
                        .clone()
                        .ok_or("ts-import needs --expect-wallet and --expect-key-id")?;
                    // The setup file arrives only as a systemd credential, never as a path argument.
                    let dir = std::env::var_os("CREDENTIALS_DIRECTORY")
                        .ok_or("no credentials directory")?;
                    let p = std::path::Path::new(&dir).join(first_start::SETUP_CREDENTIAL);
                    first_start::Create::TsImport {
                        setup: read_setup(&p)?,
                        expect_wallet: w,
                        expect_key_id: k,
                    }
                }
                _ => return Err("--create refuse|generate|ts-import".into()),
            };
            let o = first_start::seal_stage(first_start::SealRequest {
                keystore: &keystore_path,
                kek: &kek,
                create,
                expect_existing: expect,
            })?;
            if o.stale_temps_removed > 0 {
                println!(
                    "removed {} incomplete earlier attempt file(s)",
                    o.stale_temps_removed
                );
            }
            if o.lost_race {
                println!("another first start published first; reusing its identity");
            }
            // Public values only.
            println!(
                "source: {}\nwallet: {}\nkeyId: {}",
                o.source.label(),
                o.wallet,
                o.key_id
            );
        }
        Some("init") => {
            let kek = load_kek()?;
            let out = PathBuf::from(arg("--keystore").ok_or("--keystore <path>")?);
            if out.exists() {
                return Err("keystore exists; refusing to overwrite".into());
            }
            let secrets = keystore::Secrets {
                wallet_hex: std::env::var("CONET_INIT_WALLET_KEY")
                    .map_err(|_| "CONET_INIT_WALLET_KEY")?,
                pgp_armored: std::fs::read_to_string(arg("--pgp-key").ok_or("--pgp-key <file>")?)?,
                pgp_pass: std::env::var("CONET_INIT_PGP_PASS").unwrap_or_default(),
                previous_pgp_armored: String::new(),
                previous_pgp_pass: String::new(),
            };
            let sealed = Zeroizing::new(keystore::seal(&kek, &secrets).map_err(|e| e.to_string())?);
            publish_keystore(&out, sealed.as_bytes())?;
            println!("keystore written");
        }
        Some("import-ts-setup") => {
            let kek = load_kek()?;
            let out = PathBuf::from(arg("--keystore").ok_or("--keystore <path>")?);
            if out.exists() {
                return Err("keystore exists; refusing to overwrite".into());
            }
            let setup = arg("--setup").ok_or("--setup <path to nodeSetup.json>")?;
            let want_wallet = arg("--expect-wallet").ok_or("--expect-wallet <0x address>")?;
            let want_key_id = arg("--expect-key-id").ok_or("--expect-key-id <16 hex>")?;
            let bytes = read_setup(std::path::Path::new(&setup))?;
            let imported = ts_setup::import(&bytes, &want_wallet, &want_key_id)?;
            let sealed =
                Zeroizing::new(keystore::seal(&kek, &imported.secrets).map_err(|e| e.to_string())?);
            publish_keystore(&out, sealed.as_bytes())?;
            // Public values only, for the receipt: they match the expected values or we never get here.
            println!(
                "keystore written\nwallet: {}\nkeyId: {}",
                imported.wallet, imported.key_id
            );
        }
        Some("keygen") => {
            let kek = load_kek()?;
            let out = PathBuf::from(arg("--keystore").ok_or("--keystore <path>")?);
            if out.exists() {
                return Err("keystore exists; refusing to overwrite".into());
            }
            let (secrets, public) = keystore::generate().map_err(|e| e.to_string())?;
            let sealed = Zeroizing::new(keystore::seal(&kek, &secrets).map_err(|e| e.to_string())?);
            publish_keystore(&out, sealed.as_bytes())?;
            // Public values only: wallet address and route key, for node registration.
            let wallet = si_crypto::eth::EthKey::from_hex(&secrets.wallet_hex)
                .map_err(|e| e.to_string())?
                .address();
            let cert =
                si_crypto::opgp::PublicCert::from_armor(&public).map_err(|e| e.to_string())?;
            println!(
                "wallet: {wallet}\nkeyId: {}\n{public}",
                cert.enc_key_id().unwrap_or_default()
            );
        }
        Some(cmd @ ("rotate-route" | "retire-route")) => {
            // R11: new route key with a transition (old key still decrypts), then retire the old one.
            let kek = load_kek()?;
            let path = PathBuf::from(arg("--keystore").ok_or("--keystore <path>")?);
            let mut secrets = keystore::open(&kek, &std::fs::read_to_string(&path)?)
                .map_err(|e| e.to_string())?;
            let public = if cmd == "rotate-route" {
                Some(keystore::rotate_route(&mut secrets).map_err(|e| e.to_string())?)
            } else {
                keystore::retire_previous(&mut secrets);
                None
            };
            let sealed = Zeroizing::new(keystore::seal(&kek, &secrets).map_err(|e| e.to_string())?);
            // Atomic replace: the keystore is never seen half-written.
            atomic::replace(&path, sealed.as_bytes())?;
            match public {
                Some(p) => {
                    let id = si_crypto::opgp::PublicCert::from_armor(&p)
                        .map_err(|e| e.to_string())?
                        .enc_key_id()
                        .unwrap_or_default();
                    println!("new route keyId: {id}\n{p}\nrestart conet-signer and conet-node; register the new key; retire the old one after clients moved");
                }
                None => println!("previous route key removed; restart conet-signer and conet-node"),
            }
        }
        Some("topup-ledger-init") => {
            // The operator creates the AUTO-TOPUP ledger once (mode 0600), never over an existing one.
            let state = PathBuf::from(arg("--topup-state").ok_or("--topup-state <file>")?);
            si_signer::topup_policy::TopUpLedger::create(&state)?;
            println!("topup ledger created");
        }
        Some("serve") => {
            let kek = load_kek()?;
            // Required: the peer-uid check is the only gate on who may connect. It is never off.
            let allow_uid = allow_uid_from(arg("--allow-uid").as_deref())?;
            let socket = PathBuf::from(arg("--socket").ok_or("--socket <path>")?);
            let cfg = server::SignerConfig {
                keystore_file: std::fs::read_to_string(
                    arg("--keystore").ok_or("--keystore <path>")?,
                )?,
                kek,
                verifying_contract: arg("--verifying-contract")
                    .ok_or("--verifying-contract <NodeRegistryV2 address>")?,
                allow_bind: flag("--allow-bind"),
                anchor_node_id: arg("--anchor-node-id"),
                allow_uid: Some(allow_uid),
                // The built-in quota defaults are N6 proposals, pending approval, so they are never
                // used: a quota ledger needs an explicit config file.
                quota: match quota_flags(
                    arg("--quota-state").as_deref(),
                    arg("--quota-config").as_deref(),
                )? {
                    None => None,
                    Some((state, config)) => {
                        let qc = serde_json::from_str(&std::fs::read_to_string(config)?)?;
                        Some((qc, PathBuf::from(state)))
                    }
                },
                // AUTO-TOPUP entry (approved 2026-11-09): both flags or neither.
                topup: match (arg("--topup-config"), arg("--topup-state")) {
                    (None, None) => None,
                    (Some(c), Some(st)) => Some((
                        serde_json::from_str(&std::fs::read_to_string(c)?)?,
                        PathBuf::from(st),
                    )),
                    _ => return Err("--topup-config and --topup-state go together".into()),
                },
            };
            let signer = Arc::new(server::Signer::start(cfg).map_err(|e| e.0)?);
            let _ = std::fs::remove_file(&socket);
            let listener = tokio::net::UnixListener::bind(&socket)?;
            set_mode(&socket, 0o660)?;
            service_ready::notify()?;
            server::serve(listener, signer).await?;
        }
        _ => eprintln!(
            "usage: conet-signer keygen|init|rotate-route|retire-route|topup-ledger-init|serve ..."
        ),
    }
    Ok(())
}

/// The setup file, read-only, at most `MAX_SETUP_BYTES`. A `/dev/fd/N` path works (the caller opens
/// the file and passes the descriptor); nothing is written, moved or locked.
fn read_setup(path: &std::path::Path) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    use std::io::Read;
    // Allocated once at the largest size read, so no grown-and-freed copy is left behind.
    let mut buf = Zeroizing::new(Vec::with_capacity(ts_setup::MAX_SETUP_BYTES + 1));
    std::fs::File::open(path)?
        .take(ts_setup::MAX_SETUP_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > ts_setup::MAX_SETUP_BYTES {
        return Err("setup file too large".into());
    }
    Ok(buf)
}

/// Publish a new keystore: temporary file, fsync, atomic no-overwrite link (see `atomic`). An
/// existing file at `path` (even a damaged one) is never touched.
fn publish_keystore(path: &std::path::Path, data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    match atomic::publish_new(path, data)? {
        atomic::Published::Created => Ok(()),
        atomic::Published::Exists => Err("keystore exists; refusing to overwrite".into()),
    }
}

fn set_mode(path: &std::path::Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(test)]
mod arg_tests {
    use super::{
        allow_uid_from, arg_in, has_unknown_option, quota_flags, valueless_flag, SWITCHES,
        USAGE_FLAGS, VALUE_FLAGS,
    };
    #[cfg(feature = "test-fault")]
    use super::{test_hook_flag, TEST_HOOK_FLAGS};

    extern "C" {
        fn getuid() -> u32;
    }

    /// The uid of the test process itself.
    fn current_uid() -> u32 {
        // SAFETY: getuid has no preconditions and cannot fail.
        unsafe { getuid() }
    }

    #[test]
    fn allow_uid_accepts_the_current_process_uid() {
        let uid = current_uid();
        assert_eq!(allow_uid_from(Some(&uid.to_string())), Ok(uid));
        assert_eq!(allow_uid_from(Some(&format!(" {uid} "))), Ok(uid));
    }

    #[test]
    fn allow_uid_refuses_missing_empty_invalid_and_out_of_range_values() {
        for bad in [
            None,
            Some(""),
            Some("   "),
            Some("abc"),
            Some("-1"),
            Some("4294967296"),
            Some("1.5"),
        ] {
            assert!(allow_uid_from(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn quota_flags_go_together_and_have_no_default() {
        assert_eq!(quota_flags(None, None), Ok(None));
        assert_eq!(quota_flags(Some("/s"), Some("/c")), Ok(Some(("/s", "/c"))));
        assert!(quota_flags(Some("/s"), None).is_err());
        assert!(quota_flags(None, Some("/c")).is_err());
    }

    #[test]
    fn the_uid_and_quota_refusals_name_no_value() {
        let secret = "/secret/path";
        let msg = quota_flags(Some(secret), None).unwrap_err();
        assert!(!msg.contains(secret));
    }

    /// Every value flag this binary reads through `arg()`. `--allow-bind` is a switch (`flag()`).
    const FLAGS: [&str; 24] = [
        "--allow-uid",
        "--anchor-node-id",
        "--create",
        "--expect-key-id",
        "--expect-wallet",
        "--init-config",
        "--insecure-kek-file",
        "--kek-credential",
        "--keystore",
        "--passwd-file",
        "--pgp-key",
        "--proc-dir",
        "--quota-config",
        "--quota-state",
        "--setup",
        "--socket",
        "--systemd-creds",
        "--systemd-run",
        "--topup-config",
        "--topup-state",
        "--ts-home-base",
        "--ts-root-home",
        "--ts-unit-dirs",
        "--verifying-contract",
    ];

    fn argv(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn every_flag_takes_a_normal_value() {
        for f in FLAGS {
            assert_eq!(
                arg_in(&argv(&["bin", f, "v1"]), f),
                Some("v1".into()),
                "{f}"
            );
        }
    }

    #[test]
    fn every_flag_missing_from_argv_is_none() {
        for f in FLAGS {
            assert_eq!(arg_in(&argv(&["bin", "--other", "x"]), f), None, "{f}");
        }
    }

    #[test]
    fn every_flag_at_the_end_has_no_value() {
        for f in FLAGS {
            assert_eq!(arg_in(&argv(&["bin", "--other", "x", f]), f), None, "{f}");
        }
    }

    #[test]
    fn every_flag_followed_by_a_flag_takes_no_value_and_the_next_flag_still_parses() {
        for f in FLAGS {
            let next = if f == "--socket" {
                "--keystore"
            } else {
                "--socket"
            };
            let a = argv(&["bin", f, next, "/run/conet-signer/signer.sock"]);
            assert_eq!(arg_in(&a, f), None, "{f} took the next flag");
            assert_eq!(
                arg_in(&a, next),
                Some("/run/conet-signer/signer.sock".into()),
                "{next} after {f}"
            );
        }
    }

    #[test]
    fn a_single_dash_value_is_kept() {
        assert_eq!(
            arg_in(&argv(&["bin", "--allow-uid", "-1"]), "--allow-uid"),
            Some("-1".into())
        );
    }

    #[test]
    fn an_empty_value_is_kept_for_the_caller_to_judge() {
        assert_eq!(
            arg_in(&argv(&["bin", "--quota-state", ""]), "--quota-state"),
            Some(String::new())
        );
    }

    /// Under test-fault the list holds all 24 value flags; release holds the formal 16 only.
    #[cfg(feature = "test-fault")]
    #[test]
    fn the_value_list_is_the_one_arg_reads() {
        assert_eq!(VALUE_FLAGS, FLAGS);
    }

    /// The formal release options: sixteen value flags (plus the switch `--allow-bind`).
    const FORMAL_VALUE_FLAGS: [&str; 16] = [
        "--allow-uid",
        "--anchor-node-id",
        "--create",
        "--expect-key-id",
        "--expect-wallet",
        "--init-config",
        "--kek-credential",
        "--keystore",
        "--pgp-key",
        "--quota-config",
        "--quota-state",
        "--setup",
        "--socket",
        "--topup-config",
        "--topup-state",
        "--verifying-contract",
    ];

    /// Names that exist only in test-fault builds: the seven hooks and `--insecure-kek-file`.
    const TEST_ONLY_FLAGS: [&str; 8] = [
        "--insecure-kek-file",
        "--passwd-file",
        "--proc-dir",
        "--systemd-creds",
        "--systemd-run",
        "--ts-home-base",
        "--ts-root-home",
        "--ts-unit-dirs",
    ];

    #[test]
    fn release_value_flags_are_exactly_the_formal_table() {
        // With test-fault off, VALUE_FLAGS is the formal table, so the filter removes nothing.
        let release: Vec<&str> = VALUE_FLAGS
            .iter()
            .copied()
            .filter(|f| !TEST_ONLY_FLAGS.contains(f))
            .collect();
        assert_eq!(release, FORMAL_VALUE_FLAGS);
        assert_eq!(SWITCHES, &["--allow-bind"][..]);
        assert_eq!(USAGE_FLAGS, &["--help", "-h", "--version"][..]);
    }

    /// Whether the release table refuses `args`: formal values, the switch and the usage flags are
    /// known; any other `--` token is not.
    fn release_refuses(args: &[&str]) -> bool {
        has_unknown_option(
            &argv(args),
            &[&FORMAL_VALUE_FLAGS[..], SWITCHES, USAGE_FLAGS],
        )
    }

    #[test]
    fn release_accepts_the_formal_options_and_the_switch() {
        assert!(!release_refuses(&[
            "bin",
            "serve",
            "--allow-uid",
            "1",
            "--socket",
            "/s",
            "--allow-bind"
        ]));
        // A single-dash value is a value, not an option.
        assert!(!release_refuses(&["bin", "serve", "--allow-uid", "-1"]));
    }

    /// 45c5ab32 answered `--help`, `-h` and `--version` with the usage line and exit status 0; the
    /// release table keeps them known, so they are never refused (also at any position).
    #[test]
    fn release_accepts_help_h_and_version_as_the_baseline_does() {
        assert!(!release_refuses(&["bin", "--help"]));
        assert!(!release_refuses(&["bin", "-h"]));
        assert!(!release_refuses(&["bin", "--version"]));
        assert!(!release_refuses(&["bin", "serve", "--help"]));
    }

    #[test]
    fn release_refuses_an_unlisted_option_without_echoing_it() {
        assert!(release_refuses(&["bin", "serve", "--password=secret"]));
        assert!(release_refuses(&["bin", "--bogus-option"]));
    }

    /// Each of the eight test-only names (the seven hooks and `--insecure-kek-file`) is refused.
    #[test]
    fn every_test_only_flag_is_refused_by_the_release_table() {
        for flag in TEST_ONLY_FLAGS {
            assert!(
                release_refuses(&["bin", "first-start", flag, "x"]),
                "{flag} accepted"
            );
        }
    }

    macro_rules! release_refuses_test_only_option {
        ($($test:ident => $flag:literal;)*) => {
            $(
                #[test]
                fn $test() {
                    assert!(release_refuses(&["bin", "first-start", $flag, "x"]), "{} accepted", $flag);
                }
            )*
        };
    }

    release_refuses_test_only_option! {
        release_refuses_passwd_file => "--passwd-file";
        release_refuses_proc_dir => "--proc-dir";
        release_refuses_systemd_creds => "--systemd-creds";
        release_refuses_systemd_run => "--systemd-run";
        release_refuses_ts_home_base => "--ts-home-base";
        release_refuses_ts_root_home => "--ts-root-home";
        release_refuses_ts_unit_dirs => "--ts-unit-dirs";
        release_refuses_insecure_kek_file => "--insecure-kek-file";
    }

    #[test]
    fn every_value_flag_without_a_value_refuses_to_start() {
        // (argv tail after the flag, why) -- each must return that flag's name.
        for f in FLAGS {
            // last in argv
            assert_eq!(
                valueless_flag(&argv(&["bin", "serve", f])),
                Some(f),
                "{f} at end"
            );
            // followed by another flag
            assert_eq!(
                valueless_flag(&argv(&["bin", "serve", f, "--socket", "/run/s.sock"])),
                Some(f),
                "{f} then flag"
            );
            // empty string
            assert_eq!(
                valueless_flag(&argv(&["bin", "serve", f, ""])),
                Some(f),
                "{f} empty"
            );
            // whitespace only
            assert_eq!(
                valueless_flag(&argv(&["bin", "serve", f, "   "])),
                Some(f),
                "{f} blank"
            );
            // a tab/newline-only value is blank too
            assert_eq!(
                valueless_flag(&argv(&["bin", "serve", f, "\t\n"])),
                Some(f),
                "{f} tab"
            );
        }
    }

    #[test]
    fn every_value_flag_with_a_usable_value_starts() {
        for f in FLAGS {
            assert_eq!(
                valueless_flag(&argv(&["bin", "serve", f, "v1"])),
                None,
                "{f}"
            );
            // a single-dash value is a value
            assert_eq!(
                valueless_flag(&argv(&["bin", "serve", f, "-1"])),
                None,
                "{f} -1"
            );
        }
    }

    #[test]
    fn an_absent_value_flag_is_unchanged_and_starts() {
        // The flag not appearing at all: no valueless refusal, and arg() reports it as absent.
        // --allow-uid is the exception: it is required, so its absence is refused by
        // allow_uid_from (see allow_uid_refuses_missing_empty_invalid_and_out_of_range_values).
        for f in FLAGS.into_iter().filter(|f| *f != "--allow-uid") {
            let a = argv(&["bin", "serve", "--other", "x"]);
            assert_eq!(valueless_flag(&a), None, "{f} absent");
            assert_eq!(arg_in(&a, f), None, "{f} absent");
        }
        let a = argv(&["bin", "serve", "--other", "x"]);
        assert_eq!(valueless_flag(&a), None);
        assert!(allow_uid_from(arg_in(&a, "--allow-uid").as_deref()).is_err());
    }

    #[test]
    fn a_switch_without_a_value_is_not_refused() {
        // --allow-bind is a switch read through flag(); it takes no value.
        assert_eq!(
            valueless_flag(&argv(&["bin", "serve", "--allow-bind"])),
            None
        );
    }

    #[test]
    fn the_refusal_names_the_flag_and_nothing_else() {
        // Only the static flag name comes back, so no configured value can appear in the message.
        let secret = "SECRET-PATH-XYZ";
        let got = valueless_flag(&argv(&[
            "bin",
            "serve",
            "--keystore",
            secret,
            "--quota-state",
        ]));
        assert_eq!(got, Some("--quota-state"));
        assert!(!got.unwrap().contains(secret));
    }

    #[cfg(feature = "test-fault")]
    #[test]
    fn every_test_hook_flag_is_a_known_value_flag_and_is_found_by_name() {
        let argv = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for f in TEST_HOOK_FLAGS {
            assert!(VALUE_FLAGS.contains(&f), "{f} is not a value flag");
            assert_eq!(
                test_hook_flag(&argv(&["conet-signer", "first-start", f, "/x"])),
                Some(f)
            );
        }
        // The flags the unit really passes are not hooks.
        assert_eq!(
            test_hook_flag(&argv(&[
                "conet-signer",
                "first-start",
                "--init-config",
                "/etc/conet-node/init.json",
                "--keystore",
                "/var/lib/conet-signer/keystore.json",
                "--kek-credential",
                "/etc/credstore.encrypted/conet-node-kek",
            ])),
            None
        );
    }
}
