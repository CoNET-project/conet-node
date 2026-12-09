# conet-node APT package: layout, first start, upgrade

This is the layout of the signed APT package (`apt-get install conet-node`). The older templates in
`deploy/systemd/` describe the `/opt/conet-node` layout with an updater and a boot guard; the APT
package does not use them.

## What the package installs

| Path | What |
| --- | --- |
| `/usr/lib/conet-node/conet-node` | network process (mailbox, entry, forwarding); holds no keys |
| `/usr/lib/conet-node/conet-signer` | key-holding process, the first-start tool and the import tool |
| `/usr/lib/systemd/system/conet-node.service`, `conet-signer.service`, `conet-node-first-start.service` | `conet-node.service` is the operator unit. The signer and first-start units are static dependencies. |
| `/usr/lib/systemd/system/conet-node-prestart-upgrade.service`, `/usr/lib/conet-node/conet-node-prestart-upgrade` | one-shot unit and script that may upgrade the package before the start chain (see "Pre-start upgrade" below); not an operator unit |
| `/usr/lib/sysusers.d/conet-node.conf` | accounts `conet-signer` (uid 61050) and `conet-node` (uid 61051) |
| `/usr/lib/tmpfiles.d/conet-node.conf` | `/var/lib/conet-signer` (0700), `/etc/conet-node` (0755), `/etc/credstore.encrypted` (0700, empty) |
| `/usr/share/doc/conet-node/` | this file, `examples/node.env`, `examples/signer.env`, `examples/init.json`, `copyright` |

The maintainer script (`postinst`) runs `systemd-sysusers` and `systemd-tmpfiles --create`. On
upgrade it removes the two legacy `multi-user.target.wants` symlinks only when they target the
packaged internal units and preserves the legacy Redb command's upgrade record. It does not contact
the service manager. The package creates no configuration file under `/etc`; the
operator creates `/etc/conet-node/node.env`, `/etc/conet-node/signer.env` and, optionally,
`/etc/conet-node/init.json`. A missing `node.env` or `signer.env` stops the unit (no `-` prefix);
`node.env` may be empty when `init.json` carries the values. Removing or purging the package keeps
`/var/lib/conet-signer` and `/var/lib/conet-node`.

## Install and first start (no prompts anywhere)

For a host with a TS installation, complete the deployment CLI procedure below before starting the
APT service. On a fresh host, provision the empty mailbox directory `/home/peter/.data` owned by
`conet-node:conet-node` (61051:61051) with mode 0700 after package installation. Keep an existing
mailbox in place with its original ownership.

```sh
apt-get install conet-node
install -m 0644 /dev/null /etc/conet-node/node.env          # or fill it from examples/node.env
install -m 0644 /usr/share/doc/conet-node/examples/signer.env /etc/conet-node/signer.env
install -m 0644 /usr/share/doc/conet-node/examples/init.json /etc/conet-node/init.json   # edit it
systemctl daemon-reload
systemctl enable --now conet-node          # pulls in conet-signer and conet-node-first-start
journalctl -u conet-node-first-start -b    # the report: source, wallet, keyId (public values only)
```

Create `/etc/conet-node/init.json` only with `install -m 0644`, as above, never with a shell redirect or `cp`; then check that `stat -c '%a %U:%G' /etc/conet-node/init.json` prints `644 root:root`.

Use `conet-node.service` for starts, stops, restarts and boot enablement. systemd treats a start of
an already running unit as success using the same invocation. Direct starts of the internal units
are refused. A static unit has no boot enablement instructions even if a particular systemctl
version reports a successful but ineffective `enable` command.

systemd waits for first-start to succeed, then for the signer to open its credentials and bind its
permissioned Unix socket, and finally for the node to bind all configured listeners. Check the
unit results and their journals to distinguish each stage:

```sh
systemctl show -p ActiveState -p SubState -p Result conet-node-first-start.service conet-signer.service conet-node.service
journalctl -b -u conet-node-first-start.service -u conet-signer.service -u conet-node.service
```

Nothing in this path reads a terminal. `conet-node-first-start.service` is a one-shot unit with
`StandardInput=null`; the node identity and the key-encryption key (KEK) are made on the machine by
the program, never typed, never fetched from a remote, never printed.

What `conet-node-first-start.service` does, in order, every time it runs:

1. Reads `/etc/conet-node/init.json` (absent = none; damaged = refuse, see below).
2. **Keystore already there** (an existing Rust node, or an upgrade): light check only: regular
   file, owner, mode `0600`, public label readable; the KEK credential must exist. It prints the
   public wallet and route key ID and ends. It does not start the sealing stage, generate or import
   anything; the signer opens the keystore when it starts.
3. **No keystore**: looks for CoNET-SI (TS) traces: a `.CoNET-SI` or `CoNET-SI` directory in any home
   or in `/root`, a `conet.service` unit, a running TS process. With traces and `identity.mode`
   `auto` it refuses (`ts_node_detected`): choose `ts-import`, or `generate` with the explicit
   `confirm_generate_on_ts_host`. Without traces it makes the KEK if missing
   (`systemd-creds encrypt` fed from a pipe; on a host that has never encrypted a credential this also creates the host key `/var/lib/systemd/credential.secret`, which is why the unit may write `/var/lib/systemd`) and then runs the sealing stage as `conet-signer`
   (`systemd-run`, no network, `RuntimeMaxSec=120`, the KEK as an encrypted credential), which
   generates the wallet and route key, or imports the TS identity, and publishes the keystore
   atomically (temporary file, `fsync`, no-overwrite `link`, directory `fsync`, read-back; only then
   are the public values printed).
4. The identity is created **once**. Two first starts at the same moment end with one keystore and
   one public identity.

First start only makes the local identity. Registration on chain (NodeRegistryV2, GuardianNodesInfoV6)
is a separate step: the report ends with `registration: not performed`. Use `conet-register request`
with the printed wallet and route public key.

### init.json (node-provided settings)

`/etc/conet-node/init.json`, mode not writable by group or others. No secrets: `passwd`, `keychain`,
`pgpKey` and any other unknown key are refused (the message names the key, never a value).

```json
{ "version": 1,
  "http_port": 80, "https_port": 443,
  "public_ip": ["203.0.113.10"],
  "rpc": "https://rpc1.conet.network", "api_base": "https://beamio.ca",
  "identity": { "mode": "auto" } }
```

| Field | Meaning | Default |
| --- | --- | --- |
| `http_port` | HTTP listener `[::]:<port>` (TS `ipV4Port`) | 80 |
| `https_port` | HTTPS listener `[::]:<port>`; `0` = off. Other than 443, ACME uses DNS-01 | 443 |
| `public_ip` | list of addresses for `--public-ip`, or `"auto"` (global IPv4 of the local interfaces, same exclusions as the TS node). **Use explicit addresses on production nodes; `auto` can pick a different address than the TS node did on a multi-homed host** | unset |
| `rpc`, `api_base` | `--rpc`, `--api-base` (http or https URLs) | unset |
| `identity.mode` | `auto` (generate on a fresh host, refuse if TS traces), `generate`, `ts-import` | `auto` |
| `identity.confirm_generate_on_ts_host` | `true` allows `generate` on a host with TS traces (new identity; the report says so loudly) | false |
| `identity.ts_service_account` or `ts_setup_path` | where the TS `nodeSetup.json` is (`~<account>/.CoNET-SI/nodeSetup.json`, owner checked) | |
| `identity.expect_wallet`, `expect_key_id` | public values the imported identity must have; required for `ts-import`; also checked against an existing keystore | |

Priority per setting: command-line flag, then `init.json`, then the `node.env` variables
`CONET_RPC`, `BEAMIO_API_BASE`, `CONET_PUBLIC_IP`, then auto-detection, then the defaults. The unit
passes only `--init-config`, so an `init.json` port really is the listening port; without
`init.json`, a node with only `node.env` starts with exactly the flags the previous unit gave it.
A blank variable counts as unset and the start log says so by name (`environment variable CONET_RPC is set but empty; treated as unset`); the previous unit would have refused to start.

TS `nodeSetup.json` field names are understood too, so nothing from a TS setup is dropped silently:
`ipV4Port` and `ipV4` are consumed (as `http_port`, `public_ip`); `ipV6`, `ipV6Port`, `cpus`,
`platform_verison`, `DL_registeredData`, `dl_publicKeyArmored`, `sslDate`, `restartBlockNumber`
and the two prices `storage_price` and `outbound_price` are validated and **ignored** (no Rust code
consumes them; no billing is added; the start log names each ignored field); `keychain`, `passwd`,
`pgpKey` are refused.

### Refusals and what the operator does

The first-start report and the unit log carry a fixed code and a field name, never a value. The exit
status is fixed too.

| Code (exit) | Meaning | Operator exit (the program never does these itself) |
| --- | --- | --- |
| `KEYSTORE_PRESENT_KEK_MISSING` (70) | a keystore exists but the KEK credential does not | Restore the KEK: put back `/etc/credstore.encrypted/conet-node-kek` from backup **together with this host's systemd credential key (`/var/lib/systemd/credential.secret`) or TPM state**; the credential file alone cannot be opened on another host. For a node whose identity came from a TS `nodeSetup.json`: rename (do not delete) the old keystore, set `identity.mode` `ts-import` with the original file, restart: the same public identity comes back. For a node whose identity was generated here there is no original to import: it is lost with the KEK; to make a new identity, rename the old keystore by hand, start again, and register the new identity on chain again. |
| `KEYSTORE_UNREADABLE` (71) | keystore (or state directory) is not a plain private file/directory, wrong mode or owner, or cannot be read | Fix type, mode `0600` (directory `0700`) and owner `conet-signer`. Nothing was changed. |
| `KEYSTORE_RESIDUE` (72) | a non-empty keystore that does not parse or does not match its label (possibly a damaged identity that was once announced) | Keep the file. Restore from backup, or, for a TS identity, rename it and use `ts-import`. A 0-byte keystore is different: it cannot hold an identity, so it is renamed to `keystore.json.zero-byte.<time>.<pid>` automatically and the start continues; the log names the new file. |
| `KEK_UNDECRYPTABLE` (73) | the KEK credential cannot be used, or does not open the keystore (clone, reinstall, wrong host key/TPM) | As for 70: recover the original host credential key or the original KEK; never delete the keystore to "fix" this. |
| other (74) | init.json refused, TS traces, TS setup file checks, `ts-import` refused, no space, no `link` support, ... | The message names the check. An interrupted start leaves at most a hidden temporary file (`.keystore.json.tmp.<pid>.<id>`), cleared after ten minutes; it is never taken for the keystore. |

A full or read-only volume, or a file system without hard links, fails closed with exit 74: no
keystore appears, no copy or rename fallback is tried.

## Upgrade

`apt-get install conet-node` (or `apt-get upgrade`) replaces the binaries and units. After
installation run `systemctl daemon-reload`, then use `systemctl restart conet-node.service` at the
approved time. On the next start
`conet-node-first-start.service` finds the existing keystore, takes the light path and the node keeps
its identity. Nodes that only have `node.env` start with the same flags as before. Check:

```sh
journalctl -u conet-node-first-start -b | grep -E 'source:|wallet:|keyId:'   # same public values as before
systemctl cat conet-node.service conet-signer.service conet-node-first-start.service | grep -oE -- ' --[a-z][a-z-]*' | sort -u   # options the units pass; compare with the packaged /usr/lib units
```

## Pre-start upgrade: conet-node-prestart-upgrade.service

Each time the start chain runs, the one-shot unit `conet-node-prestart-upgrade.service` runs
`/usr/lib/conet-node/conet-node-prestart-upgrade` before `conet-node-first-start.service`,
`conet-signer.service` and `conet-node.service`. The script refreshes only the `conet-node` APT source.
When a newer candidate exists it downloads the candidate first and installs it after a successful
download; a failed download ends the run before dpkg starts. A lower candidate is installed only when
its APT pin priority is 1000 or more. A held package is never changed. After a version change the
script runs `systemctl daemon-reload` only and starts, restarts, enables or stops no unit.

- Units: `conet-node.service` pulls the unit in with `Wants=`. `conet-signer.service` and
  `conet-node-first-start.service` only order after it (`After=`), so restarting the signer alone does not run
  the upgrade. The unit has no `PartOf=` binding to `conet-node.service`, so a stop or restart of that unit never
  signals a dpkg run in progress. Every exit path returns 0, so when the upgrade fails the node starts with the
  installed version. Every run ends with an `elapsed_s=` line in the journal.
- `TimeoutStartSec=420` bounds the unit.
- `conet-node.service` has a planned runtime limit: `RuntimeMaxSec=24h` with
  `RuntimeRandomizedExtraSec=4h`, which adds a random extra time of up to four hours. When the limit
  is reached the service stops and, with `Restart=always`, starts again.
- Monitoring: judge failures by `err`-level journal entries only. Each planned restart may log one warning-level
  line, `conet-node.service: Failed with result 'timeout'.` That warning is expected and is not a failure.

Check after an upgrade: `journalctl -b -u conet-node-prestart-upgrade.service` shows the `result=` line.

## Identity: keep the node identity a CoNET-SI (TS) node already has

The node keeps its wallet and route key. They come from the node's own `nodeSetup.json`, the file a
CoNET-SI (TS) node keeps in the `.CoNET-SI` directory of the account that runs the TS service. Set
`identity.mode` to `ts-import` with the account, and the node's public wallet and route encryption
sub-key ID (from the on-chain node table) as `expect_*`:

```json
{ "version": 1,
  "public_ip": ["<the TS node's address>"],
  "identity": { "mode": "ts-import", "ts_service_account": "<account>",
                "expect_wallet": "0x<node wallet>", "expect_key_id": "<16 hex>" } }
```

The first-start unit checks that the file is a plain file owned by that account and not writable
by others, hands it to the sealing stage as a systemd credential (so no key or password appears in
argv or environment), and the sealing stage opens it, compares the public values with `expect_*`
**before** publishing, publishes, and reads back and compares again. A mismatch, a wrong password,
a damaged file stops it with a fixed code: no keystore is written and it never falls back to making
a new identity. A refusal in this stage can still leave behind what was made before it: the new KEK
credential, the systemd host key (`/var/lib/systemd/credential.secret`, if the host had none) and the
keystore lock file. Correct the cause and run it again; the KEK is reused. Do not delete these by
hand and do not expect a refused import to leave the host unchanged. The file itself is only read: it is never moved or edited, and later boots do not need it.
(`systemd-run` with `LoadCredential=` holds an in-memory copy of it for as long as the transient unit
exists; the copy vanishes when the unit ends, and `LimitCORE=0` keeps a crash from writing it to disk.)

The manual way still works and uses the same code: as root, make the KEK
(`systemd-creds encrypt --name=conet-node-kek - /etc/credstore.encrypted/conet-node-kek` fed from 32
random bytes on stdin) and run `conet-signer import-ts-setup` under `systemd-run` with
`LoadCredential=nodesetup:<path>`; then `systemctl enable --now conet-node.service`.

`signer.env` sets `CONET_NODE_REGISTRY=0x000…000`. This is a placeholder for the chat pilot (the
signer needs an address for its EIP-712 domain; NodeRegistryV2 is not deployed, the pilot requests
no statement, and `BindNode` stays refused; with the all-zero value the signer also refuses every EIP-712 statement request, `domain_placeholder`). It must be replaced with the real address when
NodeRegistryV2 is deployed. The signer was tested to start and serve chat with the all-zero value
(`the_all_zero_verifying_contract_placeholder_starts_and_serves_chat`).

## Offline mailbox files

The unit exposes only the original `/home/peter/.data` as `/run/conet-node/ts-mailbox` in the
network process namespace. It uses `--ts-mailbox-dir` to read and write the same `<KEYID>.json`
and `<KEYID>.inflight.json` files. The user HOME stays protected. Missing or incompatible mailbox
metadata stops startup. The package does not prepare a Redb mailbox or import, migrate or remove
legacy files. The explicit legacy Redb tools retain their own recovery requirements.

## Evidence log

- The official package does not contain the delivery evidence log.
- `conet-node.service` passes no evidence option.
- Passing such an option to the official binary is ignored and has no effect.

## Ports and addresses

By default the node listens on `[::]:80` and `[::]:443`, dual-stack while `net.ipv6.bindv6only=0`;
`http_port` and `https_port` in `init.json` change that. Check the sysctl before the first start.
HTTPS gets its certificate in-process (ACME TLS-ALPN-01 on 443) for `{routeKeyID}.conet.network`; the
first issuance happens at the first start, and a restart reuses the cache in `/var/lib/conet-node/acme`.

## /healthz certificate fields

`GET http://127.0.0.1:9180/healthz` (the `--health-listen` address; `127.0.0.1:9180` by default)
returns `200` whenever the endpoint answers. Certificate state is reported, not enforced, so a
`200` alone does not mean the certificate is healthy: read the fields below. The line is
`ok <version> nodes=… listens=… mailbox_damaged=… mailbox_read_errors=… ` followed by the
certificate fields.

| Field | Meaning | Normal value |
|---|---|---|
| `cert` | Certificate source in use: `alpn` (in-process TLS-ALPN-01), `dns01`, `static`, or `none` (no HTTPS listener) | `alpn` or `dns01` on an HTTPS node |
| `cert_not_after` | Expiry of the certificate being served (UTC); `unknown` when not known | A future date |
| `cert_days_left` | Whole days to expiry, rounded down; negative after expiry; `unknown` when not known | 15 or more (at 14, cert_alert decides) |
| `cert_renew_at` | When renewal starts; `unknown` when not known. ALPN: two-thirds into the certificate lifetime. DNS-01: expiry minus 30 days (built-in default, no CLI flag). Static: the expiry of the fixed files | A future date |
| `cert_renew` | `ok` before the renewal point, whatever the failure count. Otherwise `retrying` while one or more orders have failed in a row (this includes no certificate yet); `due` with a certificate and no failed order; `none` without a certificate and with no failed order | `ok` |
| `cert_failures` | Failed orders in a row in this process; a success resets it to 0 | `0` |
| `cert_last_ok` | Last successful issuance in this process (UTC); `never` until one happens after a start | A recent time, or `never` after a restart (information only, not an alert) |
| `cert_last_error` | Closed class of the last failed order: `acme_error`, `bad_order`, `bad_auth`, `too_many_auth_attempts`, `processing_timeout` or `csr_error`; `none` after a success | `none` |
| `cert_alert` | Checked in this order: `expired` once the expiry time has passed; `renew_failing` after 3 failed orders in a row, or when the renewal point is at least one day past with no successful issuance since; `expiring` at 14 days or fewer; otherwise `none` | `none` |
| `acme_task` | `running`, or `stopped` when the renewal task has ended | `running` |

Certificate cache write failures are not shown on `/healthz`. A failed write of the certificate
cache under `/var/lib/conet-node/acme` appears only in the service log, so check the log as well.

On-site check after an upgrade:

1. `curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9180/healthz` prints `200`.
2. `curl -sS http://127.0.0.1:9180/healthz` includes the fields `cert_not_after=`, `cert_renew=`,
   `cert_alert=` and `cert_failures=`.
3. The same response shows `cert_alert=none` and `cert_failures=0`.
4. `journalctl -u conet-node` shows no certificate cache write error for the upgrade window, since
   `/healthz` does not report it.

## Taking over from a CoNET-SI (TS) node

Run the deployment CLI from the approved source checkout on the target Linux host. Use the
registered, dedicated APT `.list` or `.sources` entry with its root-managed `Signed-By` keyring
and the exact approved package version.

```sh
sudo python3 scripts/deploy_apt.py prepare --operator peter \
  --source /etc/apt/sources.list.d/conet-node.sources --version "$APPROVED_CONET_NODE_VERSION"
sudo python3 scripts/deploy_apt.py reboot
# After a normal reboot, from the same checkout on the same host:
sudo python3 scripts/deploy_apt.py install
```

`prepare` uses ordinary SIGTERM and checks the stopped TS unit and its cgroup before and after
disabling it. The normal-stop override is under `/run` and expires at reboot. The CLI runs
`~/.sh/upgrade.sh` as the selected operations account and writes an upgrade-success receipt only
when the script returns zero on the same boot. A disconnect or a script that reboots before it
returns does not establish that receipt. `reboot` schedules the normal reboot one minute ahead.
`install` requires a changed boot ID, the successful upgrade receipt and a second inactive,
disabled and empty TS check. Before a TS stop, a reboot request or APT installation, the CLI
also verifies that the three Rust units are absent or inactive, unused and disabled or static.
If an existing Rust unit is running or enabled, the CLI reports the unit and stops.
`install` authenticates the exact source afresh in task-specific APT lists and cache, installs
the requested version and checks `dpkg-query`. The identity inputs, existing
mailbox and TS tree stay at their original locations.

If the existing mailbox uses the TS UID/GID, `install` stages a dedicated, static systemd mount
unit `run-conet_node_mailbox-.data.mount` and a narrow
`conet-node.service.d/50-ts-mailbox-idmap.conf` drop-in. It takes the original UID and GID from
the directory metadata and maps them separately to 61051:61051. The CLI checks that the mapped
view has the same device and inode as the original, checks the mapped file metadata, and aborts if
the kernel, file system or mount utility cannot provide that view. It does not replace a different
existing unit or drop-in. Installation may leave the dedicated mount active, but operator startup
of `conet-node.service` is a separate step.

## Retiring residual certbot and capping journald

A host taken over from a CoNET-SI (TS) node can still carry certbot from the TS era: the deb
`certbot.timer`, the snap `certbot.renew` service, and `/etc/cron.d/certbot`. conet-node does not
use certbot. Its certificate is issued in-process (TLS-ALPN-01) and kept under
`/var/lib/conet-node/acme`, so these timers only add noise and spend Let's Encrypt quota. Neither
subcommand touches the certificate files, `/etc/letsencrypt`, the conet-node configuration or its
units, and neither restarts conet-node.

Both subcommands are dry runs unless `--apply` is given. `--check` (the default) prints the state
and the planned changes and changes nothing to the host. A dry run may create the state directory
`/var/lib/conet-node-deploy` and its lock file if they do not exist yet. `--restore` also writes:
it replays the recorded state and then records `restored_at`. The exit status is 0 when nothing is
left to do, 3 when a dry run found a pending change, and 1 for a refusal or a failed command.

```sh
sudo python3 scripts/deploy_apt.py certbot-retire                # dry run (default)
sudo python3 scripts/deploy_apt.py certbot-retire --apply
sudo python3 scripts/deploy_apt.py certbot-retire --restore
sudo python3 scripts/deploy_apt.py journald-limit                # dry run (default)
sudo python3 scripts/deploy_apt.py journald-limit --apply
sudo python3 scripts/deploy_apt.py journald-limit --restore
```

`certbot-retire --apply` refuses before making any change when:

- a file under `/etc` outside `/etc/letsencrypt` mentions `letsencrypt/live`, or a file in `/etc`
  cannot be read or is larger than 4 MiB (the scan prints file names only, never contents). The scan
  reads regular files under `/etc`, following links only when their target is inside `/etc`. It never
  opens `/etc/letsencrypt`, directories named `private`, `shadow`, `gshadow` or `ssh_host_*_key`. It
  does not scan other trees such as `/usr/local/etc`, `/opt` or `/srv`;
- the listener on :443 is not exclusively `conet-node`, any listener on :80 is not `conet-node`, or
  a listener's owner cannot be identified;
- a line in `/etc/cron.d/certbot` that runs `certbot` lacks the `! -d /run/systemd/system` guard on
  the same logical line. Comments and blank lines are ignored, continuation lines are joined, and a
  guard after a shell `#` does not count. The refusal names line numbers only, never the line text;
  with the guard the job is a no-op on systemd hosts, and without it an operator must review the file;
- a certbot unit is in a state the tool does not recognise (for example `static`); snapd cannot be
  reached while the snap state is needed to tell "not installed" from "unknown"; or
  `snap.certbot.renew.timer` is present while no certbot snap is installed.

Actions, each recorded with its state before the change in
`/var/lib/conet-node-deploy/certbot-retire.json` (root-only):

- deb timer: `systemctl disable --now certbot.timer`;
- snap: `snap stop --disable certbot.renew`. A snap service whose Startup is disabled while its timer
  is enabled or running is planned the same way (observed on an Ubuntu 26.04 test host only, not verified on 24.04;
  apply it on a production host only after an equivalent run).

The cron file is never modified. After the stop the tool checks again. It fails if a residual unit
remains, or if `snap.certbot.renew.timer` is still enabled or active, and it records the re-check in
`after` (including `snap_timer`) before failing. A second `--apply` on a retired host changes nothing.
An absent unit is reported by `systemctl is-enabled` with exit status 4 and `not-found`; the tool
treats that as absent (observed on an Ubuntu 26.04 test host; not verified on 24.04).

`--restore` replays only what the record holds, and records `restored_at`. A deb timer that was
enabled comes back with `systemctl enable`, a runtime-only enablement with `systemctl enable
--runtime`, and an active timer is started. For the snap service, the rule uses the state recorded
before the change, not the service's `Current` field, because a oneshot service reads
`inactive` while idle (observed on an Ubuntu 26.04 test host): a recorded `startup=enabled` is
replayed as `snap start --enable certbot.renew`, which also enables and starts
`snap.certbot.renew.timer`; otherwise, if the recorded
`snap.certbot.renew.timer` was active, `snap start certbot.renew` starts the timer and leaves its
enablement as it was; otherwise nothing is started. After a snap restore the tool reads back the
startup of `certbot.renew` and the `is-enabled` and `is-active` state of `snap.certbot.renew.timer`.
All three must match the record, or the restore fails and `restored_at` is not written. A recorded
startup of `enabled` whose timer was not also enabled and active is refused before any command runs,
so the host is left unchanged for operator review. A record that holds a snap unit but no recorded snap
timer state is refused before any change. The snap forms the tool issues are `snap list certbot`,
`snap services certbot.renew`, `snap stop --disable certbot.renew`, `snap start --enable
certbot.renew` and `snap start certbot.renew`; they were run on an Ubuntu 26.04 test host only.
Certbot, its `/etc/letsencrypt` lineages and their certificate files are kept, so the lineage stays
usable if an operator needs it.

`journald-limit --apply` writes `/etc/systemd/journald.conf.d/60-conet-node.conf` and restarts
`systemd-journald`:

```ini
[Journal]
SystemMaxUse=300M    # filesystem of /var/log up to 20 GiB
SystemMaxUse=1G      # larger filesystems
SystemKeepFree=1G
```

It does nothing when `SystemMaxUse` is already set elsewhere (`journald.conf` or any drop-in under
`/etc/systemd`, `/run/systemd` or `/usr/lib/systemd`). A drop-in that this tool wrote is recognised
by its marker line, not its exact text. A host whose disk tier changes later keeps the drop-in and
the output reports the written and the current tier; the tool does not rewrite it. A drop-in without
the marker is refused.

Before it writes, `journald-limit` reads the current journal disk use with `journalctl --disk-usage`
and prints it next to the proposed cap. The tool does not itself run a vacuum command
(`journalctl --vacuum-*`). But when the new cap is below the current use, journald deletes its oldest
archived logs after it restarts (observed on an Ubuntu 26.04 test host, on a journal namespace instance;
a restart of the main `systemd-journald` was not observed; not verified on 24.04).
Writing the drop-in without a restart leaves the usage unchanged. So `--apply` refuses a host whose
current use is larger than the new cap, with no change, and says that trimming needs a separate owner
decision. This version has no option to override the refusal. `--check` shows the usage and the
consequence. To verify a cap change, read `journalctl --disk-usage` and the list of archived journal
files; do not rely on a `Vacuuming done` log line, which was absent after the restart in that test.

`journald-limit --restore` deletes only a drop-in that carries this tool's marker, and refuses a
symlink, then restarts journald. Each restart leaves a short gap in journal capture. If journald
fails to restart, run `--restore` to remove the drop-in.

This script currently lives in the product repository under `scripts/`. Whether it moves to a
separate script repository is not yet decided. Until then it reaches the host only as a pinned commit
of the approved checkout (see "Taking over from a CoNET-SI (TS) node" above).

## Checks after installation

After installing, run both checks: the first lists the options the installed units pass, and the second shows the source file of each unit.

```sh
systemctl cat conet-node.service conet-signer.service conet-node-first-start.service conet-node-prestart-upgrade.service \
  | grep -oE -- ' --[a-z][a-z-]*' | sort -u   # options the units pass; compare with the packaged /usr/lib units
systemctl cat conet-node.service conet-signer.service conet-node-first-start.service conet-node-prestart-upgrade.service | grep -E '^# /'   # only /usr/lib/... paths, no drop-in
```
