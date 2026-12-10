# conet-node

Rust implementation of the CoNET node (successor of CoNET-SI). One sans-IO core, two hosts:

- **Linux node** — native daemon (entry, forwarding, mailbox, voice relay).
- **Browser node** — the same core compiled to WebAssembly, run in a Web Worker.

Status: M1 is complete (its last stage, A4, added in-process ACME HTTPS). The wire stays byte-compatible with live CoNET-SI, so clients do not change. Work after M1 is on development branches. A signed APT package of the node binary is published (see [Install via APT](#install-via-apt)); it is not yet a complete service installation (see [Pilot, not yet released](#pilot-not-yet-released)).

## Layout

| Path | What |
| --- | --- |
| `crates/si-proto` | Wire constants and plain formats (hop sigs, voice texts, armor helpers) |
| `crates/si-crypto` | OpenPGP (rPGP), Ethereum signatures (k256), AES-GCM, HMAC. No key storage, no I/O |
| `crates/si-core` | Sans-IO core: `/post` classification, `checkSign`, hop sigs, mailbox sealing, minimal node |
| `crates/conet-node` | Linux node daemon (`conet-node`): entry, forwarding, mailbox |
| `crates/si-signer` | Signer process (`conet-signer`): holds the node keys, signs only whitelisted payloads |
| `crates/conet-updater` | Update agent and offline boot guard: signed release manifests, atomic switch, rollback. The APT package does not use it |
| `crates/si-conformance` | Golden vector runner (shared by native and wasm) |
| `crates/si-conformance-cli` | Native host for the runner |
| `crates/conet-si-wasm` | wasm-bindgen host for the runner |
| `conformance/vectors` | Golden vectors generated with live CoNET-SI code and openpgp.js. **Test keys only** |
| `conformance/web` | Runs the vectors in a browser Web Worker |
| `deploy` | Unit and layout templates for the updater-managed layout. This is not what the APT package installs |

## Install via APT

Signed packages for Linux nodes are published as an APT repository.

| | |
| --- | --- |
| Repository | `https://conet-project.github.io/conet-node/` |
| Suite / component / architecture | `stable` / `main` / `amd64` (no other architecture is published) |
| Package | `conet-node` |
| Version | `0.0.1+git20261126.ca64f794-1` |
| Depends | `libc6 (>= 2.43-2ubuntu2.3)`, `libgcc-s1 (>= 16-20260322-1ubuntu1)` |
| Built from | [`ca64f79482c8b12df746439f5dfd419fd5b1b4e1`](https://github.com/CoNET-project/conet-node/commit/ca64f79482c8b12df746439f5dfd419fd5b1b4e1) on the public branch `feat/remove-solana-rpc-97c8503-20261126` (not on `main`) |
| Signing key | `CoNET APT Archive Signing`, primary fingerprint `E9A2062A1D5A3CB6634B2CEC424E83ED7A1D99CD`, signing subkey `447B80436380937CF5D2CC556B878AE7992497D9` |

Platform: **Ubuntu 26.04 LTS, amd64**. Tested on Ubuntu 26.04.1 only (see [What is verified](#what-is-verified)). Not tested: other releases, other distributions and other architectures (only `amd64` is published).

The package installs one file, `/usr/lib/conet-node/conet-node`. It has no systemd unit, no service user and no maintainer scripts, and installing it does not enable or start anything.

### First install

**1. Download the key and check its fingerprint before you trust it.** The key goes into a throw-away directory (`KEYTMP`) that is also used as the GnuPG home, so your own keyring is not touched. Run all the blocks of this step in the same shell: later blocks use `KEYTMP`.

```bash
KEYTMP="$(mktemp -d)"
export GNUPGHOME="$KEYTMP"
curl -fsSL -o "$KEYTMP/conet-archive-keyring.asc" \
  https://conet-project.github.io/conet-node/conet-archive-keyring.asc
gpg --show-keys "$KEYTMP/conet-archive-keyring.asc"
```

Expected output with gpg 2.4.8 (Ubuntu 26.04). In a fresh `GNUPGHOME`, gpg first prints two `gpg: ...` notices about the keybox and trustdb it created; ignore them. The other lines must be exactly these:

```text
pub   rsa3072 2026-11-27 [C] [expires: 2031-11-26]
      E9A2062A1D5A3CB6634B2CEC424E83ED7A1D99CD
uid                      CoNET APT Archive Signing
sub   rsa3072 2026-11-27 [S] [expires: 2028-11-26]
```

Newer gpg versions also print the subkey's fingerprint (`447B80436380937CF5D2CC556B878AE7992497D9`) under the `sub` line. Whatever the version, check the primary fingerprint line (the line under `pub`).

A scripted check of the primary fingerprint (prints `fingerprint OK`, nothing otherwise):

```bash
[ "$(gpg --show-keys --with-colons "$KEYTMP/conet-archive-keyring.asc" \
     | awk -F: '$1 == "fpr" { print $10; exit }')" = E9A2062A1D5A3CB6634B2CEC424E83ED7A1D99CD ] \
  && echo "fingerprint OK"
```

Only if the fingerprint matches, install the key as a binary keyring (`sudo` is needed for `/usr/share/keyrings`):

```bash
sudo install -d -m 0755 /usr/share/keyrings
gpg --dearmor < "$KEYTMP/conet-archive-keyring.asc" \
  | sudo tee /usr/share/keyrings/conet-archive-keyring.gpg > /dev/null
```

Remove the temporary directory, which now holds only the downloaded key, and unset the two variables (set `GNUPGHOME` again if you use your own). Run this in the same shell as step 1:

```bash
rm -rf -- "${KEYTMP:?}"
unset KEYTMP GNUPGHOME
```

**2. Register the repository**, bound to that key with `Signed-By`:

```bash
sudo tee /etc/apt/sources.list.d/conet-node.sources > /dev/null <<'EOF'
Types: deb
URIs: https://conet-project.github.io/conet-node/
Suites: stable
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/conet-archive-keyring.gpg
EOF
```

**3. Refresh the package lists** and look at the candidate:

```bash
sudo apt update
apt policy conet-node
```

```text
conet-node:
  Installed: (none)
  Candidate: 0.0.1+git20261126.ca64f794-1
  Version table:
     0.0.1+git20261126.ca64f794-1 500
        500 https://conet-project.github.io/conet-node stable/main amd64 Packages
```

**4. Install**, then confirm the installed version:

```bash
sudo apt install conet-node
dpkg-query -W -f='${Package} ${Version} ${Status}\n' conet-node
```

```text
conet-node 0.0.1+git20261126.ca64f794-1 install ok installed
```

### Upgrade

An upgrade is the same repository with a newer version. Refresh the lists, upgrade only this package, and check the version again:

```bash
sudo apt update
sudo apt install --only-upgrade conet-node
dpkg-query -W -f='${Package} ${Version} ${Status}\n' conet-node
```

`sudo apt upgrade` upgrades every upgradable package, including this one (only simulated here, see below). The package never restarts anything: after an upgrade, restart whatever runs the binary yourself.

### What is verified

Items 1 and 2 below were run on 2026-11-27 as an unprivileged user in an isolated APT directory, on Ubuntu 26.04.1 LTS (amd64) with apt 3.2.1 and gpg 2.4.8. Nothing was installed on that system; its dpkg status and APT source list were unchanged. Item 3 is a different, earlier run inside a guest. Three things are kept apart here.

**1. Actually downloaded and checked (not installed).**

- The index: `InRelease` is signed by the key above and verifies with `gpg`, and `apt update` accepts it under an equivalent `Signed-By` entry (a keyring in a private directory instead of `/usr/share/keyrings`). The package entry in the index matches the table above. [`PROVENANCE.json`](https://conet-project.github.io/conet-node/dists/stable/PROVENANCE.json) records the source commit and tree, the `Cargo.lock` hash and the SHA-256 of the binary.
- The key download and the fingerprint check of step 1, and the `apt policy` output of step 3 (verbatim).
- The package itself, fetched with `apt-get download`: its size and SHA-256 equal the index entry, it contains one file, `/usr/lib/conet-node/conet-node`, and its control data has no maintainer scripts.

**2. Only simulated (`apt -s`, against a synthetic dpkg status).**

- `apt install conet-node`, `apt install --only-upgrade conet-node` (also with the current version already installed, where apt reports it is already the newest version) and `apt upgrade`: apt printed the plan (an `Inst` and a `Conf` line for `conet-node` from `CoNET-SI Rust:stable`; for the two upgrade commands the `Inst` line shows the old version in brackets) and nothing was changed.
- The `dpkg-query` output of step 4 was produced against a synthetic dpkg status that stands in for an installed package; it is the format of the answer, not a result from a real install.

**3. A real install or upgrade of the system.**

- Not done from this repository. The only real upgrade so far ran inside an isolated Ubuntu Base 26.04.1 (amd64) guest with a local test repository: `apt-get upgrade` replaced one test version with the next, and the installed file and its digest were checked.
- Not verified: `sudo apt install conet-node` from this repository on a live system, and anything about running the binary as a service.

## Pilot, not yet released

These are in design or pilot and are **not** part of the package:

- A systemd service for the node, a dedicated service user, and the separate signer process with its own user.
- Serving on ports 80 and 443 as an unprivileged service user. The node can serve HTTP on `--listen` and HTTPS on `--tls-listen`; binding ports below 1024 without root needs the `CAP_NET_BIND_SERVICE` capability, which a service unit has to grant.
- Layout, user names and ports of such a service. Do not use the templates in [`deploy/`](deploy) as that layout: they describe an updater-managed layout under `/opt/conet-node` that the APT package does not use.

The package is built from a development branch that does not contain a Solana RPC proxy route: [`ca64f79`](https://github.com/CoNET-project/conet-node/commit/ca64f79482c8b12df746439f5dfd419fd5b1b4e1) ("Remove Solana RPC proxy route") removes it on that branch. `main` does not contain one either.

## Build and test

```bash
cargo test --workspace --release
./build-wasm.sh                      # needs wasm-bindgen-cli 0.2.130
./target/release/si-conformance-cli run conformance/vectors/golden.json
node conformance/vectors/run-wasm.mjs pkg/node conformance/vectors/golden.json run
```

Reverse check (Rust output verified by openpgp.js and SI code):

```bash
(cd conformance/vectors && npm ci --ignore-scripts)
./target/release/si-conformance-cli artifacts conformance/vectors/golden.json <64-hex seed> > art.json
node conformance/vectors/verify-rust.mjs conformance/vectors/golden.json art.json
```

## WebRTC entry

Browsers can deliver over a WebRTC data channel instead of HTTPS (no CA certificate, no
signalling server). The node listens ICE-lite on one UDP port and publishes a wallet-signed
endpoint statement (`GET /webrtc`): IP, port, DTLS fingerprint, expiry.

```bash
conet-node … --webrtc-listen 0.0.0.0:<udp port> --webrtc-public <public ipv4>:<udp port> \
  --webrtc-cert <state dir>/webrtc-cert.json   # created on first start, keep it (fingerprint)
```

Browser side (see `si_proto::webrtc` and `tests/webrtc-browser-test/index.html`):

1. Check the statement: signature by the node wallet from the node table, not expired.
2. `pc.createDataChannel(...)`, `createOffer()`, replace the offer's ICE ufrag and password with
   one random `conet1` + 32 letters/digits (`munge_offer`), `setLocalDescription`.
3. `setRemoteDescription` with `answer_sdp(ip, port, ufrag, fingerprint)` built locally.
4. One data channel per HTTP request, carrying the same bytes as TCP :80 (`/post`, SSE listens,
   voice, exit). Send in 16 KB messages; read the response by its length or stream, do not wait
   for the channel to close (SCTP's delayed ack makes the close ~200 ms late).

Local browser test with the golden test keys: `tests/webrtc-browser-test/run.sh [lan ip]`.

## HTTPS certificates

`--tls-listen <ip:port>` serves the same routes as :80 with a certificate for
`{keyId}.conet.network`. Two ACME modes (`--acme-mode`, default `auto`):

| Mode | When | How |
| --- | --- | --- |
| `alpn` | listener on 443 (`auto` picks it) | TLS-ALPN-01 answered on the listener itself |
| `dns01` | any other port (`auto` picks it) | DNS-01: the node asks the project's DNS daemon to set `_acme-challenge.{keyId}.conet.network`, with a request signed by the node wallet (`conet.acme.dns01.v1`, via the signer) |

```bash
conet-node … --tls-listen 0.0.0.0:<port> --acme-cache <state dir>/acme \
  --acme-dns-daemon <daemon url>        # dns01 only
# --acme-staging, --acme-contact <email>, --acme-directory <url>, --tls-cert/--tls-key (fixed PEM)
```

The certificate key is made on the node and stays in `--acme-cache` (mode 0600); the daemon
only writes TXT records. Renewal starts 30 days before expiry. The daemon side checks requests
with `acme_dns::verify_dns01_request` and must also confirm the wallet is the registered node
for the key ID. Test: `tests/acme_dns01.rs` against Pebble (set `PEBBLE_BIN` and
`PEBBLE_CHALLTESTSRV_BIN`; CI builds Pebble v2.10.1). With `CI` set to any value, a missing
`PEBBLE_BIN` or `PEBBLE_CHALLTESTSRV_BIN` makes `tests/acme_alpn.rs` and `tests/acme_dns01.rs`
panic; without `CI` they are skipped locally.

## NodeRegistryV2 (node line v0.1.54, not deployed)

ABIs live in `crates/conet-node/abi/` (compiled from the node line's sources; see its README).

- **Node table**: `--node-registry <addr> --node-lens <addr>` (with `--rpc`) reads active TCP
  nodes through the Lens, pinned to one block. Rows must have a canonical IP and a PGP key whose
  first subkey is the registered key ID. Changes are found by `tableVersion` plus a log scan of
  the node events. Without the two flags the node keeps reading GuardianNodesInfoV6.
- **Mailbox slots**: a user may have up to two primary mailboxes and one secondary. A slot whose
  node is not listed, not active or has no mailbox bit is skipped at once. The entry sends to all
  valid primaries in parallel (the second after a random 0–3 s); the first stored copy answers
  the sender. Only if no primary stores does the secondary get it. "Recipient unpaid"
  (`recipient_unpaid`) is reported, not counted as a failure. Timeouts: connect 3 s (one retry),
  reply 5 s, 10 s per stage; a node with three network failures in a row is skipped for 60 s.
  AddressPGP has one slot; AddressPGPV2 `getRoutes` plugs in when its ABI is final.
- **Anchor receipts**: `conet-signer serve … --anchor-node-id <id>` signs `AnchorReceipt` for
  other nodes' online declarations (never its own id, window ≤ 7 days). It needs
  `--quota-state <file>`: a daily ledger that caps receipts (default 1,000 per UTC day) and
  survives restarts; a damaged ledger file refuses every capped request until an operator
  looks at it. `--quota-config <json>` overrides the defaults (`crates/si-signer/quota.example.json`).
  The ledger also has entries for the registry-wallet transactions (6,000,000 gas floor for
  `voteReport` / `finalizeReport`, daily spend for upkeep and anchor calls, in-flight lanes;
  `voteReport` and `reportOffline` have no daily count and no spend cap, operator and user
  decisions 2026-11-08; votes are never refused for their price either: type 2 only, a tip above
  `vote_fee.priority_cap_wei` is lowered to the cap; values pending user confirmation), but the signer has no
  transaction role yet. All defaults are proposals pending user approval.
- **Registration data**: `conet-register` prints typed data, digests and calldata for
  `registerFor`, `registerReserved` and `setEgressPolicy`. It never sends a transaction.

## Mailbox post acknowledgement

A mailbox answers a post with `stored`, `duplicate` or `store_failed` and the digest of the armor it stored: see [docs/post-ack.md](docs/post-ack.md).

## Exit policy

The SilentPass exit (`SaaS_Sock5*`) is off unless the operator gives a policy file:

```bash
conet-node … --rpc <url> --egress-policy <policy.json> \
  [--egress-open-confirm]          # needed for mode "open" or "denylist"
  [--node-registry <addr> --node-lens <addr> | --egress-no-chain-check]
  [--exit-max-per-wallet N --exit-max-conns N --exit-idle-secs N --exit-connect-secs N]
```

```json
{"version":1,"mode":"allowlist","allow":["example.com","*.cdn.example.net","198.51.100.0/24"],
 "deny":[],"ports":[80,443],"limits":{"maxConnsPerWallet":32,"maxConns":1000,"idleSecs":120,"connectSecs":10},
 "notes":"free text for users"}
```

- Compiled rules always apply first (global unicast IPv4 only, no local addresses, strict IP
  literals, one DNS lookup, ports 0 and 25 refused); a policy cannot open port 25.
- Limits: the smallest of the compiled ceiling, the operator's flags and the policy.
- With a registry the exit serves only while `egressPolicyOf(nodeId)` equals the file's 36-byte
  CID (`0x01551220` + sha256, file ≤ 256 KiB). The operator sets it with
  `conet-register egress-policy --node-id N --policy <file>`; publish the same file with
  `ipfs add --cid-version 1 --raw-leaves`.

## Rules

- Never commit node IP addresses, SSH accounts, home paths, key locations, or any real node or user key.
- Core crates are `#![forbid(unsafe_code)]` and must build for `wasm32-unknown-unknown`.

License: MIT.
