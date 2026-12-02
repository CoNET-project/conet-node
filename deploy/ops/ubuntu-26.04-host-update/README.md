# Ubuntu 26.04 host update for the CoNET-SI cutover

Use this operator entry on the approved Resolute amd64 pilot hosts with the registered Ubuntu
archive keyring. It is separate from the signed CoNET APT package. The installed CoNET package,
TS data and existing extensionless `~/.sh/upgrade` are left in place.

From the verified public ops commit, stage the helper as root at
`/usr/local/libexec/conet-ubuntu-26.04-upgrade`, owned by root and mode `0755`. Its directory
and every ancestor must be root-owned, non-symlinks and unwritable by others. Install the
wrapper from that commit as `/home/peter/.sh/upgrade.sh`, mode `0755`, only if absent. Verify
the installed file digests and check that the operator's home and `.sh` directory are
controlled by that operator. An existing file at either path must be reviewed before replacement.
The wrapper invokes only the fixed helper through the operator's existing non-interactive sudo.

Before running the CoNET deployment CLI and stopping TS, run the installed wrapper as the
operator with `--plan`. This authenticates fresh official Resolute base, updates and security
indexes, checks the exact upgrade set and records a plan for this boot. It does not install
packages or manage systemd units. Review that plan in the current window. The frozen deployment
CLI then invokes the same entry without arguments after stopping TS.

```sh
/home/peter/.sh/upgrade.sh --plan
```

Without arguments the helper requires TS and Rust units to be idle, with boot enablement cleared.
It repeats the signed plan and matches it to the same-boot preflight. APT verifies the exact
archives under its transaction lock and retains the normal automatic/manual package markings.
The operation is confined to upgrades of already-installed Ubuntu packages. It permits normal
Ubuntu package maintenance, omits host APT automation hooks and does not call systemd or reboot
to change service state. The separate deployment CLI records the actual successful exit, requests
the reboot and confirms the new boot before installing the CoNET APT package.

Root-owned result directories are created below `/var/lib/conet-ubuntu-26.04-upgrade`. Each
attempt records its UTC time, helper/keyring digests, signed source selection, APT configuration,
APT simulations, held packages and the exact plan. `success` distinguishes `PLAN`, `APPLIED` and
`ALREADY_CURRENT`. `failure` and command logs preserve the original error and exit status.
The simulated plan includes any APT phasing messages. The update also checks installed versions,
same boot and CoNET unit identities, and attaches the CoNET journal for the window.
