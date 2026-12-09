import hashlib
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_deb as b


def fake_elf(glibc="GLIBC_2.34"):
    h = bytearray(64)
    h[:4] = b"\x7fELF"
    h[4] = 2
    h[18:20] = b"\x3e\x00"
    return bytes(h) + glibc.encode()


class Version(unittest.TestCase):
    def test_new_sorts_above_the_old_one_and_qa_below(self):
        old = "0.0.1+git20261126.ca64f794-1"
        for new in ("0.0.1+git20261127.00000000-1", "0.0.1+git20261127.ffffffff-1", "0.0.1+git20261126.ca64f794-2", "0.0.2+git20260101.aaaaaaaa-1"):
            self.assertGreater(b.version_compare(new, old), 0, new)
        self.assertLess(b.version_compare("0.0.1+git20261126.ca64f794-1~qa1", old), 0)
        self.assertEqual(b.version_compare(old, old), 0)

    def test_same_day_hash_order_is_not_monotonic_so_a_revision_is_needed(self):
        # Two commits of one day: the later one may have the smaller hash.
        a, c = "0.0.1+git20261127.ffffffff-1", "0.0.1+git20261127.00000000-1"
        self.assertLess(b.version_compare(c, a), 0)
        # The timestamp form fixes it: later time sorts higher whatever the hash, and it still beats the date form.
        early, late = "0.0.1+git20261127100000.ffffffff-1", "0.0.1+git20261127110000.00000000-1"
        self.assertGreater(b.version_compare(late, early), 0)
        self.assertGreater(b.version_compare(early, "0.0.1+git20261127.ffffffff-1"), 0)
        self.assertGreater(b.version_compare(early, "0.0.1+git20261126.ca64f794-1"), 0)

    def test_make_version(self):
        self.assertEqual(b.make_version("0.0.1", "20261127", "1a2b3c4d" + "0" * 32, 1), "0.0.1+git20261127.1a2b3c4d-1")


class Binary(unittest.TestCase):
    def test_glibc_floor_and_elf_shape(self):
        with tempfile.TemporaryDirectory() as t:
            ok = Path(t, "ok")
            ok.write_bytes(fake_elf("GLIBC_2.34 GLIBC_2.43"))
            digest, size = b.check_binary(ok)
            self.assertEqual((digest, size), (hashlib.sha256(ok.read_bytes()).hexdigest(), ok.stat().st_size))
            for name, data in (("new", fake_elf("GLIBC_2.44")), ("text", b"#!/bin/sh\n"), ("arm", fake_elf().replace(b"\x3e\x00", b"\xb7\x00", 1))):
                p = Path(t, name)
                p.write_bytes(data)
                with self.assertRaises(SystemExit):
                    b.check_binary(p)


    def test_release_elf_must_exclude_local_identity_inputs(self):
        with tempfile.TemporaryDirectory() as t:
            flags = (
                b"--insecure-dev-keys",
                b"--insecure-kek-file",
                b"--evidence-log",
                b"--passwd-file",
                b"--proc-dir",
                b"--systemd-creds",
                b"--systemd-run",
                b"--ts-home-base",
                b"--ts-root-home",
                b"--ts-unit-dirs",
                b"injected read error",
                b"--acme-directory",
            )
            # This list is literal, not a loop over the packager's markers, so every marker must be listed here.
            self.assertEqual(sorted(flags), sorted(b.TEST_INPUT_MARKERS))
            for flag in flags:
                with self.subTest(flag=flag):
                    binary = Path(t, "binary")
                    binary.write_bytes(fake_elf() + flag)
                    with self.assertRaises(SystemExit) as refused:
                        b.check_binary(binary)
                    self.assertIn(f"test-only identity input: {flag.decode()}", str(refused.exception))

    def test_refusal_names_acme_directory_when_it_is_the_only_input(self):
        with tempfile.TemporaryDirectory() as t:
            binary = Path(t, "binary")
            binary.write_bytes(fake_elf() + b"--acme-directory")
            with self.assertRaises(SystemExit) as refused:
                b.check_binary(binary)
            self.assertIn("test-only identity input: --acme-directory", str(refused.exception))

    def test_refusal_names_acme_directory_when_only_its_root_flag_is_present(self):
        # The marker is a prefix of --acme-directory-root, so the refusal names --acme-directory.
        with tempfile.TemporaryDirectory() as t:
            binary = Path(t, "binary")
            binary.write_bytes(fake_elf() + b"--acme-directory-root")
            with self.assertRaises(SystemExit) as refused:
                b.check_binary(binary)
            self.assertIn("test-only identity input: --acme-directory", str(refused.exception))


class Stage(unittest.TestCase):
    def test_tool_does_not_replace_previous_outputs_when_binary_is_refused(self):
        with tempfile.TemporaryDirectory() as t:
            bins = Path(t, "bin")
            bins.mkdir()
            for name in b.BINARIES:
                (bins / name).write_bytes(fake_elf())
            out = Path(t, "out")
            args = ["--bin-dir", str(bins), "--out", str(out), "--allow-dirty"]
            full = "ff0123456789ff0123456789ff0123456789ff0123"
            with patch.object(b, "commit_info", return_value=(full, 1_795_801_524, "20261202")):
                b.main([*args, "--stage-only"])
                # Model the existing package beside the real staged tree and build record.
                (out / "conet-node_0.0.1+git20261202.ff012345-1_amd64.deb").write_bytes(
                    b"previous package"
                )
                before = {p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}
                (bins / "conet-signer").write_bytes(fake_elf() + b"--insecure-kek-file")
                with self.assertRaisesRegex(SystemExit, "test-only identity input"):
                    b.main(args)
                after = {p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}

            self.assertEqual(before, after)
            self.assertEqual(
                sorted(p.name for p in out.iterdir()),
                ["BUILD-RECORD.txt", "conet-node_0.0.1+git20261202.ff012345-1_amd64.deb", "tree"],
            )

    def test_tree_has_exactly_the_planned_files_and_no_etc(self):
        with tempfile.TemporaryDirectory() as t:
            bins = Path(t, "bin")
            bins.mkdir()
            for n in b.BINARIES:
                (bins / n).write_bytes(fake_elf() + n.encode())
            tree, entries = b.stage(Path(t, "out"), bins, "0.0.1+git20261127.1a2b3c4d-1", 1_795_801_524)
            files = sorted(p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file())
            want = sorted([r for r, _ in entries] + ["DEBIAN/control", "DEBIAN/md5sums", "DEBIAN/postinst"])
            self.assertEqual(files, want)
            self.assertFalse(any(f.startswith("etc/") for f in files))
            # 14 payload files (fc0939af shipped 10): the first-start unit, examples/init.json, and the
            # prestart upgrade unit and script are new. A seal that pins the file set needs its own constant for this commit.
            self.assertEqual(len(entries), 14)
            self.assertIn("usr/lib/systemd/system/conet-node-first-start.service", [r for r, _ in entries])
            self.assertIn("usr/share/doc/conet-node/examples/init.json", [r for r, _ in entries])
            self.assertIn("usr/lib/systemd/system/conet-node-prestart-upgrade.service", [r for r, _ in entries])
            self.assertEqual(
                set(r for r, _ in entries if r.startswith("usr/lib/conet-node/")),
                {"usr/lib/conet-node/conet-node", "usr/lib/conet-node/conet-signer", "usr/lib/conet-node/conet-node-prestart-upgrade"},
            )
            control = (tree / "DEBIAN/control").read_text()
            self.assertIn("Version: 0.0.1+git20261127.1a2b3c4d-1\n", control)
            self.assertIn("Depends: libc6 (>= 2.43-2ubuntu2.3), libgcc-s1 (>= 16-20260322-1ubuntu1), systemd (>= 255)\n", control)
            for line in (tree / "DEBIAN/md5sums").read_text().splitlines():
                digest, rel = line.split("  ", 1)
                self.assertEqual(hashlib.md5((tree / rel).read_bytes()).hexdigest(), digest)
            self.assertEqual(os.stat(tree / "DEBIAN/postinst").st_mode & 0o777, 0o755)
            self.assertEqual(int((tree / "usr/lib/conet-node/conet-node").stat().st_mtime), 1_795_801_524)

    def test_staged_modes_are_explicit_and_do_not_follow_the_umask(self):
        with tempfile.TemporaryDirectory() as t:
            bins = Path(t, "bin")
            bins.mkdir()
            for n in b.BINARIES:
                (bins / n).write_bytes(fake_elf() + n.encode())
            out = Path(t, "out")
            full = "ff0123456789ff0123456789ff0123456789ff0123"
            old = os.umask(0o077)  # stricter than any build host; the explicit modes must still win
            try:
                with patch.object(b, "commit_info", return_value=(full, 1_795_801_524, "20261202")):
                    b.main(["--bin-dir", str(bins), "--out", str(out), "--allow-dirty", "--stage-only"])
            finally:
                os.umask(old)
            tree = out / "tree"
            for d in [tree, *(p for p in tree.rglob("*") if p.is_dir())]:
                self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o755, f"directory {d}")
            files = [p for p in tree.rglob("*") if p.is_file()]
            self.assertTrue(files)
            for f in files:
                self.assertIn(stat.S_IMODE(os.stat(f).st_mode), (0o644, 0o755), f"file {f}")
            self.assertEqual(stat.S_IMODE(os.stat(tree / "DEBIAN/control").st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(os.stat(tree / "DEBIAN/md5sums").st_mode), 0o644)
            # The maintainer script must keep its execute bit; dpkg runs it from the package.
            self.assertEqual(stat.S_IMODE(os.stat(tree / "DEBIAN/postinst").st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.stat(out / "BUILD-RECORD.txt").st_mode), 0o644)

    def test_units_users_and_maintainer_script_say_what_the_docs_promise(self):
        root = b.ROOT / "deploy/apt"
        node = (root / "systemd/conet-node.service").read_text()
        signer = (root / "systemd/conet-signer.service").read_text()
        users = (root / "sysusers.d/conet-node.conf").read_text()
        post = (root / "debian/postinst").read_text()
        self.assertIn("--allow-uid 61051", signer)
        self.assertIn("conet-node 61051", users)
        self.assertIn("conet-signer 61050", users)
        self.assertNotIn("--insecure", node + signer)
        self.assertNotIn("EnvironmentFile=-", node + signer)         # a missing env file must stop the start
        self.assertNotIn("--evidence-log", node)                       # test-fault only; never in the unit
        self.assertIn("\nAssertPathExists=/var/lib/conet-signer/keystore.json", signer)
        self.assertNotIn("ConditionPathExists", signer)
        for word in ("systemctl", "enable", "restart ", "start ", "stop ", "reload"):
            self.assertNotIn(word, "\n".join(l for l in post.splitlines() if not l.lstrip().startswith("#")), word)
        self.assertIn("[Install]", node)
        self.assertIn("multi-user.target.wants/$unit", post)
        self.assertIn('readlink -f -- "$link"', post)

    def test_first_start_units_are_non_interactive_and_chained(self):
        root = b.ROOT / "deploy/apt"
        first = (root / "systemd/conet-node-first-start.service").read_text()
        signer = (root / "systemd/conet-signer.service").read_text()
        node = (root / "systemd/conet-node.service").read_text()
        tmp = (root / "tmpfiles.d/conet-node.conf").read_text()
        self.assertIn("\nType=oneshot\n", first)
        self.assertIn("\nStandardInput=null\n", first)
        # The host key credential.secret is made by `systemd-creds encrypt` on a fresh host; the
        # sandbox must let it (the KEK directory alone is not enough).
        self.assertIn("\nReadWritePaths=/etc/credstore.encrypted /var/lib/systemd\n", first)
        self.assertIn("\nProtectSystem=strict\n", first)
        self.assertIn("\nTimeoutStartSec=", first)
        self.assertNotIn("--insecure", first)
        # Test-only flags of conet-signer must not appear in any shipped unit.
        for hook in ("--passwd-file", "--proc-dir", "--systemd-creds", "--systemd-run", "--ts-home-base", "--ts-root-home", "--ts-unit-dirs"):
            for text in (first, signer, node):
                self.assertNotIn(hook, text, hook)
        # The READMEs must not name test-only options (the S7 note was removed; keep it out).
        for readme_path in (b.ROOT / "README.md", root / "README.md"):
            readme = readme_path.read_text()
            for hook in ("--insecure", "--evidence-log", "--passwd-file", "--proc-dir", "--systemd-creds", "--systemd-run", "--ts-home-base", "--ts-root-home", "--ts-unit-dirs"):
                self.assertNotIn(hook, readme, f"{readme_path} names test-only option {hook}")
        self.assertIn("ExecStart=/usr/lib/conet-node/conet-signer first-start", first)
        self.assertIn("\nRequires=conet-node-first-start.service\n", signer)
        self.assertIn("conet-node-first-start.service", [w for l in signer.splitlines() if l.startswith("After=") for w in l[6:].split()])
        for unit in (first, signer):
            self.assertIn("\nRefuseManualStart=yes\n", unit)
            self.assertIn("\nRefuseManualStop=yes\n", unit)
            self.assertIn("\nPartOf=conet-node.service\n", unit)
            self.assertNotIn("[Install]", unit)
        for unit in (signer, node):
            self.assertIn("\nType=notify\nNotifyAccess=main\n", unit)
        self.assertIn("\nProtectHome=yes\n", node)
        self.assertIn("BindPaths=/home/peter/.data:/run/conet-node/ts-mailbox:norbind", node)
        self.assertIn("--ts-mailbox-dir /run/conet-node/ts-mailbox", node)
        self.assertNotIn("--prepare-mailbox-db", node)
        self.assertNotIn("--mailbox-db", node)
        # The node unit hands settings to the process through init.json / node.env, never as
        # ${VAR} flags that an empty value would turn into a valueless flag.
        self.assertNotIn("${", node)
        self.assertIn("--init-config /etc/conet-node/init.json", node)
        for hard in ("--listen", "--tls-listen", "--rpc ", "--api-base", "--public-ip"):
            self.assertNotIn(hard, node.split("ExecStart=", 1)[1].split("Restart=", 1)[0], hard)
        self.assertIn("d /etc/credstore.encrypted 0700 root root", tmp)
        files = [src for src, _, _ in b.FILES]
        self.assertIn("deploy/apt/systemd/conet-node-first-start.service", files)
        self.assertIn("deploy/apt/examples/init.json", files)

    def test_prestart_upgrade_is_fail_open_ordered_before_the_chain_and_never_restarts_units(self):
        root = b.ROOT / "deploy/apt"
        pre = (root / "systemd/conet-node-prestart-upgrade.service").read_text()
        first = (root / "systemd/conet-node-first-start.service").read_text()
        signer = (root / "systemd/conet-signer.service").read_text()
        node = (root / "systemd/conet-node.service").read_text()
        script = (root / "scripts/conet-node-prestart-upgrade").read_text()
        # One-shot without RemainAfterExit, so it runs at every start; never a hard dependency.
        self.assertIn("\nType=oneshot\n", pre)
        self.assertNotIn("RemainAfterExit", pre)
        self.assertNotIn("Requires=", pre)
        self.assertNotIn("[Install]", pre)
        self.assertIn("\nStandardInput=null\n", pre)
        self.assertIn("\nTimeoutStartSec=420\n", pre)
        self.assertIn("\nEnvironment=DEBIAN_FRONTEND=noninteractive\n", pre)
        self.assertIn("\nEnvironment=NEEDRESTART_MODE=l\n", pre)
        self.assertIn("\nExecStart=/usr/lib/conet-node/conet-node-prestart-upgrade\n", pre)
        self.assertIn("\nBefore=conet-node-first-start.service conet-signer.service conet-node.service\n", pre)
        # The upgrade unit is not bound to conet-node.service: a stop or restart never signals dpkg.
        self.assertNotIn("PartOf", pre)
        # Only conet-node.service pulls the upgrade check in (Wants=). The signer and first-start units
        # only order after it (After=), so a restart of the signer alone never upgrades the package.
        self.assertNotIn("Wants=conet-node-prestart-upgrade", first)
        self.assertNotIn("Wants=conet-node-prestart-upgrade", signer)
        self.assertIn("\nRequires=conet-node-first-start.service\n", signer)
        self.assertIn("\nWants=network-online.target conet-node-prestart-upgrade.service\n", node)
        self.assertIn("\nAfter=local-fs.target conet-node-prestart-upgrade.service\n", first)
        self.assertIn("\nAfter=local-fs.target conet-node-first-start.service conet-node-prestart-upgrade.service\n", signer)
        self.assertIn("\nAfter=network-online.target conet-signer.service conet-node-prestart-upgrade.service\n", node)
        for text in (first, signer, node):
            after = [w for l in text.splitlines() if l.startswith("After=") for w in l[6:].split()]
            self.assertIn("conet-node-prestart-upgrade.service", after)
        # Mechanism A: planned daily restart in the node unit only.
        self.assertIn("\nRuntimeMaxSec=24h\n", node)
        self.assertIn("\nRuntimeRandomizedExtraSec=4h\n", node)
        self.assertNotIn("RuntimeMaxSec", first + signer + pre)
        # The script: strict shell, explicit umask, timing line, no held override, no service-manager verbs.
        self.assertIn("set -euo pipefail", script)
        self.assertIn("umask 0022", script)
        self.assertIn("elapsed_s=", script)
        self.assertNotIn("allow-change-held-packages", script)
        for verb in ("systemctl start", "systemctl restart", "systemctl enable", "systemctl stop"):
            self.assertNotIn(verb, script, verb)
        # The new files are in the package list with the right modes.
        self.assertIn(("deploy/apt/systemd/conet-node-prestart-upgrade.service", "usr/lib/systemd/system/conet-node-prestart-upgrade.service", 0o644), b.FILES)
        self.assertIn(("deploy/apt/scripts/conet-node-prestart-upgrade", "usr/lib/conet-node/conet-node-prestart-upgrade", 0o755), b.FILES)


if __name__ == "__main__":
    unittest.main()
