"""Offline unit tests for deploy/apt/scripts/conet-node-prestart-upgrade.

Each test runs a copy of the shipped script. The copy differs in two paths only: the APT source file
and the cache directory point into a scratch directory, as the test-side copy in mailbox_startup.rs
does for the maintainer script. The thresholds (500 MiB, /) and every other line are exactly as
shipped. Every apt-get, apt-cache, apt-mark, dpkg, dpkg-query, df, systemctl and id call goes to a stub
that is first on PATH. Each stub records its arguments in a log and answers from a state directory, so
no test touches the host.
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_deb as b  # noqa: E402  (the repo's dpkg version order, covered by test_build_deb.py)

SCRIPT = b.ROOT / "deploy/apt/scripts/conet-node-prestart-upgrade"
OLD = "0.0.1+git20261126.ca64f794-1"
NEW = "0.0.1+git20261209013353.22bb275d-1"
OLDER = "0.0.1+git20261101.aaaaaaaa-1"
STUBS = ("dpkg-query", "dpkg", "apt-mark", "apt-get", "apt-cache", "df", "systemctl", "id", "date")
PROD_SOURCES = "SOURCES_FILE=/etc/apt/sources.list.d/conet-node.sources\n"
PROD_CACHE = "CACHE_DIR=/var/cache/conet-node-prestart-upgrade\n"

FAKE_PY = r'''
import os
import sys
from pathlib import Path

STATE = Path(os.environ["FAKE_STATE"])
CALLS = Path(os.environ["FAKE_CALLS"])
sys.path.insert(0, os.environ["FAKE_LIB"])


def get(name, default=""):
    path = STATE / name
    return path.read_text().strip() if path.exists() else default


def put(name, value):
    (STATE / name).write_text(value + "\n")


def advance(seconds):
    # The test clock starts at 1000000 and moves only where a stub says so (the script reads date +%s).
    put("clock", str(int(get("clock", "1000000")) + int(seconds)))


tool, args = sys.argv[1], sys.argv[2:]
env = " ".join(f"{k}={os.environ.get(k, '')}" for k in ("DEBIAN_FRONTEND", "NEEDRESTART_MODE"))
with CALLS.open("a") as log:
    log.write(" ".join([tool, *args]) + " | " + env + "\n")

if tool == "date":
    print(get("clock", "1000000"))
    sys.exit(0)

if tool == "dpkg-query":
    installed = get("installed")
    fmt = next((a[3:] for a in args if a.startswith("-f=")), "")
    # Status can be set alone (for half-installed / config-files) even when Version is empty.
    status = get("status", "install ok installed" if installed else "")
    if "Status" in fmt:
        if not status and not installed:
            sys.exit(1)
        print(status or "install ok installed")
        sys.exit(0)
    if not installed:
        sys.exit(1)
    if "Version" in fmt:
        print(installed)
    sys.exit(0)

if tool == "apt-mark":
    held = get("held")
    if held:
        print(held)
    sys.exit(0)

if tool == "dpkg":
    if args == ["--audit"]:
        audit = get("audit")
        if audit:
            print(audit)
        sys.exit(0)
    if len(args) == 4 and args[0] == "--compare-versions":
        from build_deb import version_compare
        d = version_compare(args[1], args[3])
        ok = {"gt": d > 0, "lt": d < 0, "eq": d == 0}[args[2]]
        sys.exit(0 if ok else 1)
    sys.exit(2)

if tool == "df":
    print("Filesystem 1M-blocks Used Available Capacity Mounted on")
    print(f"/dev/disk1 1000000 1000 {get('free', '5000')} 1% /")
    sys.exit(0)

if tool == "apt-cache":
    if get("policy_rc", "0") != "0":
        sys.exit(int(get("policy_rc")))
    installed = get("installed")
    candidate = get("candidate", "(none)")
    print("conet-node:")
    print(f"  Installed: {installed or '(none)'}")
    print(f"  Candidate: {candidate or '(none)'}")
    print("  Version table:")
    if candidate and candidate != "(none)":
        print(f" *** {candidate} {get('pin', '500')}")
        print("        500 file:/var/lib/apt/lists/fake_Packages")
        if installed and installed != candidate:
            print(f"     {installed} 100")
    sys.exit(0)

if tool == "apt-get":
    verb = next((a for a in args if a in ("update", "install")), "")
    if verb == "update":
        advance(get("update_secs", "0"))
        sys.exit(int(get("update_rc", "0")))
    if verb == "install":
        target = next((a.split("=", 1)[1] for a in args if a.startswith("conet-node=")), "")
        downloading = "--download-only" in args
        # The dpkg lock: another process holds it for lock_hold seconds (download_lock_hold for a
        # download). apt waits at most the DPkg::Lock::Timeout it was given, then exits 100 without
        # running dpkg.
        locks = [a for a in args if a.startswith("DPkg::Lock::Timeout=")]
        wait_max = int(locks[-1].split("=", 1)[1]) if locks else 0
        hold = int(get("download_lock_hold" if downloading else "lock_hold", "0"))
        if hold > wait_max:
            advance(wait_max)
            sys.exit(100)
        advance(hold)
        if downloading:
            # A download fetches the archive only; the installed version does not change.
            advance(get("download_secs", "0"))
            sys.exit(int(get("download_rc", "0")))
        rc = int(get("install_rc", "0"))
        if rc == 0 and target:
            put("installed", target)
        sys.exit(rc)
    sys.exit(2)

if tool == "systemctl":
    sys.exit(int(get("daemon_reload_rc", "0")) if args == ["daemon-reload"] else 0)

if tool == "id":
    sys.exit(1)  # the test host has no _apt account

sys.exit(127)
'''


class PrestartTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.state = self.root / "state"
        self.state.mkdir()
        self.calls = self.root / "calls.log"
        self.calls.write_text("")
        self.cache = self.root / "cache"
        self.sources = self.root / "conet-node.sources"
        self.sources.write_text("Types: deb\nURIs: https://example.invalid/apt\nSuites: stable\nComponents: main\n")
        self.script = self.scratch_copy()
        fake = self.root / "fake.py"
        fake.write_text(FAKE_PY)
        for name in STUBS:
            stub = self.bin / name
            stub.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{fake}" "{name}" "$@"\n')
            stub.chmod(0o755)
        self.set_state(
            installed=OLD, candidate=NEW, pin="500", held="", audit="", free="5000",
            update_rc="0", download_rc="0", install_rc="0", daemon_reload_rc="0", policy_rc="0",
        )

    def scratch_copy(self):
        """The shipped script with only its APT source file and cache directory redirected."""
        text = SCRIPT.read_text()
        for old, new in ((PROD_SOURCES, f"SOURCES_FILE={self.sources}\n"), (PROD_CACHE, f"CACHE_DIR={self.cache}\n")):
            self.assertEqual(text.count(old), 1, old)
            text = text.replace(old, new)
        path = self.root / "conet-node-prestart-upgrade"
        path.write_text(text)
        path.chmod(0o755)
        return path

    def set_state(self, **values):
        for key, value in values.items():
            (self.state / key).write_text(f"{value}\n")

    def state_value(self, key):
        return (self.state / key).read_text().strip()

    def run_script(self, **overrides):
        env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
            "LANG": "C",
            "FAKE_STATE": str(self.state),
            "FAKE_CALLS": str(self.calls),
            "FAKE_LIB": str(HERE),
        }
        env.update(overrides)
        result = subprocess.run(["/bin/bash", str(self.script)], env=env, capture_output=True, text=True, timeout=120)
        # Every exit path, success or fail-open, ends with the timing line.
        self.assertIn("elapsed_s=", result.stdout, result.stderr)
        return result

    def lines(self, tool):
        return [line for line in self.calls.read_text().splitlines() if line.split(" ", 1)[0] == tool]

    def downloads(self):
        return [line for line in self.lines("apt-get") if " install " in line and "--download-only" in line]

    def installs(self):
        return [line for line in self.lines("apt-get") if " install " in line and "--download-only" not in line]

    def apt_install_order(self):
        """The apt-get install calls in the order they were made: 'download' or 'install'."""
        return ["download" if "--download-only" in line else "install"
                for line in self.lines("apt-get") if " install " in line]

    def reloads(self):
        return [line.split(" | ", 1)[0] for line in self.lines("systemctl")]


class UpToDate(PrestartTest):
    def test_same_version_only_refreshes_the_source(self):
        self.set_state(candidate=OLD)
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("result=up-to-date", result.stdout)
        self.assertEqual(self.apt_install_order(), [])
        self.assertEqual(self.reloads(), [])

    def test_no_candidate_counts_as_up_to_date(self):
        self.set_state(candidate="(none)")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("result=up-to-date", result.stdout)
        self.assertEqual(self.apt_install_order(), [])


class Upgrade(PrestartTest):
    def test_newer_candidate_is_downloaded_then_installed_by_name_and_only_the_unit_files_are_reloaded(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("result=upgraded", result.stdout)
        self.assertEqual(self.apt_install_order(), ["download", "install"])
        self.assertEqual(len(self.downloads()), 1, self.downloads())
        self.assertEqual(len(self.installs()), 1, self.installs())
        for line in self.downloads() + self.installs():
            self.assertIn(f"conet-node={NEW}", line)
            self.assertIn("--only-upgrade", line)
            self.assertNotIn("--allow-downgrades", line)
            self.assertNotIn("allow-change-held-packages", line)
            self.assertIn("DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l", line)
        self.assertIn("-o Dpkg::Options::=--force-confdef", self.installs()[0])
        self.assertIn("-o Dpkg::Options::=--force-confold", self.installs()[0])
        # Only daemon-reload: no start, restart, enable or stop of any unit.
        self.assertEqual(self.reloads(), ["systemctl daemon-reload"])
        self.assertEqual(self.state_value("installed"), NEW)

    def test_apt_reads_only_the_conet_node_source_and_its_own_cache(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        updates = [line for line in self.lines("apt-get") if " update" in line]
        self.assertEqual(len(updates), 1, updates)
        self.assertIn(f"Dir::Etc::sourcelist={self.sources}", updates[0])
        self.assertIn("Dir::Etc::sourceparts=-", updates[0])
        self.assertIn("Acquire::AllowInsecureRepositories=false", updates[0])
        self.assertNotIn("DPkg::Lock::Timeout", updates[0])  # the update step never takes the dpkg lock
        self.assertTrue((self.cache / "lists" / "partial").is_dir())
        self.assertTrue((self.cache / "archives" / "partial").is_dir())


class DownloadFirst(PrestartTest):
    def test_failed_download_never_reaches_the_install_step(self):
        self.set_state(download_rc="100")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("result=download-failed", result.stdout)
        self.assertIn("WARNING", result.stderr)
        self.assertEqual(self.apt_install_order(), ["download"])
        self.assertEqual(self.installs(), [])
        self.assertEqual(self.reloads(), [])
        self.assertEqual(self.state_value("installed"), OLD)

    def test_failed_download_of_a_downgrade_never_reaches_the_install_step(self):
        self.set_state(download_rc="100", candidate=OLDER, pin="1001")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.apt_install_order(), ["download"])
        self.assertIn("--allow-downgrades", self.downloads()[0])
        self.assertEqual(self.installs(), [])
        self.assertEqual(self.reloads(), [])
        self.assertEqual(self.state_value("installed"), OLD)

    def test_download_runs_once_and_strictly_before_the_install(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.apt_install_order(), ["download", "install"])


class Hold(PrestartTest):
    def test_held_package_is_skipped_before_any_apt_call(self):
        self.set_state(held="conet-node")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=held", result.stdout)
        self.assertEqual(self.lines("apt-get"), [])
        self.assertEqual(self.reloads(), [])

    def test_hold_beats_a_pin_1001_downgrade(self):
        self.set_state(held="conet-node", candidate=OLDER, pin="1001")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=held", result.stdout)
        self.assertEqual(self.apt_install_order(), [])
        self.assertEqual(self.reloads(), [])
        self.assertEqual(self.state_value("installed"), OLD)

    def test_hold_ok_installed_with_showhold_is_held_not_not_installed(self):
        # apt-mark hold leaves dpkg Status as "hold ok installed"; step 2 must accept it.
        self.set_state(status="hold ok installed", held="conet-node")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=held", result.stdout)
        self.assertNotIn("reason=not-installed", result.stdout)
        self.assertEqual(self.lines("apt-get"), [])
        self.assertEqual(self.reloads(), [])

    def test_hold_ok_installed_without_showhold_continues_past_step_2(self):
        # Inconsistent boundary: Status says hold, but apt-mark showhold is empty.
        self.set_state(status="hold ok installed", held="")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("reason=not-installed", result.stdout)
        self.assertNotIn("reason=held", result.stdout)
        self.assertEqual(self.apt_install_order(), ["download", "install"])


class Downgrade(PrestartTest):
    def test_lower_candidate_with_pin_1001_downloads_and_installs_with_allow_downgrades_only(self):
        self.set_state(candidate=OLDER, pin="1001")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.apt_install_order(), ["download", "install"])
        for line in self.downloads() + self.installs():
            self.assertIn("--allow-downgrades", line)
            self.assertIn(f"conet-node={OLDER}", line)
            self.assertNotIn("allow-change-held-packages", line)
        self.assertEqual(self.reloads(), ["systemctl daemon-reload"])

    def test_lower_candidate_needs_pin_priority_1000_or_more(self):
        for pin, installs_expected in (("500", False), ("999", False), ("1000", True)):
            with self.subTest(pin=pin):
                self.set_state(candidate=OLDER, pin=pin, installed=OLD)
                self.calls.write_text("")
                result = self.run_script()
                self.assertEqual(result.returncode, 0, result.stderr)
                if installs_expected:
                    self.assertEqual(self.apt_install_order(), ["download", "install"], pin)
                else:
                    self.assertIn("reason=candidate-older-without-pin", result.stdout)
                    self.assertEqual(self.apt_install_order(), [], pin)
                    self.assertEqual(self.reloads(), [], pin)


class Disk(PrestartTest):
    def test_below_500_mib_skips_before_apt(self):
        self.set_state(free="499")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=low-disk", result.stdout)
        self.assertIn("WARNING", result.stderr)
        self.assertEqual(self.lines("apt-get"), [])

    def test_exactly_500_mib_is_enough(self):
        self.set_state(free="500")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.installs()), 1)


class FailOpen(PrestartTest):
    def test_network_dns_or_signature_failure_keeps_the_installed_version(self):
        self.set_state(update_rc="100")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=update-failed", result.stdout)
        self.assertIn("WARNING", result.stderr)
        self.assertEqual(self.apt_install_order(), [])
        self.assertEqual(self.reloads(), [])

    def test_policy_failure_keeps_the_installed_version(self):
        self.set_state(policy_rc="1")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=policy-failed", result.stdout)
        self.assertEqual(self.apt_install_order(), [])

    def test_failed_install_after_a_good_download_exits_zero_and_does_not_reload(self):
        self.set_state(install_rc="100")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("result=install-failed", result.stdout)
        self.assertIn("WARNING", result.stderr)
        self.assertEqual(self.apt_install_order(), ["download", "install"])
        self.assertEqual(self.reloads(), [])
        self.assertEqual(self.state_value("installed"), OLD)

    def test_failed_daemon_reload_is_reported_not_fatal(self):
        self.set_state(daemon_reload_rc="1")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("daemon_reload=failed", result.stdout)
        self.assertEqual(self.state_value("installed"), NEW)

    def test_dirty_dpkg_state_is_left_to_the_operator(self):
        self.set_state(audit="dpkg was interrupted, you must manually run 'dpkg --configure -a'")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=dpkg-audit", result.stdout)
        self.assertEqual(self.lines("apt-get"), [])

    def test_missing_sources_file_skips_without_apt(self):
        self.sources.unlink()
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=no-sources-file", result.stdout)
        self.assertEqual(self.lines("apt-get"), [])

    def test_package_not_installed_skips(self):
        self.set_state(installed="")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=not-installed", result.stdout)
        self.assertEqual(self.lines("apt-get"), [])

    def test_deinstall_ok_config_files_is_not_installed(self):
        self.set_state(installed="", status="deinstall ok config-files")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=not-installed", result.stdout)
        self.assertEqual(self.lines("apt-get"), [])

    def test_install_ok_half_installed_is_not_installed(self):
        self.set_state(status="install ok half-installed")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=not-installed", result.stdout)
        self.assertEqual(self.lines("apt-get"), [])

    def test_unexpected_error_still_exits_zero(self):
        # A regular file where the cache directory should be makes mkdir fail: an unplanned error path.
        self.cache.write_text("not a directory\n")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("unexpected failure", result.stderr)
        self.assertEqual(self.apt_install_order(), [])


class Budget(PrestartTest):
    """The whole run stays inside TOTAL_BUDGET_S (420 s). The test clock moves only where a stub says
    so: update_secs, download_secs, and the dpkg lock holds (lock_hold, download_lock_hold)."""

    def lock_waits(self, lines):
        return [int(re.search(r"DPkg::Lock::Timeout=(\d+)", line).group(1)) for line in lines]

    def test_enough_budget_installs_as_before_with_full_lock_waits(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("result=upgraded", result.stdout)
        self.assertNotIn("reason=budget", result.stdout)
        self.assertEqual(self.apt_install_order(), ["download", "install"])
        self.assertEqual(self.lock_waits(self.downloads()), [180])
        self.assertEqual(self.lock_waits(self.installs()), [180])

    def test_install_is_skipped_when_less_than_dpkg_plus_margin_is_left(self):
        self.set_state(download_secs="350")  # 70 s left after the download, below 60 + 30
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("result=skipped reason=budget", result.stdout)
        self.assertIn("left_s=70", result.stdout)
        self.assertIn("WARNING", result.stderr)
        self.assertEqual(self.apt_install_order(), ["download"])
        self.assertEqual(self.installs(), [])
        self.assertEqual(self.reloads(), [])
        self.assertEqual(self.state_value("installed"), OLD)

    def test_exactly_dpkg_plus_margin_left_still_installs_with_no_lock_wait(self):
        self.set_state(download_secs="330")  # 90 s left: exactly 60 + 30
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("result=upgraded", result.stdout)
        self.assertEqual(self.lock_waits(self.installs()), [0])
        self.assertEqual(self.state_value("installed"), NEW)

    def test_second_lock_wait_is_cut_to_the_budget_left(self):
        self.set_state(download_secs="200")  # 220 s left: install wait min(180, 220 - 90) = 130
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.lock_waits(self.downloads()), [180])
        self.assertEqual(self.lock_waits(self.installs()), [130])
        self.assertIn("result=upgraded", result.stdout)

    def test_lock_held_past_the_cut_wait_fails_open_inside_the_budget(self):
        self.set_state(download_secs="200", lock_hold="200")  # waits 130 s, then gives up
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("result=install-failed", result.stdout)
        self.assertIn("elapsed_s=330", result.stdout)  # 200 s download + 130 s lock wait, below 420
        self.assertEqual(self.reloads(), [])
        self.assertEqual(self.state_value("installed"), OLD)

    def test_download_lock_wait_is_bounded_by_the_budget(self):
        self.set_state(update_secs="300")  # 120 s left at download: wait min(180, 120 - 90) = 30
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.lock_waits(self.downloads()), [30])
        self.assertEqual(self.lock_waits(self.installs()), [30])
        self.assertIn("result=upgraded", result.stdout)

    def test_download_lock_held_past_its_wait_never_reaches_dpkg(self):
        self.set_state(update_secs="300", download_lock_hold="100")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("result=download-failed", result.stdout)
        self.assertEqual(self.lock_waits(self.downloads()), [30])
        self.assertEqual(self.apt_install_order(), ["download"])
        self.assertEqual(self.reloads(), [])
        self.assertEqual(self.state_value("installed"), OLD)


class UnitWiring(unittest.TestCase):
    """Only conet-node.service pulls the upgrade check in (Wants=). The signer and first-start units only
    order after it (After=). The upgrade unit is not bound to conet-node.service (no PartOf)."""

    def setUp(self):
        systemd = b.ROOT / "deploy/apt/systemd"
        self.pre = (systemd / "conet-node-prestart-upgrade.service").read_text()
        self.node = (systemd / "conet-node.service").read_text()
        self.signer = (systemd / "conet-signer.service").read_text()
        self.first = (systemd / "conet-node-first-start.service").read_text()

    def test_signer_and_first_start_do_not_pull_the_upgrade_check_in(self):
        self.assertNotIn("Wants=conet-node-prestart-upgrade", self.signer)
        self.assertNotIn("Wants=conet-node-prestart-upgrade", self.first)

    def test_conet_node_still_pulls_the_upgrade_check_in(self):
        self.assertIn("\nWants=network-online.target conet-node-prestart-upgrade.service\n", self.node)

    def test_upgrade_unit_is_not_bound_to_conet_node(self):
        self.assertNotIn("PartOf", self.pre)
        self.assertIn("\nBefore=conet-node-first-start.service conet-signer.service conet-node.service\n", self.pre)

    def test_after_ordering_is_unchanged(self):
        self.assertIn("\nAfter=network-online.target conet-signer.service conet-node-prestart-upgrade.service\n", self.node)
        self.assertIn("\nAfter=local-fs.target conet-node-first-start.service conet-node-prestart-upgrade.service\n", self.signer)
        self.assertIn("\nAfter=local-fs.target conet-node-prestart-upgrade.service\n", self.first)

    def test_partof_stays_on_signer_and_first_start(self):
        self.assertIn("\nPartOf=conet-node.service\n", self.signer)
        self.assertIn("\nPartOf=conet-node.service\n", self.first)


class ScriptText(unittest.TestCase):
    def test_script_parses_under_bash(self):
        result = subprocess.run(["/bin/bash", "-n", str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_total_budget_equals_the_unit_timeout_start(self):
        # TOTAL_BUDGET_S in the script and TimeoutStartSec in the unit must change together.
        budget = re.search(r"^TOTAL_BUDGET_S=(\d+)$", SCRIPT.read_text(), re.M)
        unit = (b.ROOT / "deploy/apt/systemd/conet-node-prestart-upgrade.service").read_text()
        timeout = re.search(r"^TimeoutStartSec=(\d+)$", unit, re.M)
        self.assertIsNotNone(budget)
        self.assertIsNotNone(timeout)
        self.assertEqual(budget.group(1), timeout.group(1))

    def test_strict_shell_umask_and_timing_line_are_present(self):
        text = SCRIPT.read_text()
        self.assertIn("set -euo pipefail", text)
        self.assertIn("umask 0022", text)
        self.assertIn("elapsed_s=", text)

    def test_production_paths_are_literal_and_no_test_env_override_exists(self):
        text = SCRIPT.read_text()
        self.assertNotIn("CONET_PRESTART_", text)
        for line in (PROD_SOURCES, PROD_CACHE, "MIN_FREE_MIB=500\n", "DISK_PATH=/\n"):
            self.assertEqual(text.count(line), 1, line)

    def test_no_held_override_no_insecure_flags_and_no_service_manager_verbs(self):
        text = SCRIPT.read_text()
        for word in (
            "allow-change-held-packages", "--allow-unauthenticated", "--force-yes", "--insecure",
            "--qa", "systemctl start", "systemctl restart", "systemctl enable", "systemctl stop",
        ):
            self.assertNotIn(word, text, word)


if __name__ == "__main__":
    unittest.main()
