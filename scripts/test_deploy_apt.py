import argparse
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import deploy_apt as deploy


VERSION = "0.0.1+git20261202000000.3521b277-1"
BOOT_A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
BOOT_B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
MAILBOX_METADATA = [2, 5, 1001, 1002]
GROUP = "/system.slice/conet.service"


class Deployment(unittest.TestCase):
    def setUp(self):
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        enter = contexts.enter_context
        scratch = enter(tempfile.TemporaryDirectory())
        self.path = Path(scratch) / "receipt.json"
        enter(patch.object(deploy, "APT_SCRATCH", self.path.parent))
        self.args = argparse.Namespace(operator="qa", source=Path("/etc/apt/sources.list.d/qa.sources"), version=VERSION)
        self.proc = enter(patch.object(deploy, "run"))
        self.retired = enter(patch.object(deploy, "require_retired"))
        self.rust_idle = enter(patch.object(deploy, "require_rust_idle"))
        self.boot = enter(patch.object(deploy, "boot_id", return_value=BOOT_A))
        self.stop = enter(patch.object(deploy, "stop_ts", return_value=GROUP))
        enter(patch.object(deploy, "source_digest", return_value=["index", "key"]))
        enter(patch.object(deploy, "mailbox_preflight", return_value=MAILBOX_METADATA))
        self.wire = enter(patch.object(deploy, "wire_mailbox"))
        enter(patch.object(deploy.pwd, "getpwnam", return_value=SimpleNamespace(
            pw_name="qa", pw_uid=1001, pw_dir="/home/qa",
        )))

    def receipt(self):
        return json.loads(self.path.read_text())

    def test_order_and_durable_receipt(self):
        self.proc.side_effect = [None, None, None, None, f"install ok installed {VERSION}"]
        deploy.prepare(self.args, self.path)
        self.assertEqual(self.receipt()["stage"], "upgraded")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.proc.assert_called_once_with(
            "/usr/sbin/runuser", "-u", "qa", "--", "/home/qa/.sh/upgrade.sh",
            cwd=Path("/home/qa"), quiet=True,
        )
        deploy.reboot(self.path, self.receipt())
        self.boot.return_value = BOOT_B
        deploy.install(self.path, self.receipt())
        self.assertEqual(self.receipt()["stage"], "installed")
        calls = [call.args for call in self.proc.call_args_list]
        self.assertEqual(calls[1], (deploy.SYSTEMCTL, "reboot", "--when=+1min"))
        self.assertEqual(calls[2][-1], "update")
        self.assertEqual(calls[3][-2:], ("install", f"conet-node={VERSION}"))
        self.assertIn(f"Dir::Etc::sourcelist={self.args.source}", calls[3])
        self.assertIn("APT::Get::AllowUnauthenticated=false", calls[3])
        self.wire.assert_called_once_with(MAILBOX_METADATA)
        self.assertEqual(self.receipt()["install_boot_id"], BOOT_B)

    def test_stop_failure_cannot_begin_upgrade(self):
        self.stop.side_effect = deploy.DeploymentError("stop failed")
        with self.assertRaises(deploy.DeploymentError):
            deploy.prepare(self.args, self.path)
        self.proc.assert_not_called()
        self.assertEqual(self.receipt()["stage"], "preparing")

    def test_upgrade_failure_cannot_request_reboot(self):
        self.proc.side_effect = subprocess.CalledProcessError(51, "upgrade")
        with self.assertRaises(subprocess.CalledProcessError):
            deploy.prepare(self.args, self.path)
        with self.assertRaises(deploy.DeploymentError):
            deploy.reboot(self.path, self.receipt())
        self.assertEqual(self.proc.call_count, 1)

    def test_same_boot_cannot_install(self):
        deploy.prepare(self.args, self.path)
        deploy.reboot(self.path, self.receipt())
        with self.assertRaises(deploy.DeploymentError):
            deploy.install(self.path, self.receipt())
        self.assertEqual(self.proc.call_count, 2)

    def test_restored_ts_cannot_install(self):
        deploy.prepare(self.args, self.path)
        deploy.reboot(self.path, self.receipt())
        self.boot.return_value = BOOT_B
        self.retired.side_effect = deploy.DeploymentError("TS running")
        with self.assertRaises(deploy.DeploymentError):
            deploy.install(self.path, self.receipt())
        self.assertEqual(self.proc.call_count, 2)

    def test_existing_rust_blocks_before_stopping_ts(self):
        self.rust_idle.side_effect = deploy.DeploymentError("Rust enabled")
        with self.assertRaises(deploy.DeploymentError):
            deploy.prepare(self.args, self.path)
        self.stop.assert_not_called()
        self.proc.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_existing_rust_blocks_reboot(self):
        deploy.prepare(self.args, self.path)
        self.rust_idle.side_effect = deploy.DeploymentError("Rust enabled")
        with self.assertRaises(deploy.DeploymentError):
            deploy.reboot(self.path, self.receipt())
        self.assertEqual(self.proc.call_count, 1)
        self.assertEqual(self.receipt()["stage"], "upgraded")

    def test_existing_rust_blocks_before_apt(self):
        deploy.prepare(self.args, self.path)
        deploy.reboot(self.path, self.receipt())
        self.boot.return_value = BOOT_B
        self.rust_idle.side_effect = deploy.DeploymentError("Rust enabled")
        with self.assertRaises(deploy.DeploymentError):
            deploy.install(self.path, self.receipt())
        self.assertEqual(self.proc.call_count, 2)
        self.wire.assert_not_called()


class RustIdle(unittest.TestCase):
    def setUp(self):
        self.units = {
            unit: dict(Id=unit, LoadState="loaded", ActiveState="inactive", SubState="dead",
                       UnitFileState="static", Job="", MainPID="0", ControlPID="0")
            for unit in deploy.RUST_UNITS
        }
        self.node, self.signer, self.first_start = self.units.values()
        self.node["UnitFileState"] = "disabled"

    def readback(self):
        output = "\n\n".join("\n".join(f"{key}={value}" for key, value in unit.items()) for unit in self.units.values())
        return patch.object(deploy, "run", return_value=output + "\n")

    def test_accepts_disabled_static_and_explicitly_missing(self):
        self.first_start.update(LoadState="not-found", UnitFileState="")
        with self.readback() as runner:
            deploy.require_rust_idle()
        runner.assert_called_once()
        self.assertEqual(runner.call_args.args[-3:], deploy.RUST_UNITS)

    def test_rejects_running_rust_and_queued_jobs_in_any_unit(self):
        for unit in self.units.values():
            for changed in (dict(ActiveState="active", SubState="running", MainPID="123"), dict(Job="7")):
                with self.subTest(unit=unit["Id"], state=changed):
                    original = unit.copy()
                    unit.update(changed)
                    with self.readback(), self.assertRaises(deploy.DeploymentError):
                        deploy.require_rust_idle()
                    unit.update(original)

    def test_rejects_auto_enablement_and_unknown_state(self):
        for enablement in ("enabled", "enabled-runtime", "unknown"):
            with self.subTest(enablement=enablement):
                self.signer["UnitFileState"] = enablement
                with self.readback(), self.assertRaises(deploy.DeploymentError):
                    deploy.require_rust_idle()
        self.signer["UnitFileState"] = "static"
        del self.first_start["Job"]
        with self.readback(), self.assertRaises(deploy.DeploymentError):
            deploy.require_rust_idle()
        self.first_start["Job"] = ""
        del self.units[deploy.RUST_UNITS[1]]
        with self.readback(), self.assertRaises(deploy.DeploymentError):
            deploy.require_rust_idle()


class NoForceStop(unittest.TestCase):
    def test_failed_normal_stop_leaves_override_and_does_not_disable(self):
        state = {
            "ActiveState": "active", "MainPID": "123", "Job": "", "ControlGroup": GROUP,
            "SendSIGKILL": "no", "TimeoutStopFailureMode": "terminate", "KillSignal": "15",
            "KillMode": "control-group",
        }
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch)
            stop_override = path / "conet.service.d/90-no-force.conf"
            (path / "cgroup.controllers").touch()
            with patch.multiple(deploy, CGROUP=path, STOP_OVERRIDE=stop_override, systemd_ts=Mock(return_value=state)):
                outcomes = [None, "a(sasbttttuii) 0\na(sasbttttuii) 0\n", subprocess.CalledProcessError(52, "stop")]
                with patch.object(deploy, "run", side_effect=outcomes) as runner:
                    with self.assertRaises(subprocess.CalledProcessError):
                        deploy.stop_ts()
                    self.assertEqual([item.args[1] for item in runner.call_args_list], ["daemon-reload", "--system", "stop"])
            self.assertEqual(stop_override.read_text(), deploy.STOP_CONTENT)

    def test_residual_worker_is_rejected(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch)
            group = path / GROUP.lstrip("/")
            group.mkdir(parents=True)
            (group / "cgroup.events").write_text("populated 1\nfrozen 0\n")
            with patch.object(deploy, "CGROUP", path):
                with self.assertRaises(deploy.DeploymentError):
                    deploy.require_empty_cgroup(GROUP)
                (group / "cgroup.events").write_text("populated 0\nfrozen 0\n")
                deploy.require_empty_cgroup(GROUP)


class MailboxMount(unittest.TestCase):
    def test_mount_verifies_same_device_and_inode(self):
        with patch.object(deploy, "mailbox_preflight", return_value=[2, 5, 61051, 61051]):
            deploy.verify_mailbox_mount(MAILBOX_METADATA)
        with patch.object(deploy, "mailbox_preflight", return_value=[2, 6, 61051, 61051]):
            with self.assertRaises(deploy.DeploymentError):
                deploy.verify_mailbox_mount(MAILBOX_METADATA)

    def test_distinct_ids_and_narrow_bind(self):
        state = f"FragmentPath={deploy.SYSTEMD_UNITS / deploy.MOUNT_UNIT}\nDropInPaths=\n"
        with patch.object(deploy, "run", side_effect=[None, state, None, None]):
            with patch.object(deploy, "install_systemd_file") as write:
                with patch.object(deploy, "verify_mailbox_mount") as verify:
                    deploy.wire_mailbox(MAILBOX_METADATA)
        mount, drop_in = [call.args for call in write.call_args_list]
        self.assertIn("X-mount.idmap=u:1001:61051:1 g:1002:61051:1", mount[1])
        self.assertIn("What=/home/peter/.data\n", mount[1])
        self.assertNotIn("[Install]", mount[1])
        self.assertIn("BindPaths=/run/conet_node_mailbox/.data:/run/conet-node/ts-mailbox:norbind\n", drop_in[1])
        verify.assert_called_once_with(MAILBOX_METADATA)

    def test_other_systemd_file_cannot_be_overwritten(self):
        with tempfile.TemporaryDirectory() as scratch:
            unit = Path(scratch) / "mailbox.mount"
            unit.write_text("operator's existing unit")
            with patch.object(deploy, "trusted_file", side_effect=Path.read_bytes):
                with self.assertRaises(deploy.DeploymentError):
                    deploy.install_systemd_file(unit, "replacement")
            self.assertEqual(unit.read_text(), "operator's existing unit")


GUARDED_CRON = "0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system && certbot -q renew\n"
LISTENERS_OK = (
    'LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("conet-node",pid=812,fd=9))\n'
    'LISTEN 0 4096 [::]:443 [::]:* users:(("conet-node",pid=812,fd=10))\n'
)
LISTENERS_APACHE_ON_80 = LISTENERS_OK + 'LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("apache2",pid=700,fd=6))\n'
ENABLED_TIMER = {"enabled": "enabled", "active": "active"}
# a oneshot service reads inactive while idle (observed on an Ubuntu 26.04 test host)
SNAP_ENABLED = {"startup": "enabled", "current": "inactive"}
MUTATING_VERBS = ("disable", "enable", "start", "stop", "restart", "daemon-reload", "reboot")


class FakeHost:
    """Stands in for run(): answers the read-only queries, applies the expected state changes and records every command."""

    def __init__(self, timer=None, snap_timer=None, snap=None, listeners=LISTENERS_OK, snapd=True):
        self.units = {
            deploy.CERTBOT_TIMER: dict(timer) if timer else None,
            deploy.SNAP_TIMER: dict(snap_timer) if snap_timer else None,
            **{unit: dict(enabled="enabled", active="active" if snapd else "inactive") for unit in deploy.SNAPD_UNITS},
        }
        self.snap = dict(snap) if snap else None
        self.listeners = listeners
        self.commands = []
        self.journal_restarts = 0
        self.snap_stop_ignored = False
        self.snap_enable_ignored = False
        self.snap_timer_stays = False
        self.snap_timer_ignored = False
        self.watch = None

    @property
    def changes(self):
        return [args for args in self.commands if args[0] in (deploy.SYSTEMCTL, deploy.SNAP) and args[1] in MUTATING_VERBS]

    def __call__(self, *args, capture=False, quiet=False, timeout=None, cwd=None):
        self.commands.append(args)
        if args[0] == deploy.SYSTEMCTL and args[1] in ("is-enabled", "is-active"):
            return self.unit_query(args)
        if args[0] == deploy.SNAP:
            if self.snap_form(args) == "query":
                return self.snap_query(args)
            self.change(args)
            return None
        if args[0] == deploy.SS:
            return self.listeners
        if args[0] == deploy.DPKG:
            raise subprocess.CalledProcessError(1, list(args), output="")
        self.change(args)
        return None

    def unit_query(self, args):
        state = self.units.get(args[2])
        if state is None:
            raise subprocess.CalledProcessError(4, list(args), output="")
        if args[1] == "is-enabled":
            value = state["enabled"]
            code = 0 if value in ("enabled", "enabled-runtime", "static") else 1
        else:
            value = state["active"]
            code = 0 if value == "active" else 3
        if code:
            raise subprocess.CalledProcessError(code, list(args), output=value + "\n")
        return value + "\n"

    def snap_query(self, args):
        if self.snap is None:
            raise subprocess.CalledProcessError(1, list(args), output="")
        if args[1] == "list":
            return "Name Version Rev Tracking Publisher Notes\ncertbot 4.0.0 1 latest/stable x -\n"
        return f"Service Startup Current Notes\n{deploy.SNAP_SERVICE} {self.snap['startup']} {self.snap['current']} -\n"

    def snap_form(self, args):
        """Only the snap forms the script may use are accepted; anything else is an error, not a guess."""
        forms = {
            (deploy.SNAP, "list", "certbot"): "query",
            (deploy.SNAP, "services", deploy.SNAP_SERVICE): "query",
            (deploy.SNAP, "stop", "--disable", deploy.SNAP_SERVICE): "change",
            (deploy.SNAP, "start", "--enable", deploy.SNAP_SERVICE): "change",
            (deploy.SNAP, "start", deploy.SNAP_SERVICE): "change",
        }
        if tuple(args) not in forms:
            raise AssertionError(f"unknown snap form: {' '.join(args)}")
        return forms[tuple(args)]

    def change(self, args):
        if self.watch is not None:
            self.watch(args)
        if args[0] == deploy.SYSTEMCTL and args[1] == "restart":
            self.journal_restarts += 1
        elif args[0] == deploy.SYSTEMCTL and args[1] in MUTATING_VERBS:
            state = self.units[args[-1]]
            if args[1] == "disable":
                state.update(enabled="disabled", active="inactive")
            elif args[1] == "enable":
                state["enabled"] = "enabled-runtime" if "--runtime" in args else "enabled"
            elif args[1] == "start":
                state["active"] = "active"
        elif args[0] == deploy.SNAP and self.snap is not None:
            form = tuple(args[1:])
            if form == ("stop", "--disable", deploy.SNAP_SERVICE):
                if not self.snap_stop_ignored:
                    # The oneshot service reads inactive when idle (observed on an Ubuntu 26.04 test host).
                    self.snap.update(startup="disabled", current="inactive")
                    if not self.snap_timer_stays and self.units.get(deploy.SNAP_TIMER) is not None:
                        self.units[deploy.SNAP_TIMER] = dict(enabled="disabled", active="inactive")
            elif form == ("start", "--enable", deploy.SNAP_SERVICE):
                if not self.snap_enable_ignored:
                    self.snap["startup"] = "enabled"
                    self.run_snap_timer(enable=True)
            elif form == ("start", deploy.SNAP_SERVICE):
                self.run_snap_timer(enable=False)

    def run_snap_timer(self, enable):
        """Follows the observations on an Ubuntu 26.04 test host: a plain start activates the timer and
        leaves its enablement as it is; start --enable also enables it. An absent timer unit stays absent."""
        state = self.units.get(deploy.SNAP_TIMER)
        if state is None or self.snap_timer_ignored:
            return
        if enable:
            state["enabled"] = "enabled"
        state["active"] = "active"


class CertbotRetire(unittest.TestCase):
    def setUp(self):
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        enter = contexts.enter_context
        root = Path(enter(tempfile.TemporaryDirectory()))
        self.etc = root / "etc"
        self.letsencrypt = self.etc / "letsencrypt"
        self.cron = self.etc / "cron.d" / "certbot"
        self.state = root / "state" / "certbot-retire.json"
        self.snap_bin = root / "snap"
        (self.etc / "cron.d").mkdir(parents=True)
        (self.letsencrypt / "renewal").mkdir(parents=True)
        (root / "state").mkdir()
        self.snap_bin.touch()
        self.cron.write_text(GUARDED_CRON)
        enter(patch.multiple(
            deploy, ETC=self.etc, LETSENCRYPT=self.letsencrypt, CRON_CERTBOT=self.cron,
            CERTBOT_STATE=self.state, SNAP=str(self.snap_bin),
        ))
        self.run = enter(patch.object(deploy, "run"))

    def host(self, **kwargs):
        self.run.side_effect = FakeHost(**kwargs)
        return self.run.side_effect

    def test_dry_run_is_the_default_and_changes_nothing(self):
        (self.letsencrypt / "renewal" / "example.conf").write_text(
            "authenticator = standalone\npre_hook = /usr/local/bin/notify --token=HOOK-PAYLOAD-MARKER\n"
        )
        host = self.host(timer=ENABLED_TIMER)
        output = io.StringIO()
        with redirect_stdout(output):
            status = deploy.certbot_retire("check")
        self.assertEqual(status, 3)
        self.assertEqual(host.changes, [])
        self.assertFalse(self.state.exists())
        self.assertIn("example", output.getvalue())
        self.assertNotIn("HOOK-PAYLOAD-MARKER", output.getvalue())

    def test_deb_host_disables_the_timer_and_leaves_the_guarded_cron_file_alone(self):
        before = self.cron.read_bytes()
        host = self.host(timer=ENABLED_TIMER)
        self.assertEqual(deploy.certbot_retire("apply"), 0)
        self.assertEqual(host.changes, [(deploy.SYSTEMCTL, "disable", "--now", deploy.CERTBOT_TIMER)])
        self.assertEqual(self.cron.read_bytes(), before)

    def test_snap_host_stops_the_snap_service_and_never_touches_the_deb_timer(self):
        host = self.host(snap=SNAP_ENABLED, snap_timer=ENABLED_TIMER)
        self.assertEqual(deploy.certbot_retire("apply"), 0)
        self.assertEqual(host.changes, [(deploy.SNAP, "stop", "--disable", deploy.SNAP_SERVICE)])
        self.assertEqual(json.loads(self.state.read_text())["units"][0]["before"]["startup"], "enabled")

    def test_host_without_residual_certbot_changes_nothing(self):
        host = self.host()
        self.assertEqual(deploy.certbot_retire("check"), 0)
        self.assertEqual(deploy.certbot_retire("apply"), 0)
        self.assertEqual(host.changes, [])
        self.assertFalse(self.state.exists())

    def test_second_apply_changes_nothing_and_keeps_the_first_record(self):
        host = self.host(timer=ENABLED_TIMER)
        deploy.certbot_retire("apply")
        first = self.state.read_text()
        self.assertEqual(deploy.certbot_retire("apply"), 0)
        self.assertEqual(len(host.changes), 1)
        self.assertEqual(self.state.read_text(), first)

    def test_other_config_referencing_letsencrypt_live_refuses_before_any_change(self):
        site = self.etc / "nginx" / "sites" / "default.conf"
        site.parent.mkdir(parents=True)
        site.write_text("ssl_certificate /etc/letsencrypt/live/site/fullchain.pem;\n")
        host = self.host(timer=ENABLED_TIMER)
        with self.assertRaisesRegex(deploy.DeploymentError, "letsencrypt/live"):
            deploy.certbot_retire("apply")
        self.assertEqual(host.changes, [])
        self.assertFalse(self.state.exists())
        # Negative control: the same host passes once the foreign reference is gone.
        site.unlink()
        self.assertEqual(deploy.certbot_retire("apply"), 0)
        self.assertEqual(host.changes, [(deploy.SYSTEMCTL, "disable", "--now", deploy.CERTBOT_TIMER)])

    def test_missing_cron_guard_refuses_and_a_present_guard_passes(self):
        self.cron.write_text("0 */12 * * * root certbot -q renew\n")
        host = self.host(timer=ENABLED_TIMER)
        with self.assertRaisesRegex(deploy.DeploymentError, "systemd guard"):
            deploy.certbot_retire("apply")
        self.assertEqual(host.changes, [])
        # Negative control: with the guard in place the same host is retired.
        self.cron.write_text(GUARDED_CRON)
        self.assertEqual(deploy.certbot_retire("apply"), 0)
        self.assertEqual(len(host.changes), 1)

    def test_foreign_listener_on_port_80_refuses(self):
        host = self.host(timer=ENABLED_TIMER, listeners=LISTENERS_APACHE_ON_80)
        with self.assertRaisesRegex(deploy.DeploymentError, ":80"):
            deploy.certbot_retire("apply")
        self.assertEqual(host.changes, [])

    def test_port_443_without_conet_node_refuses(self):
        host = self.host(timer=ENABLED_TIMER, listeners="")
        with self.assertRaisesRegex(deploy.DeploymentError, r":443 must be served only by conet-node"):
            deploy.certbot_retire("apply")
        self.assertEqual(host.changes, [])

    def test_unclassifiable_timer_state_refuses(self):
        host = self.host(timer={"enabled": "static", "active": "inactive"})
        with self.assertRaisesRegex(deploy.DeploymentError, "cannot be classified"):
            deploy.certbot_retire("apply")
        self.assertEqual(host.changes, [])

    def test_restore_replays_the_recorded_before_state(self):
        host = self.host(timer=ENABLED_TIMER)
        deploy.certbot_retire("apply")
        self.assertEqual(deploy.certbot_retire("restore"), 0)
        self.assertEqual(
            host.changes[1:],
            [(deploy.SYSTEMCTL, "enable", deploy.CERTBOT_TIMER), (deploy.SYSTEMCTL, "start", deploy.CERTBOT_TIMER)],
        )
        self.assertIn("restored_at", json.loads(self.state.read_text()))
        count = len(host.changes)
        self.assertEqual(deploy.certbot_retire("restore"), 0)
        self.assertEqual(len(host.changes), count)

    def test_restore_does_not_start_a_timer_that_was_inactive(self):
        host = self.host(timer={"enabled": "enabled", "active": "inactive"})
        deploy.certbot_retire("apply")
        deploy.certbot_retire("restore")
        self.assertEqual(host.changes[1:], [(deploy.SYSTEMCTL, "enable", deploy.CERTBOT_TIMER)])

    def test_snap_restore_uses_start_enable_when_startup_was_enabled(self):
        host = self.host(snap=SNAP_ENABLED, snap_timer=ENABLED_TIMER)
        deploy.certbot_retire("apply")
        self.assertEqual(deploy.certbot_retire("restore"), 0)
        self.assertEqual(host.changes[1:], [(deploy.SNAP, "start", "--enable", deploy.SNAP_SERVICE)])
        self.assertIn("restored_at", json.loads(self.state.read_text()))

    def test_restore_without_a_record_refuses(self):
        host = self.host(timer=ENABLED_TIMER)
        with self.assertRaisesRegex(deploy.DeploymentError, "no recorded certbot-retire state"):
            deploy.certbot_retire("restore")
        self.assertEqual(host.changes, [])

    def test_apply_fails_when_a_residual_unit_survives_the_stop(self):
        host = self.host(snap=SNAP_ENABLED)
        host.snap_stop_ignored = True
        with self.assertRaisesRegex(deploy.DeploymentError, "remains"):
            deploy.certbot_retire("apply")

    def test_second_apply_after_re_enable_keeps_the_first_before_state(self):
        host = self.host(timer={"enabled": "enabled", "active": "inactive"})
        deploy.certbot_retire("apply")
        host.units[deploy.CERTBOT_TIMER] = {"enabled": "enabled", "active": "active"}
        self.assertEqual(deploy.certbot_retire("apply"), 0)
        record = json.loads(self.state.read_text())
        self.assertEqual(len(record["units"]), 1)
        self.assertEqual(record["units"][0]["before"]["active"], "inactive")
        self.assertEqual(len(host.changes), 2)

    def test_record_is_durable_before_the_first_change(self):
        host = self.host(timer=ENABLED_TIMER)
        seen = []

        def record_units(args):
            units = [item["unit"] for item in json.loads(self.state.read_text())["units"]] if self.state.exists() else None
            seen.append((args, units))

        host.watch = record_units
        deploy.certbot_retire("apply")
        self.assertEqual(seen, [((deploy.SYSTEMCTL, "disable", "--now", deploy.CERTBOT_TIMER), [deploy.CERTBOT_TIMER])])

    def test_record_file_is_private(self):
        self.host(timer=ENABLED_TIMER)
        deploy.certbot_retire("apply")
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o600)

    def test_cron_refusal_names_the_line_and_not_its_text(self):
        self.cron.write_text("0 */12 * * * root certbot -q renew\n")
        host = self.host(timer=ENABLED_TIMER)
        with self.assertRaises(deploy.DeploymentError) as context:
            deploy.certbot_retire("apply")
        self.assertIn("at line(s) 1", str(context.exception))
        self.assertNotIn("-q renew", str(context.exception))
        self.assertEqual(host.changes, [])

    def test_port_443_shared_with_another_process_refuses(self):
        shared = LISTENERS_OK + 'LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=700,fd=6))\n'
        host = self.host(timer=ENABLED_TIMER, listeners=shared)
        with self.assertRaisesRegex(deploy.DeploymentError, r":443 must be served only by conet-node"):
            deploy.certbot_retire("apply")
        self.assertEqual(host.changes, [])

    def test_port_80_with_unidentifiable_owner_refuses(self):
        unknown = LISTENERS_OK + "LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"
        host = self.host(timer=ENABLED_TIMER, listeners=unknown)
        with self.assertRaisesRegex(deploy.DeploymentError, "verifiable owner"):
            deploy.certbot_retire("apply")
        self.assertEqual(host.changes, [])

    def test_snap_state_neither_residual_nor_clean_refuses(self):
        host = self.host(snap={"startup": "static", "current": "inactive"})
        with self.assertRaisesRegex(deploy.DeploymentError, "cannot be classified"):
            deploy.certbot_retire("apply")
        self.assertEqual(host.changes, [])

    def test_snapd_unavailable_refuses_instead_of_reporting_absent(self):
        host = self.host(snapd=False)
        with self.assertRaisesRegex(deploy.DeploymentError, "snapd"):
            deploy.certbot_retire("apply")
        self.assertEqual(host.changes, [])

    def test_snap_timer_enabled_without_certbot_snap_state_refuses(self):
        host = self.host(snap_timer=ENABLED_TIMER)
        with self.assertRaisesRegex(deploy.DeploymentError, "cannot be classified"):
            deploy.certbot_retire("apply")
        self.assertEqual(host.changes, [])

    def test_snap_timer_still_enabled_after_stop_refuses_and_is_recorded(self):
        host = self.host(snap=SNAP_ENABLED, snap_timer=ENABLED_TIMER)
        host.snap_timer_stays = True
        with self.assertRaisesRegex(deploy.DeploymentError, "still enabled or active"):
            deploy.certbot_retire("apply")
        record = json.loads(self.state.read_text())
        self.assertEqual(record["after"]["snap_timer"]["enabled"], "enabled")
        self.assertNotIn("finished_at", record)

    def test_snap_restore_starts_timer_again_when_startup_disabled_and_timer_was_active(self):
        host = self.host(snap={"startup": "disabled", "current": "inactive"},
                         snap_timer={"enabled": "disabled", "active": "active"})
        deploy.certbot_retire("apply")
        self.assertEqual(deploy.certbot_retire("restore"), 0)
        self.assertEqual(host.changes[1:], [(deploy.SNAP, "start", deploy.SNAP_SERVICE)])
        self.assertIn("restored_at", json.loads(self.state.read_text()))

    def test_snap_restore_readback_mismatch_refuses(self):
        host = self.host(snap=SNAP_ENABLED, snap_timer=ENABLED_TIMER)
        deploy.certbot_retire("apply")
        host.snap_enable_ignored = True
        with self.assertRaisesRegex(deploy.DeploymentError, "startup is disabled after restore"):
            deploy.certbot_retire("restore")
        self.assertNotIn("restored_at", json.loads(self.state.read_text()))

    def test_snap_restore_timer_readback_mismatch_refuses(self):
        host = self.host(snap=SNAP_ENABLED, snap_timer=ENABLED_TIMER)
        deploy.certbot_retire("apply")
        host.snap_timer_ignored = True
        with self.assertRaisesRegex(deploy.DeploymentError,
                                    r"certbot\.renew\.timer is enabled=disabled active=inactive after restore"):
            deploy.certbot_retire("restore")
        self.assertNotIn("restored_at", json.loads(self.state.read_text()))

    def test_unknown_snap_form_is_rejected_by_the_test_host(self):
        self.host()
        with self.assertRaisesRegex(AssertionError, "unknown snap form"):
            deploy.run(deploy.SNAP, "enable", deploy.SNAP_SERVICE)

    def test_restore_of_runtime_enablement_uses_runtime_flag(self):
        host = self.host(timer={"enabled": "enabled-runtime", "active": "inactive"})
        deploy.certbot_retire("apply")
        deploy.certbot_retire("restore")
        self.assertEqual(host.changes[1:], [(deploy.SYSTEMCTL, "enable", "--runtime", deploy.CERTBOT_TIMER)])

    def test_restore_refuses_a_record_without_snap_timer_state_before_any_change(self):
        host = self.host(snap=SNAP_ENABLED, snap_timer=ENABLED_TIMER)
        deploy.certbot_retire("apply")
        apply_changes = host.changes
        for damaged in (None, {}):
            record = json.loads(self.state.read_text())
            if damaged is None:
                del record["snap_timer"]
            else:
                record["snap_timer"] = damaged
            self.state.write_text(json.dumps(record))
            with self.subTest(snap_timer=damaged):
                commands_before = len(host.commands)
                with self.assertRaisesRegex(deploy.DeploymentError, "no recorded snap timer state"):
                    deploy.certbot_retire("restore")
                self.assertEqual(len(host.commands), commands_before)
                self.assertEqual(host.changes, apply_changes)
                self.assertNotIn("restored_at", json.loads(self.state.read_text()))

    def test_snap_current_state_is_ignored_when_startup_disabled_and_timer_clean(self):
        host = self.host(snap={"startup": "disabled", "current": "active"},
                         snap_timer={"enabled": "disabled", "active": "inactive"})
        self.assertEqual(deploy.certbot_retire("apply"), 0)
        self.assertEqual(host.changes, [])

    def test_snap_timer_in_an_unclassifiable_state_refuses(self):
        host = self.host(snap={"startup": "disabled", "current": "inactive"},
                         snap_timer={"enabled": "static", "active": "inactive"})
        with self.assertRaisesRegex(deploy.DeploymentError, "cannot be classified"):
            deploy.certbot_retire("apply")
        self.assertEqual(host.changes, [])

    def test_restore_refuses_before_any_command_when_the_recorded_timer_was_not_enabled_and_active(self):
        host = self.host(snap=SNAP_ENABLED, snap_timer={"enabled": "disabled", "active": "inactive"})
        deploy.certbot_retire("apply")
        changes_after_apply = host.changes
        commands_before = len(host.commands)
        with self.assertRaisesRegex(deploy.DeploymentError, "restore refused before any change"):
            deploy.certbot_retire("restore")
        self.assertEqual(len(host.commands), commands_before)
        self.assertEqual(host.changes, changes_after_apply)
        self.assertNotIn("restored_at", json.loads(self.state.read_text()))

    def test_mixed_record_restore_refuses_before_any_command_when_the_recorded_snap_timer_was_not_enabled_and_active(self):
        host = self.host(timer=ENABLED_TIMER, snap=SNAP_ENABLED, snap_timer={"enabled": "disabled", "active": "inactive"})
        self.assertEqual(deploy.certbot_retire("apply"), 0)
        self.assertCountEqual(host.changes, [
            (deploy.SYSTEMCTL, "disable", "--now", deploy.CERTBOT_TIMER),
            (deploy.SNAP, "stop", "--disable", deploy.SNAP_SERVICE),
        ])
        changes_after_apply = host.changes
        commands_before = len(host.commands)
        with self.assertRaisesRegex(deploy.DeploymentError, "restore refused before any change"):
            deploy.certbot_retire("restore")
        self.assertEqual(len(host.commands), commands_before)
        self.assertEqual(host.changes, changes_after_apply)
        self.assertNotIn("restored_at", json.loads(self.state.read_text()))

    def test_snap_unit_added_by_a_later_apply_records_its_own_timer_state(self):
        host = self.host(timer=ENABLED_TIMER)
        deploy.certbot_retire("apply")
        host.snap = dict(SNAP_ENABLED)
        host.units[deploy.SNAP_TIMER] = dict(ENABLED_TIMER)
        self.assertEqual(deploy.certbot_retire("apply"), 0)
        record = json.loads(self.state.read_text())
        self.assertEqual([item["unit"] for item in record["units"]], [deploy.CERTBOT_TIMER, deploy.SNAP_SERVICE])
        self.assertEqual((record["snap_timer"]["enabled"], record["snap_timer"]["active"]), ("enabled", "active"))
        self.assertEqual(deploy.certbot_retire("restore"), 0)
        self.assertIn("restored_at", json.loads(self.state.read_text()))


class JournaldLimit(unittest.TestCase):
    def setUp(self):
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        enter = contexts.enter_context
        root = Path(enter(tempfile.TemporaryDirectory()))
        self.etc = root / "etc" / "systemd"
        self.run_dir = root / "run" / "systemd"
        self.vendor = root / "usr" / "lib" / "systemd"
        for directory in (self.etc, self.run_dir, self.vendor):
            (directory / "journald.conf.d").mkdir(parents=True)
        self.drop_in = self.etc / "journald.conf.d" / "60-conet-node.conf"
        enter(patch.multiple(deploy, JOURNALD_ETC=self.etc, JOURNALD_RUN=self.run_dir, JOURNALD_VENDOR=self.vendor))
        self.total = enter(patch.object(deploy, "filesystem_bytes", return_value=9_600_000_000))
        self.usage = enter(patch.object(deploy, "journal_usage_bytes", return_value=120 * 1024 ** 2))
        self.run = enter(patch.object(deploy, "run"))

    def test_size_tier_follows_the_filesystem(self):
        self.assertEqual(deploy.journald_max_use(9_600_000_000), "300M")
        self.assertEqual(deploy.journald_max_use(20 * 1024 ** 3), "300M")
        self.assertEqual(deploy.journald_max_use(20 * 1024 ** 3 + 1), "1G")
        self.assertEqual(deploy.journald_max_use(77 * 1024 ** 3), "1G")

    def test_dry_run_writes_nothing_and_restarts_nothing(self):
        self.assertEqual(deploy.journald_limit("check"), 3)
        self.assertFalse(self.drop_in.exists())
        self.run.assert_not_called()

    def test_apply_writes_the_cap_for_a_small_disk_and_restarts_journald(self):
        self.assertEqual(deploy.journald_limit("apply"), 0)
        text = self.drop_in.read_text()
        self.assertIn("SystemMaxUse=300M\n", text)
        self.assertIn("SystemKeepFree=1G\n", text)
        self.run.assert_called_once_with(deploy.SYSTEMCTL, "restart", "systemd-journald")
        self.run.reset_mock()
        self.assertEqual(deploy.journald_limit("apply"), 0)
        self.run.assert_not_called()

    def test_large_disk_gets_the_larger_cap(self):
        self.total.return_value = 77 * 1024 ** 3
        self.assertEqual(deploy.journald_limit("apply"), 0)
        self.assertIn("SystemMaxUse=1G\n", self.drop_in.read_text())

    def test_explicit_limit_elsewhere_is_left_alone(self):
        (self.etc / "journald.conf.d" / "10-site.conf").write_text("[Journal]\nSystemMaxUse=2G\n")
        self.assertEqual(deploy.journald_limit("apply"), 0)
        self.assertFalse(self.drop_in.exists())
        self.run.assert_not_called()

    def test_commented_limit_does_not_count_as_explicit(self):
        (self.etc / "journald.conf").write_text("[Journal]\n#SystemMaxUse=\n")
        self.assertEqual(deploy.journald_limit("apply"), 0)
        self.assertTrue(self.drop_in.exists())

    def test_existing_drop_in_with_other_content_refuses(self):
        self.drop_in.write_text("[Journal]\nSystemMaxUse=2G\n")
        with self.assertRaisesRegex(deploy.DeploymentError, "operator review"):
            deploy.journald_limit("apply")
        self.run.assert_not_called()

    def test_restore_removes_only_the_drop_in_it_wrote(self):
        deploy.journald_limit("apply")
        self.run.reset_mock()
        self.assertEqual(deploy.journald_limit("restore"), 0)
        self.assertFalse(self.drop_in.exists())
        self.run.assert_called_once_with(deploy.SYSTEMCTL, "restart", "systemd-journald")

    def test_restore_refuses_a_file_it_did_not_write(self):
        self.drop_in.write_text("[Journal]\nSystemMaxUse=2G\n")
        with self.assertRaises(deploy.DeploymentError):
            deploy.journald_limit("restore")
        self.assertTrue(self.drop_in.exists())
        self.run.assert_not_called()

    def test_usage_above_the_new_cap_refuses_apply_with_no_changes(self):
        self.usage.return_value = 986.7 * 1024 ** 2
        with self.assertRaisesRegex(deploy.DeploymentError, "exceeds the new cap 300M"):
            deploy.journald_limit("apply")
        self.assertFalse(self.drop_in.exists())
        self.run.assert_not_called()

    def test_dry_run_reports_usage_and_the_consequence_of_the_cap(self):
        self.usage.return_value = 986.7 * 1024 ** 2
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(deploy.journald_limit("check"), 3)
        text = output.getvalue()
        self.assertIn("max_use=300M", text)
        self.assertIn("current_usage=986.7M", text)
        self.assertIn("deletes its oldest archived logs", text)
        self.assertFalse(self.drop_in.exists())
        self.run.assert_not_called()

    def test_usage_equal_to_the_cap_is_not_trimmed_and_applies(self):
        self.usage.return_value = 300 * 1024 ** 2
        self.assertEqual(deploy.journald_limit("apply"), 0)
        self.assertTrue(self.drop_in.exists())

    def test_written_drop_in_stays_valid_when_the_disk_tier_changes(self):
        deploy.journald_limit("apply")
        self.run.reset_mock()
        self.total.return_value = 77 * 1024 ** 3
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(deploy.journald_limit("apply"), 0)
        self.assertIn("written=300M", output.getvalue())
        self.assertIn("current_tier=1G", output.getvalue())
        self.assertIn("SystemMaxUse=300M\n", self.drop_in.read_text())
        self.run.assert_not_called()

    def test_explicit_limit_in_the_run_and_vendor_roots_is_found(self):
        for root in (self.run_dir, self.vendor):
            with self.subTest(root=str(root)):
                conf = root / "journald.conf.d" / "10-site.conf"
                conf.write_text("[Journal]\nSystemMaxUse=2G\n")
                self.assertEqual(deploy.journald_limit("apply"), 0)
                self.assertFalse(self.drop_in.exists())
                conf.unlink()
        self.run.assert_not_called()

    def test_restore_when_nothing_was_written_changes_nothing(self):
        self.assertEqual(deploy.journald_limit("restore"), 0)
        self.assertFalse(self.drop_in.exists())
        self.run.assert_not_called()

    def test_restore_refuses_a_symlink_even_when_it_points_at_our_marker(self):
        target = self.etc.parent / "owned-by-us.conf"
        target.write_text(deploy.JOURNALD_MARKER + "[Journal]\nSystemMaxUse=300M\n")
        self.drop_in.symlink_to(target)
        with self.assertRaisesRegex(deploy.DeploymentError, "operator review"):
            deploy.journald_limit("restore")
        self.assertTrue(target.exists())
        self.assertTrue(self.drop_in.is_symlink())
        self.run.assert_not_called()


class ScanScope(unittest.TestCase):
    def setUp(self):
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        enter = contexts.enter_context
        self.root = Path(enter(tempfile.TemporaryDirectory()))
        self.etc = self.root / "etc"
        self.etc.mkdir()
        enter(patch.multiple(deploy, ETC=self.etc, LETSENCRYPT=self.etc / "letsencrypt"))

    def test_shadow_keys_and_private_directories_are_never_opened(self):
        for relative in ("shadow", "gshadow", "ssh/ssh_host_ed25519_key", "private/site.conf", "ssl/private/key.conf"):
            path = self.etc / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("ssl_certificate /etc/letsencrypt/live/x/fullchain.pem;\n")
        (self.etc / "public.conf").write_text("plain\n")
        self.assertEqual(deploy.live_references(), ([], [], 1))

    def test_unreadable_entry_makes_the_scan_incomplete(self):
        target = self.etc / "locked.conf"
        target.write_text("plain\n")
        real_read = Path.read_bytes

        def refuse_locked(path):
            if path.name == "locked.conf":
                raise PermissionError(13, "Permission denied", str(path))
            return real_read(path)

        with patch.object(Path, "read_bytes", refuse_locked):
            _, unreadable, _ = deploy.live_references()
        self.assertEqual(unreadable, [str(target)])

    def test_links_are_followed_only_inside_etc(self):
        (self.etc / "nginx").mkdir()
        target = self.etc / "nginx" / "real.conf"
        target.write_text("ssl_certificate /etc/letsencrypt/live/x/fullchain.pem;\n")
        inside = self.etc / "nginx" / "inside.conf"
        inside.symlink_to(target)
        outside_target = self.root / "outside.conf"
        outside_target.write_text("ssl_certificate /etc/letsencrypt/live/y/fullchain.pem;\n")
        outside = self.etc / "nginx" / "outside.conf"
        outside.symlink_to(outside_target)
        hits, _, _ = deploy.live_references()
        self.assertIn(str(inside), hits)
        self.assertNotIn(str(outside), hits)

    def test_oversized_file_is_reported_as_unreadable(self):
        big = self.etc / "big.conf"
        big.write_text("x" * 64)
        with patch.object(deploy, "SCAN_MAX_BYTES", 16):
            _, unreadable, _ = deploy.live_references()
        self.assertEqual(unreadable, [str(big)])


class CronGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cron = Path(self.tmp.name) / "certbot"
        patcher = patch.object(deploy, "CRON_CERTBOT", self.cron)
        patcher.start()
        self.addCleanup(patcher.stop)

    def unguarded(self, text):
        self.cron.write_text(text)
        return deploy.cron_state()["unguarded_lines"]

    def test_comments_and_blank_lines_do_not_count(self):
        self.assertEqual(self.unguarded("# certbot note\n\n" + GUARDED_CRON), [])

    def test_guard_in_a_comment_does_not_count(self):
        self.assertEqual(self.unguarded("# ! -d /run/systemd/system\n0 */12 * * * root certbot -q renew\n"), [2])

    def test_every_certbot_task_line_needs_the_guard(self):
        self.assertEqual(self.unguarded(GUARDED_CRON + "0 3 * * * root certbot renew --quiet\n"), [2])

    def test_guard_after_a_shell_comment_does_not_count(self):
        self.assertEqual(self.unguarded("0 */12 * * * root certbot -q renew # ! -d /run/systemd/system\n"), [1])

    def test_continued_line_is_one_task_with_its_guard(self):
        text = "0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system \\\n  && certbot -q renew\n"
        self.assertEqual(self.unguarded(text), [])


class JournalUsage(unittest.TestCase):
    def test_parses_the_journalctl_summary(self):
        self.assertEqual(deploy.parse_disk_usage("Archived and active journals take up 986.7M in the file system.\n"),
                         int(986.7 * 1024 ** 2))
        self.assertEqual(deploy.parse_disk_usage("Archived and active journals take up 3.9G in the file system.\n"),
                         int(3.9 * 1024 ** 3))
        self.assertEqual(deploy.parse_disk_usage("Archived and active journals take up 0B in the file system.\n"), 0)
        with self.assertRaisesRegex(deploy.DeploymentError, "unreadable"):
            deploy.parse_disk_usage("no summary here\n")

    def test_unavailable_journalctl_refuses(self):
        with patch.object(deploy, "run", side_effect=subprocess.CalledProcessError(1, "journalctl")):
            with self.assertRaisesRegex(deploy.DeploymentError, "unavailable"):
                deploy.journal_usage_bytes()


class ReviewHelpers(unittest.TestCase):
    def test_runtime_only_enablement_is_replayed_as_runtime(self):
        self.assertEqual(deploy.enable_argv("u.timer", "enabled-runtime"),
                         (deploy.SYSTEMCTL, "enable", "--runtime", "u.timer"))
        self.assertEqual(deploy.enable_argv("u.timer", "enabled"), (deploy.SYSTEMCTL, "enable", "u.timer"))
        self.assertIsNone(deploy.enable_argv("u.timer", "disabled"))

    def test_only_retirement_steps_avoid_the_dry_run_exit_code(self):
        self.assertEqual(deploy.failure_status("journald-limit", 3), 1)
        self.assertEqual(deploy.failure_status("certbot-retire", 3), 1)
        self.assertEqual(deploy.failure_status("install", 3), 3)
        self.assertEqual(deploy.failure_status("install", 0), 1)


class RetirementCli(unittest.TestCase):
    def test_new_steps_default_to_dry_run_and_the_modes_exclude_each_other(self):
        parser = deploy.build_parser()
        self.assertEqual(parser.parse_args(["certbot-retire"]).action, "check")
        self.assertEqual(parser.parse_args(["journald-limit"]).action, "check")
        self.assertEqual(parser.parse_args(["certbot-retire", "--apply"]).action, "apply")
        self.assertEqual(parser.parse_args(["journald-limit", "--restore"]).action, "restore")
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["certbot-retire", "--apply", "--restore"])


if __name__ == "__main__":
    unittest.main()
