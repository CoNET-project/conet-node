import argparse
from contextlib import ExitStack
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


if __name__ == "__main__":
    unittest.main()
