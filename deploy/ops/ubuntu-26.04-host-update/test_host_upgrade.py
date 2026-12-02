from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


path = Path(__file__).with_name("conet-ubuntu-26.04-upgrade")
spec = spec_from_loader("host_upgrade", SourceFileLoader("host_upgrade", str(path)))
host = module_from_spec(spec)
spec.loader.exec_module(host)


class PlanTests(unittest.TestCase):
    def test_resolute_empty_install_annotation_preserves_strict_actions(self):
        action = (
            "Inst bsdextrautils [2.41.3-3ubuntu2.2] "
            "(2.41.3-3ubuntu2.4 Ubuntu:26.04/resolute-updates, "
            "Ubuntu:26.04/resolute-security [amd64])"
        )
        summary = "\n1 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.\n"
        installed = {("bsdextrautils", "amd64"): "2.41.3-3ubuntu2.2"}
        expected = {("bsdextrautils", "amd64"): ("2.41.3-3ubuntu2.2", "2.41.3-3ubuntu2.4")}
        with patch.object(host, "run") as version_compare:
            self.assertEqual(host.simulation(action + " []" + summary, installed), expected)
        version_compare.assert_called_once_with((
            "/usr/bin/dpkg", "--compare-versions", "2.41.3-3ubuntu2.2", "lt", "2.41.3-3ubuntu2.4",
        ))
        for suffix in (" [libc6]", " [] []", " unexpected"):
            with self.subTest(suffix=suffix), self.assertRaises(host.UpgradeError):
                host.simulation(action + suffix + summary, installed)

    def test_phase_deferred_is_separate_from_exact_install(self):
        live = {("tzdata", "all"): "2026e-1", ("other", "amd64"): "1"}
        output = ("Inst tzdata [2026e-1] (2026f-1 Ubuntu:26.04/resolute-updates [all])\n"
                  "1 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.\n")
        with patch.object(host, "run") as version_compare:
            self.assertEqual(host.simulation(output, live), {("tzdata", "all"): ("2026e-1", "2026f-1")})
        version_compare.assert_called_once_with(("/usr/bin/dpkg", "--compare-versions", "2026e-1", "lt", "2026f-1"))

    def test_errors_instead_of_filling_an_empty_plan(self):
        cases = (
            "Reading package lists...\n",
            "Remv other [1]\n",
            "Inst added (2 Ubuntu [amd64])\n",
            "Inst conet-node [1] (2 CoNET [amd64])\n",
            "0 upgraded, 1 newly installed, 0 to remove\n",
        )
        for output in cases:
            with self.subTest(output=output), self.assertRaises(host.UpgradeError):
                host.simulation(output, {("conet-node", "amd64"): "1"})
        self.assertEqual(host.simulation("Upgrading: 0, Installing: 0, Removing: 0\n", {}), {})

    def test_archive_plan_requires_signed_digest_consistency(self):
        record = "Package: tzdata\nArchitecture: all\nVersion: 2\nSHA256: "
        updates = {("tzdata", "all"): ("1", "2")}
        self.assertEqual(host.archive_plan(updates, record + "a" * 64)[0]["sha256"], "a" * 64)
        with self.assertRaises(host.UpgradeError):
            host.archive_plan(updates, record + "a" * 64 + "\n\n" + record + "b" * 64)

    def test_hook_rejects_change_outside_planned_packages(self):
        with tempfile.TemporaryDirectory() as scratch:
            manifest = Path(scratch) / "plan.json"
            manifest.write_text(json.dumps({
                "installed_sha256": host.installed_digest({("other", "amd64"): "1"}),
                "packages": [],
            }))
            with patch.object(host, "installed_packages", return_value={("other", "amd64"): "2"}):
                with patch.object(host, "audit"), self.assertRaises(host.UpgradeError):
                    host.verify_transaction(manifest, [])
            self.assertFalse(manifest.with_name("checked").exists())

    def test_apply_rejects_an_active_or_enabled_conet_unit(self):
        def readback(affected=""):
            return "\n\n".join(
                f"Id={name}\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                f"MainPID=0\nControlPID=0\nJob=\nUnitFileState={'enabled' if name == affected else 'disabled'}"
                for name in host.UNITS
            )
        host.require_cutover_idle(readback())
        for unit in host.UNITS:
            with self.subTest(unit=unit), self.assertRaises(host.UpgradeError):
                host.require_cutover_idle(readback(unit))


if __name__ == "__main__":
    unittest.main()
