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
        action = "Inst qa-tools [1.0-1qa1] (1.1-1qa2 QA:resolute-updates, QA:resolute-security [amd64])"
        summary = "\n1 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.\n"
        installed = {("qa-tools", "amd64"): "1.0-1qa1"}
        expected = {("qa-tools", "amd64"): ("1.0-1qa1", "1.1-1qa2")}
        with patch.object(host, "run") as version_compare:
            self.assertEqual(host.simulation(action + " []" + summary, installed), expected)
        version_compare.assert_called_once_with((
            "/usr/bin/dpkg", "--compare-versions", "1.0-1qa1", "lt", "1.1-1qa2",
        ))
        for suffix in (
            " [libc6]", " [libc6:amd64]", " [] []", " unexpected",
            " [qa-client:amd64 on qa-library]", " [] [qa-client:amd64 on qa-library:amd64]",
        ):
            with self.subTest(suffix=suffix), self.assertRaises(host.UpgradeError):
                host.simulation(action + suffix + summary, installed)

    def test_resolute_complete_synthetic_upgrade_plan(self):
        rows = Path(__file__).with_name("resolute-apt-sim.txt").read_text().splitlines()
        self.assertEqual(len(rows), 31)
        self.assertEqual(sum(row.endswith(" []") for row in rows), 9)
        self.assertEqual(sum("]) [" in row and not row.endswith(" []") for row in rows), 8)
        installed = {}
        expected = {}
        for row in rows:
            action, description = row.split(" QA:", 1)
            _, package, before, candidate = action.split()
            arch = description.split("])", 1)[0].rsplit("[", 1)[1]
            key = (package, arch)
            installed[key] = before[1:-1]
            expected[key] = (installed[key], candidate[1:])
        output = "\n".join((*rows, "31 upgraded, 0 newly installed, 0 to remove and 3 not upgraded."))
        with patch.object(host, "run") as version_compare:
            self.assertEqual(host.simulation(output, installed), expected)
        self.assertEqual(version_compare.call_count, 31)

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
