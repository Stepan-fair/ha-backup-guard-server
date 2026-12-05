from copy import deepcopy
from datetime import date
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("check_scan", Path(__file__).resolve().parents[1] / "tools/check_scan.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.identity = "sha256:" + "a" * 64
        self.engine = "b" * 64
        self.assessment = {"schema": 1, "expires": "2026-12-29", "engine_sha256": self.engine,
                           "findings": [{"id": "GO-TEST", "package": "example/module", "version": "v1"}]}
        self.report = {"SchemaVersion": 2, "Metadata": {"ImageID": self.identity}, "Results": [
            {"Type": "alpine"}, {"Type": "python-pkg"},
            {"Type": "gobinary", "Target": "usr/local/bin/syncthing", "Vulnerabilities": [
                {"VulnerabilityID": "GO-TEST", "PkgName": "example/module", "InstalledVersion": "v1"}]}]}

    def check(self, report=None, assessment=None, engine=None, today=date(2026, 11, 29)):
        return gate.assess(report or self.report, assessment or self.assessment, self.identity,
                           engine or self.engine, today)

    def test_only_exact_reviewed_binary_and_finding_can_pass(self):
        self.assertEqual(self.check()["exact_binary_assessments"], 1)
        with self.assertRaises(ValueError):self.check(engine="c" * 64)
        for key, value in (("Target", "other/binary"), ("Type", "python-pkg")):
            report = deepcopy(self.report);report["Results"][-1][key] = value
            with self.assertRaises(ValueError):self.check(report=report)

    def test_clean_unrelated_go_binary_cannot_stand_in_for_the_engine(self):
        report = deepcopy(self.report)
        report["Results"][-1] = {"Type": "gobinary", "Target": "usr/local/bin/other"}
        with self.assertRaises(ValueError):
            self.check(report=report)
        report["Results"].append({"Type": "gobinary", "Target": "usr/local/bin/syncthing"})
        self.assertEqual(self.check(report=report)["exact_binary_assessments"], 0)

    def test_new_advisory_secret_missing_scan_and_expiry_fail(self):
        for mutate in (
            lambda r: r["Results"][-1]["Vulnerabilities"][0].update(VulnerabilityID="NEW"),
            lambda r: r["Results"][0].update(Secrets=[{"Match": "synthetic"}]),
            lambda r: r["Results"].pop(0),
            lambda r: r["Metadata"].update(ImageID="sha256:" + "d" * 64),
        ):
            report = deepcopy(self.report);mutate(report)
            with self.assertRaises(ValueError):self.check(report=report)
        with self.assertRaises(ValueError):self.check(today=date(2026, 12, 30))
