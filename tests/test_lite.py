import json
import tempfile
import unittest
from pathlib import Path

from msads_migrate.cli import main
from msads_migrate.scanner import scan_path
from msads_migrate.versions import classify_sdk_version

FIX = Path(__file__).resolve().parent / "fixtures"


class LiteTests(unittest.TestCase):
    def test_dependency_and_endpoint_rules_fire(self):
        ids = {f.rule_id for f in scan_path(FIX).findings}
        self.assertEqual(ids, {"DEP-PY-BINGADS", "DEP-PY-MSADS", "DEP-PY-SUDS", "DEP-NET-SDK",
                               "DEP-JAVA-SDK", "DEP-PHP-BINGADS", "RAW-SOAP-ENDPOINT"})

    def test_node_modules_skipped(self):
        self.assertFalse(any("node_modules" in f.file for f in scan_path(FIX).findings))

    def test_version_threshold(self):
        self.assertEqual(classify_sdk_version("13.0.21.9"), "blocker")
        self.assertEqual(classify_sdk_version("13.0.22"), "ok")
        self.assertEqual(classify_sdk_version("13.0.9"), "blocker")
        self.assertEqual(classify_sdk_version("13.*"), "review")

    def test_lookalike_package_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "requirements.txt").write_text("bingads_tools==1\nmsads==13.0.31\n")
            ids = [f.rule_id for f in scan_path(d).findings]
        self.assertEqual(ids, ["DEP-PY-MSADS"])

    def test_exit_code_and_json(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d, "r.json")
            code = main(["scan", str(FIX / "py_soap"), "--format", "json", "--out", str(out)])
            self.assertEqual(code, 1)
            self.assertTrue(json.loads(out.read_text()))


if __name__ == "__main__":
    unittest.main()
