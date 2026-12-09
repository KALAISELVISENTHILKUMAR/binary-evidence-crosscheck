import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


class CrosscheckTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "crosscheck.py", *args], cwd=ROOT,
                              text=True, capture_output=True)

    def verify(self, reports="reports.json", evidence="expected-evidence.json", pin="demo-pin.sha256"):
        return self.run_cli("verify", reports, evidence, "--pin", pin)

    def test_demo_and_external_pin(self):
        run = self.run_cli("analyze", "reports.json")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, (ROOT / "expected-evidence.json").read_text())
        self.assertTrue(json.loads(self.verify().stdout)["verified"])

    def test_votes_do_not_double_count_families(self):
        run = self.run_cli("analyze", "reports.json", "--require-no-conflict")
        self.assertEqual(run.returncode, 1)
        groups = {s["sample"]: s for s in json.loads(run.stdout)["evidence"]["samples"]}
        self.assertEqual(groups["archive-demo"]["status"], "identity-conflict")
        self.assertEqual(groups["archive-demo"]["fields"], [])
        calc = {f["field"]: f for f in groups["calc-demo"]["fields"]}
        self.assertEqual(calc["architecture"]["confidence"], "disputed")
        self.assertEqual(calc["architecture"]["candidates"][0]["independent_votes"], 1)
        self.assertIsNone(calc["architecture"]["assertion"])
        self.assertEqual(calc["format"]["confidence"], "corroborated")
        self.assertEqual(calc["byte_order"]["confidence"], "unknown")
        text = {f["field"]: f for f in groups["text-demo"]["fields"]}
        self.assertEqual(text["byte_order"]["confidence"], "limited")

    def test_semantically_reordered_input_same_digest(self):
        blob = json.loads((ROOT / "reports.json").read_text())
        blob["reports"].reverse()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "reshuffled.json"
            path.write_text(json.dumps(blob))
            self.assertEqual(self.verify(reports=str(path)).returncode, 0)

    def test_changed_evidence_or_pin_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / "changed.json"
            blob = json.loads((ROOT / "expected-evidence.json").read_text())
            blob["evidence"]["samples"][0]["status"] = "no-reported-conflict"
            evidence.write_text(json.dumps(blob))
            self.assertEqual(self.verify(evidence=str(evidence)).returncode, 2)
            pin = Path(tmp) / "false-pin"
            pin.write_text("0" * 64)
            self.assertEqual(self.verify(pin=str(pin)).returncode, 2)

    def test_duplicate_analyzer_is_invalid(self):
        blob = json.loads((ROOT / "reports.json").read_text())
        blob["reports"].append(blob["reports"][0])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "duplicate.json"
            path.write_text(json.dumps(blob))
            run = self.run_cli("analyze", str(path))
            self.assertEqual(run.returncode, 2)
            self.assertIn("duplicate analyzer", run.stderr)

    def test_within_family_contradictions_abstain(self):
        blob = json.loads((ROOT / "reports.json").read_text())
        blob["reports"][1]["facts"]["architecture"] = "x86"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "conflict.json"
            path.write_text(json.dumps(blob))
            run = self.run_cli("analyze", str(path))
            self.assertEqual(run.returncode, 0, run.stderr)
            group = next(s for s in json.loads(run.stdout)["evidence"]["samples"] if s["sample"] == "calc-demo")
            field = next(f for f in group["fields"] if f["field"] == "architecture")
            self.assertEqual(field["conflicting_families"], ["header-lineage"])
            self.assertEqual(field["candidates"][0]["voting_families"], ["separate-parser"])


if __name__ == "__main__":
    unittest.main()
