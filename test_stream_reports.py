import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from crosscheck import digest

ROOT = Path(__file__).resolve().parent
SUBJECT = "a" * 64
HEADER = b"""ELF Header:
  Class:                             ELF64
  Data:                              2's complement, little endian
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           Advanced Micro Devices X86-64
"""


class StreamTest(unittest.TestCase):
    def test_required_pin_preserves_last_valid_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            inputs = base / "reports"
            inputs.mkdir()
            source = inputs / "header.txt"
            source.write_bytes(HEADER)
            pin = hashlib.sha256(HEADER).hexdigest()
            dest = base / "evidence.json"
            with subprocess.Popen([sys.executable, ROOT / "stream_reports.py", "--input-dir",
                                   inputs, "--output", dest, "--require-source-pin"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
                def submit(**more):
                    request = {"format": "gnu-readelf-header", "file": "header.txt",
                               "sample": "report", "subject_sha256": SUBJECT, **more}
                    process.stdin.write(json.dumps(request) + "\n")
                    process.stdin.flush()
                    return json.loads(process.stdout.readline())
                self.assertFalse(submit()["accepted"])
                self.assertFalse(dest.exists())
                self.assertFalse(submit(source_sha256=None)["accepted"])
                self.assertTrue(submit(source_sha256=pin.upper())["accepted"])
                before = dest.read_bytes()
                self.assertEqual(json.loads(before)["sources"][0]["matched_source_pin"], pin)
                source.write_bytes(HEADER + b"\n")
                self.assertFalse(submit(source_sha256=pin)["accepted"])
                self.assertEqual(before, dest.read_bytes())
                self.assertTrue(submit(source_sha256=hashlib.sha256(source.read_bytes()).hexdigest())["accepted"])
                self.assertNotEqual(before, dest.read_bytes())
                process.stdin.close()
                self.assertEqual(process.wait(timeout=5), 0)

    def test_real_process_accept_reject_and_atomic_replace(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            inputs = base / "reports"
            inputs.mkdir()
            report = {"sample": "banner", "subject_sha256": SUBJECT, "analyzer": "local-review",
                      "family": "independent-review", "facts": {"format": "PE"}}
            (inputs / "analyst.json").write_text(json.dumps(report))
            (inputs / "header.txt").write_bytes(HEADER)
            dest = base / "evidence.json"
            with subprocess.Popen([sys.executable, str(ROOT / "stream_reports.py"), "--input-dir",
                                   str(inputs), "--output", str(dest)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
                def event(data):
                    process.stdin.write(json.dumps(data) + "\n")
                    process.stdin.flush()
                    return json.loads(process.stdout.readline())
                def facts():
                    data = json.loads(dest.read_text())
                    self.assertEqual(data.pop("snapshot_sha256"), digest(data))
                    return data
                def format_fact(data):
                    return next(f for f in data["evidence"]["samples"][0]["fields"] if f["field"] == "format")

                response = event({"format": "gnu-readelf-header", "file": "header.txt",
                                  "sample": "banner", "subject_sha256": SUBJECT})
                self.assertTrue(response["accepted"])
                snapshot = facts()
                self.assertEqual(snapshot["sources"][0]["raw_sha256"], hashlib.sha256(HEADER).hexdigest())
                kind = next(f for f in snapshot["evidence"]["samples"][0]["fields"] if f["field"] == "kind")
                self.assertEqual(kind["confidence"], "unknown")

                response = event({"format": "normalized", "file": "analyst.json"})
                self.assertEqual(response["reports"], 2)
                self.assertEqual(format_fact(facts())["confidence"], "disputed")
                before = dest.read_bytes()
                self.assertFalse(event({"format": "normalized", "file": "../bad.json"})["accepted"])
                self.assertEqual(before, dest.read_bytes())

                report["facts"]["format"] = "elf"
                (inputs / "analyst.json").write_text(json.dumps(report))
                self.assertTrue(event({"format": "normalized", "file": "analyst.json"})["accepted"])
                self.assertEqual(format_fact(facts())["confidence"], "corroborated")
                self.assertNotEqual(before, dest.read_bytes())
                self.assertEqual(list(base.glob(".evidence.json.*")), [])
                process.stdin.close()
                self.assertEqual(process.wait(timeout=5), 0)


if __name__ == "__main__":
    unittest.main()
