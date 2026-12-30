import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Tests(unittest.TestCase):
    def run_file(self, data, expected, ext="txt", options=()):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ("sample input." + ext)
            path.write_text(data, encoding="utf8")
            out = Path(tmp) / "outputs"
            result = subprocess.run(
                [sys.executable, str(ROOT / "check.py"), *options, str(path)],
                check=False,
                capture_output=True,
                text=True,
                env={**os.environ, "GITHUB_OUTPUT": str(out)},
            )
            self.assertEqual(
                result.returncode, int(bool(expected)), result.stdout + result.stderr
            )
            self.assertEqual(out.read_text().strip(), f"errors={expected}")

    def test_valid(self):
        self.run_file((ROOT / "tests/sample.txt").read_text(), 0)

    def test_empty(self):
        self.run_file("", 1)

    def test_budget(self):
        self.run_file("v=spf1 mx mx mx mx mx mx mx mx mx mx mx -all", 1)

    def test_limit(self):
        self.run_file("v=spf1 a a a a a a a a a a -all", 0)

    def test_ip(self):
        self.run_file("v=spf1 ip4:999.2.2.2 -all", 1)

    def test_mechanism(self):
        self.run_file("v=spf1 include: -all", 1)

    def test_policy(self):
        self.run_file("v=DMARC1; p=allow", 1)

    def test_version(self):
        self.run_file("v=DMARC2; p=none", 1)

    def test_uri(self):
        self.run_file("v=DMARC1; p=none; rua=bad", 1)
