"""Tests for the command line: exit codes, JSON output, stdin and errors."""

import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, os.pardir))
SAMPLE = os.path.join(ROOT, "esp32crash", "samples", "01_loadprohibited_null_pointer.log")
CLEAN = os.path.join(ROOT, "esp32crash", "samples", "clean_boot.log")


def run(*args, stdin=None):
    return subprocess.run(
        [sys.executable, "-m", "esp32crash"] + list(args),
        cwd=ROOT,
        input=stdin,
        capture_output=True,
        text=True,
    )


class CliTests(unittest.TestCase):
    def test_default_subcommand(self):
        result = run(SAMPLE, "--no-color")
        self.assertEqual(result.returncode, 1)
        self.assertIn("LoadProhibited", result.stdout)

    def test_json_output_parses(self):
        result = run("diagnose", SAMPLE, "--json")
        self.assertEqual(result.returncode, 1)
        data = json.loads(result.stdout)
        self.assertEqual(data["findings"][0]["rule_id"], "panic.load_prohibited")

    def test_stdin(self):
        with open(SAMPLE, "r", encoding="utf-8") as handle:
            text = handle.read()
        result = run("diagnose", "-", "--json", stdin=text)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["source"], "<stdin>")

    def test_fail_on_never(self):
        result = run("diagnose", SAMPLE, "--json", "--fail-on", "never")
        self.assertEqual(result.returncode, 0)

    def test_clean_log_exits_zero(self):
        result = run("diagnose", CLEAN, "--json")
        self.assertEqual(result.returncode, 0)
        findings = json.loads(result.stdout)["findings"]
        self.assertEqual([f["severity"] for f in findings], ["info"])

    def test_missing_file(self):
        result = run("diagnose", os.path.join(ROOT, "does-not-exist.log"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot read", result.stderr)

    def test_samples_listing(self):
        result = run("samples")
        self.assertEqual(result.returncode, 0)
        names = result.stdout.split()
        self.assertEqual(len(names), 10)
        self.assertIn("01_loadprohibited_null_pointer.log", names)

    def test_samples_show(self):
        result = run("samples", "--show", "01_loadprohibited_null_pointer.log")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Guru Meditation Error", result.stdout)

    def test_version(self):
        result = run("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn("esp32-crash-decoder", result.stdout)


if __name__ == "__main__":
    unittest.main()
