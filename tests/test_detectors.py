"""Tests for the diagnosis: every sample must produce the finding it is about.

These are the tests that would catch the tool becoming confidently wrong: a
rule that stops firing, evidence that points at the wrong line, or a crash
with no concrete next step.
"""

import os
import unittest

from esp32crash.engine import analyze_text
from esp32crash.parser import parse_file

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, os.pardir, "esp32crash", "samples")

EXPECTED = {
    "01_loadprohibited_null_pointer.log": ["panic.load_prohibited"],
    "02_task_watchdog.log": ["watchdog.task"],
    "03_brownout_bootloop.log": ["power.brownout"],
    "04_stack_overflow.log": ["stack.overflow"],
    "05_wifi_disconnect_loop.log": ["wifi.disconnect_loop"],
    "06_assert_and_esp_error_check.log": ["assert.failed", "esp_error_check.failed"],
    "07_heap_exhaustion.log": ["heap.exhaustion", "esp_error_check.failed"],
    "08_bootloop_store_prohibited.log": ["panic.store_prohibited", "bootloop.repeat"],
    "09_boot_flash_problems.log": ["boot.invalid_image", "boot.download_mode"],
}


def analyze_sample(name):
    log = parse_file(os.path.join(SAMPLES, name))
    from esp32crash.engine import analyze

    return log, analyze(log, source=name)


class SampleTests(unittest.TestCase):
    def test_each_sample_produces_its_findings(self):
        for name, rules in EXPECTED.items():
            with self.subTest(sample=name):
                _log, report = analyze_sample(name)
                found = {finding.rule_id for finding in report.findings}
                for rule in rules:
                    self.assertIn(rule, found, "%s did not produce %s" % (name, rule))

    def test_evidence_quotes_the_real_line(self):
        for name in EXPECTED:
            with self.subTest(sample=name):
                log, report = analyze_sample(name)
                for finding in report.findings:
                    for item in finding.evidence:
                        self.assertEqual(
                            log.line(item.line_no).rstrip(),
                            item.text,
                            "%s: evidence at line %d does not match the log" % (name, item.line_no),
                        )

    def test_crashes_come_with_concrete_steps(self):
        for name in EXPECTED:
            with self.subTest(sample=name):
                _log, report = analyze_sample(name)
                for finding in report.findings:
                    if finding.severity in ("critical", "high"):
                        self.assertGreaterEqual(
                            len(finding.next_steps), 2, "%s: %s has too few steps" % (name, finding.rule_id)
                        )
                        self.assertTrue(
                            any(len(step) > 40 for step in finding.next_steps),
                            "%s: %s has only vague steps" % (name, finding.rule_id),
                        )

    def test_no_duplicate_rule_on_the_same_line(self):
        for name in EXPECTED:
            with self.subTest(sample=name):
                _log, report = analyze_sample(name)
                keys = [
                    (finding.rule_id, finding.evidence[0].line_no if finding.evidence else 0)
                    for finding in report.findings
                ]
                self.assertEqual(len(keys), len(set(keys)))

    def test_findings_are_sorted_by_severity(self):
        _log, report = analyze_sample("06_assert_and_esp_error_check.log")
        severities = [finding.severity for finding in report.findings]
        self.assertEqual(severities[0], "critical")
        self.assertEqual(severities[-1], "info")


class DiagnosisContentTests(unittest.TestCase):
    def test_null_pointer_diagnosis_names_the_mechanism(self):
        _log, report = analyze_sample("01_loadprohibited_null_pointer.log")
        finding = report.findings[0]
        self.assertIn("NULL", finding.explanation)
        self.assertIn("0x400d3a2e", finding.detail["addr2line"])
        self.assertIn("sensor_node.elf", finding.detail["addr2line"])

    def test_watchdog_names_the_task_that_never_yielded(self):
        _log, report = analyze_sample("02_task_watchdog.log")
        finding = report.findings[0]
        self.assertEqual(finding.detail["suspect"], "sensor_task")
        self.assertIn("sensor_task", finding.title)

    def test_brownout_is_called_electrical(self):
        _log, report = analyze_sample("03_brownout_bootloop.log")
        finding = report.findings[0]
        self.assertIn("not a firmware bug", finding.explanation)
        self.assertEqual(finding.detail["brownout_resets"], 3)

    def test_store_into_flash_is_explained(self):
        _log, report = analyze_sample("08_bootloop_store_prohibited.log")
        finding = [f for f in report.findings if f.rule_id == "panic.store_prohibited"][0]
        self.assertIn("read-only", finding.explanation)

    def test_wifi_reason_is_translated(self):
        _log, report = analyze_sample("05_wifi_disconnect_loop.log")
        finding = report.findings[0]
        self.assertEqual(finding.detail["primary_reason"], 201)
        self.assertEqual(finding.detail["primary_reason_name"], "NO_AP_FOUND")
        self.assertTrue(any("2.4 GHz" in step for step in finding.next_steps))

    def test_unknown_cause_is_low_confidence(self):
        report = analyze_text("Guru Meditation Error: Core  0 panic'ed (SomethingNew). Exception was unhandled.\n")
        finding = [f for f in report.findings if f.rule_id.startswith("panic.")][0]
        self.assertEqual(finding.confidence, "low")
        self.assertIn("will not pretend", finding.explanation)


class CleanLogTests(unittest.TestCase):
    def test_healthy_log_has_no_findings(self):
        report = analyze_text(
            "ets Jun  8 2016 00:22:57\n"
            "rst:0x1 (POWERON_RESET),boot:0x13 (SPI_FAST_FLASH_BOOT)\n"
            "I (204) main: starting\n"
            "I (1000) app: all good\n"
        )
        # only the informational reset history remains
        self.assertEqual([f.severity for f in report.findings], ["info"])

    def test_empty_log_is_explained(self):
        report = analyze_text("")
        self.assertEqual(report.findings, [])
        self.assertTrue(any("empty" in note for note in report.notes))

    def test_random_text_does_not_invent_findings(self):
        report = analyze_text("hello world\nthis is not a log\n")
        self.assertEqual(report.findings, [])


class JsonShapeTests(unittest.TestCase):
    def test_report_dict_has_the_documented_keys(self):
        _log, report = analyze_sample("02_task_watchdog.log")
        data = report.to_dict()
        for key in ("tool", "version", "source", "line_count", "facts", "sessions", "findings", "counts", "notes"):
            self.assertIn(key, data)
        finding = data["findings"][0]
        for key in ("rule_id", "title", "severity", "summary", "explanation", "evidence", "next_steps"):
            self.assertIn(key, finding)
        self.assertEqual(data["worst_severity"], "critical")


if __name__ == "__main__":
    unittest.main()
