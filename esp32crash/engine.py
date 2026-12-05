"""Run every detector over one log and assemble the report."""

from typing import List

from .detectors import DETECTORS
from .model import Finding, Report
from .parser import Log, parse_log

#: a log with none of these has nothing for the tool to chew on
_INTERESTING = (
    "panics",
    "task_wdts",
    "brownouts",
    "stack_overflows",
    "stack_smashes",
    "heap_corruptions",
    "asserts",
    "esp_errors",
    "heap_failures",
    "wifi_events",
    "boot_problems",
    "aborts",
)


def _dedupe(findings: List[Finding]) -> List[Finding]:
    """Drop findings that repeat the same rule at the same line."""
    seen = set()
    unique: List[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.evidence[0].line_no if finding.evidence else 0)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _notes(log: Log, findings: List[Finding]) -> List[str]:
    notes: List[str] = []
    if not log.lines:
        notes.append("The log is empty, so there is nothing to diagnose.")
        return notes
    if not any(getattr(log, name) for name in _INTERESTING):
        notes.append(
            "No crash, watchdog, brownout, assertion or Wi-Fi failure was found in this log. "
            "If the board did fail, capture the whole boot: the useful part starts at the line with "
            "`rst:0x...` and ends after the `Backtrace:` line."
        )
    if not log.facts.elf_sha256 and any(f.detail.get("addr2line") for f in findings):
        notes.append(
            "The log has no `ELF file SHA256` line, so make sure the .elf you decode with addr2line comes "
            "from the exact build that was flashed."
        )
    if len(log.sessions) == 1 and not log.sessions[0].reset_code and log.panics:
        notes.append(
            "This capture starts mid-run (no reset banner), so earlier context is missing. Capturing from "
            "reset gives the boot reason as well."
        )
    return notes


def analyze(log: Log, source: str = "<input>") -> Report:
    """Run all detectors and return the sorted report."""
    findings: List[Finding] = []
    for detector in DETECTORS:
        findings.extend(detector(log))
    findings = _dedupe(findings)
    findings.sort(key=lambda finding: finding.sort_key)
    return Report(
        source=source,
        line_count=len(log.lines),
        facts=log.facts,
        sessions=log.sessions,
        findings=findings,
        notes=_notes(log, findings),
    )


def analyze_text(text: str, source: str = "<input>") -> Report:
    return analyze(parse_log(text, source=source), source=source)
