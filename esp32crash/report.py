"""Render a report as text for a terminal, or as JSON for a program."""

import json
import sys
from typing import List, Optional

from . import __version__
from .model import Finding, Report, SEVERITY_ORDER

_COLORS = {
    "critical": "\033[1;31m",
    "high": "\033[1;33m",
    "medium": "\033[1;35m",
    "info": "\033[1;36m",
    "low": "\033[1;36m",
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
}


def _paint(text: str, key: str, enabled: bool) -> str:
    if not enabled:
        return text
    return "%s%s%s" % (_COLORS.get(key, ""), text, _COLORS["reset"])


def _header(report: Report, color: bool) -> List[str]:
    lines = [
        _paint("ESP32 Crash Decoder %s" % __version__, "bold", color),
        "Log: %s - %d lines, %d boot%s"
        % (
            report.source,
            report.line_count,
            len(report.sessions),
            "" if len(report.sessions) == 1 else "s",
        ),
    ]
    facts = report.facts
    bits = []
    if facts.chip:
        bits.append(facts.chip + (" (rev %s)" % facts.chip_revision if facts.chip_revision else ""))
    if facts.idf_version:
        bits.append("ESP-IDF " + facts.idf_version)
    if facts.project_name:
        bits.append(facts.project_name + (" " + facts.app_version if facts.app_version else ""))
    if bits:
        lines.append("  ".join(bits))
    return lines


def _sessions(report: Report, color: bool) -> List[str]:
    lines = []
    for session in report.sessions:
        if session.reset_code is None and session.reset_name is None:
            continue
        entry = session.reset
        label = "Boot %d (line %d): " % (session.index + 1, session.start_line)
        if session.reset_code is not None:
            label += "rst:0x%x %s" % (session.reset_code, session.reset_name or "")
        else:
            label += str(session.reset_name)
        label += " - " + entry.meaning
        lines.append(_paint(label, "dim", color))
    return lines


def _finding_block(number: int, finding: Finding, color: bool) -> List[str]:
    lines = [
        "",
        _paint(
            "%d) [%s] %s" % (number, finding.severity.upper(), finding.title),
            finding.severity,
            color,
        ),
        "   " + finding.summary,
    ]
    if finding.explanation:
        lines.append("   Why: " + finding.explanation)
    if finding.evidence:
        lines.append("   Evidence:")
        for item in finding.evidence:
            lines.append("     L%-5d %s" % (item.line_no, item.text))
    if finding.next_steps:
        lines.append("   What to do:")
        for index, step in enumerate(finding.next_steps, start=1):
            prefix = "     %d. " % index
            wrapped = _wrap(step, 96 - len(prefix))
            lines.append(prefix + wrapped[0])
            for extra in wrapped[1:]:
                lines.append(" " * len(prefix) + extra)
    if finding.references:
        lines.append("   Docs: " + finding.references[0])
        for extra in finding.references[1:]:
            lines.append("         " + extra)
    if finding.confidence != "high":
        lines.append("   Confidence: %s" % finding.confidence)
    return lines


def _wrap(text: str, width: int) -> List[str]:
    words = text.split()
    lines: List[str] = []
    current = ""
    for word in words:
        if not current:
            current = word
        elif len(current) + 1 + len(word) <= width:
            current += " " + word
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines or [""]


def render_text(report: Report, color: Optional[bool] = None) -> str:
    if color is None:
        color = sys.stdout.isatty()
    lines = _header(report, color)
    lines.extend(_sessions(report, color))
    if report.findings:
        counts = ", ".join(
            "%d %s" % (report.counts[name], name) for name in SEVERITY_ORDER if report.counts.get(name)
        )
        lines.append("")
        lines.append(_paint("Findings: " + counts, "bold", color))
        for index, finding in enumerate(report.findings, start=1):
            lines.extend(_finding_block(index, finding, color))
    else:
        lines.append("")
        lines.append("No findings.")
    if report.notes:
        lines.append("")
        lines.append(_paint("Notes:", "bold", color))
        for note in report.notes:
            for index, wrapped in enumerate(_wrap(note, 96)):
                lines.append(("  " if index == 0 else "  ") + wrapped)
    return "\n".join(lines).rstrip() + "\n"


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
