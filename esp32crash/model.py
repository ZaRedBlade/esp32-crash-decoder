"""Data structures shared by the parser, the detectors and the renderers.

Keeping these in one small module means the parser can stay about parsing and
the detectors can stay about diagnosis.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .data import Entry, lookup_boot, lookup_reset

#: lower is more urgent
SEVERITY_ORDER: Dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


@dataclass
class Evidence:
    """One line of the log, quoted back to the user."""

    line_no: int
    text: str

    def to_dict(self) -> Dict[str, Any]:
        return {"line": self.line_no, "text": self.text}


@dataclass
class Finding:
    """One diagnosis: what happened, why, the proof, and what to change."""

    rule_id: str
    title: str
    severity: str
    summary: str
    explanation: str
    next_steps: List[str]
    evidence: List[Evidence] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    confidence: str = "high"
    session: int = 0
    detail: Dict[str, Any] = field(default_factory=dict)

    @property
    def sort_key(self) -> Tuple[int, int]:
        first = self.evidence[0].line_no if self.evidence else 0
        return (SEVERITY_ORDER.get(self.severity, 9), first)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "session": self.session,
            "summary": self.summary,
            "explanation": self.explanation,
            "evidence": [e.to_dict() for e in self.evidence],
            "next_steps": list(self.next_steps),
            "references": list(self.references),
            "detail": dict(self.detail),
        }


@dataclass
class Session:
    """One boot: from the ROM banner to the next reset."""

    index: int
    start_line: int
    end_line: int
    reset_code: Optional[int] = None
    reset_name: Optional[str] = None
    boot_code: Optional[int] = None
    boot_name: Optional[str] = None

    @property
    def reset(self) -> Entry:
        return lookup_reset(self.reset_code, self.reset_name)

    @property
    def boot(self) -> Entry:
        return lookup_boot(self.boot_code, self.boot_name)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "reset_code": None if self.reset_code is None else "0x%x" % self.reset_code,
            "reset_name": self.reset_name,
            "reset_meaning": self.reset.meaning if (self.reset_code is not None or self.reset_name) else None,
            "boot_code": None if self.boot_code is None else "0x%x" % self.boot_code,
            "boot_name": self.boot_name,
        }


@dataclass
class Facts:
    """Facts about the build and the chip, pulled from the log."""

    chip: Optional[str] = None
    chip_revision: Optional[str] = None
    idf_version: Optional[str] = None
    elf_sha256: Optional[str] = None
    project_name: Optional[str] = None
    app_version: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chip": self.chip,
            "chip_revision": self.chip_revision,
            "idf_version": self.idf_version,
            "elf_sha256": self.elf_sha256,
            "project_name": self.project_name,
            "app_version": self.app_version,
        }


@dataclass
class Report:
    """The whole answer for one log."""

    source: str
    line_count: int
    facts: Facts
    sessions: List[Session]
    findings: List[Finding]
    notes: List[str] = field(default_factory=list)

    @property
    def counts(self) -> Dict[str, int]:
        counts = {name: 0 for name in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    @property
    def worst(self) -> Optional[str]:
        return self.findings[0].severity if self.findings else None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "esp32-crash-decoder",
            "version": __version__,
            "source": self.source,
            "line_count": self.line_count,
            "session_count": len(self.sessions),
            "facts": self.facts.to_dict(),
            "sessions": [s.to_dict() for s in self.sessions],
            "counts": self.counts,
            "worst_severity": self.worst,
            "findings": [f.to_dict() for f in self.findings],
            "notes": list(self.notes),
        }
