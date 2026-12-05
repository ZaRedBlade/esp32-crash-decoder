"""Brownout resets.

A brownout is electrical: the supply sagged below the detector threshold and
the chip reset itself before the rails could drag it into undefined behaviour.
The log almost always shows it just as the radio starts, because that is when
the ESP32's current draw jumps.
"""

from typing import List, Optional

from ..data import RESET_REASONS
from ..model import Evidence, Finding
from ..parser import Log
from ..references import SYSTEM


def _radio_context(log: Log) -> Optional[int]:
    """Line number of a Wi-Fi start shortly before a brownout, if there is one."""
    for event in log.brownouts:
        for wifi in log.wifi_events:
            if wifi.kind in ("attempt", "disconnect") and 0 <= event.line_no - wifi.line_no <= 40:
                return wifi.line_no
        for line_no in range(max(1, event.line_no - 40), event.line_no):
            text = log.line(line_no).lower()
            if "wifi" in text and ("start" in text or "mode" in text or "connect" in text):
                return line_no
    return None


def detect_power(log: Log) -> List[Finding]:
    findings: List[Finding] = []
    brownout_sessions = [
        session
        for session in log.sessions
        if session.reset_code == 0xF or (session.reset_name or "").endswith("BROWN_OUT_RESET")
    ]
    if not log.brownouts and not brownout_sessions:
        return findings

    count = max(len(log.brownouts), len(brownout_sessions))
    summary = "The brownout detector reset the chip"
    if count > 1:
        summary += " %d times in this log" % count
    context_line = _radio_context(log)
    if context_line is not None:
        summary += ", each time just as the Wi-Fi radio started"
    summary += "."

    explanation = (
        "Brownout means the supply voltage dropped below the detector threshold (about 2.5 V on 3V3) for "
        "long enough that the chip could not be trusted, so it reset itself. This is not a firmware bug. "
        "The ESP32 draws short bursts of up to ~500 mA when the radio transmits; a weak USB port, a thin "
        "cable, a small regulator or missing bulk capacitance lets the rail sag under that burst."
    )
    if count > 1:
        explanation += (
            " It repeats on every boot, which is the signature of a power path that cannot supply the "
            "startup load rather than a one-off glitch."
        )

    steps = [
        "Power the board from a supply that can deliver at least 1 A at 5 V (a phone charger or a powered "
        "hub), not a laptop's unpowered USB port, and use a short, thick cable.",
        "Measure 3V3 at the board with a multimeter or scope while it connects to Wi-Fi. A dip below ~3.0 V "
        "confirms it.",
        "Add bulk capacitance near the module: 100-470 uF electrolytic plus 100 nF ceramic across 3V3/GND.",
        "Never power servos, motors, relays or LED strips from the board's 3V3 pin; give them their own "
        "supply and join the grounds.",
        "On battery, check the regulator: an AMS1117 fed from a 3.7 V LiPo has almost no dropout headroom, "
        "and a boost converter that cannot supply 500 mA bursts will brown out on every transmission.",
        "To prove it is the supply rather than the code, lower the transmit power temporarily with "
        "`esp_wifi_set_max_tx_power(52)` (13 dBm). If the resets stop, it is the power path.",
        "Lowering the brownout threshold in menuconfig only hides the problem; do not ship that as the fix.",
    ]

    evidence: List[Evidence] = [
        Evidence(event.line_no, event.text.rstrip()) for event in log.brownouts[:6]
    ]
    for session in brownout_sessions[:4]:
        for line_no in range(session.start_line, min(session.start_line + 3, session.end_line + 1)):
            text = log.line(line_no)
            if text.strip().startswith("rst:"):
                evidence.append(Evidence(line_no, text.rstrip()))
                break
    evidence.sort(key=lambda item: item.line_no)

    findings.append(
        Finding(
            rule_id="power.brownout",
            title="Brownout: the supply voltage collapsed",
            severity="critical",
            summary=summary,
            explanation=explanation,
            next_steps=steps,
            evidence=evidence[:8],
            references=[SYSTEM],
            confidence="high" if log.brownouts else "medium",
            session=brownout_sessions[0].index if brownout_sessions else 0,
            detail={
                "brownout_messages": len(log.brownouts),
                "brownout_resets": len(brownout_sessions),
                "reset_meaning": RESET_REASONS[0xF].meaning,
                "wifi_context_line": context_line,
            },
        )
    )
    return findings
