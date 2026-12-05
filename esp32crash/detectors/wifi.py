"""Wi-Fi disconnects and reconnect loops.

The reason code is the whole diagnosis here: 201 is "the AP is not there",
15/204 is "the handshake failed" (almost always the password or the security
mode), 200 is "the AP disappeared mid-session". The code is the same in
ESP-IDF and in the Arduino core, which is why both log formats are read.
"""

from collections import Counter
from typing import List, Optional

from ..data import lookup_wifi_reason
from ..model import Evidence, Finding
from ..parser import Log
from ..references import WIFI

GENERIC_STEPS = [
    "Log the reason in your reconnect handler (`info.reason` in the "
    "WIFI_EVENT_STA_DISCONNECTED handler, or `WiFi.status()` in Arduino) so the next log names it.",
    "Add a backoff between attempts (1 s, 2 s, 4 s, up to 30 s). Reconnecting in a tight loop wastes power "
    "and can trip the task watchdog.",
    "Scan from the board and print what it sees; a network that is not in the scan result cannot be joined.",
]


def _title(loop: bool, reason_code: Optional[int], reason_name: Optional[str]) -> str:
    if reason_code is None:
        return "Wi-Fi disconnect loop" if loop else "Wi-Fi disconnected"
    label = "reason %d" % reason_code
    if reason_name:
        label += " (%s)" % reason_name
    return ("Wi-Fi disconnect loop: " if loop else "Wi-Fi disconnected: ") + label


def detect_wifi(log: Log) -> List[Finding]:
    disconnects = [event for event in log.wifi_events if event.kind == "disconnect"]
    if not disconnects:
        return []
    attempts = [event for event in log.wifi_events if event.kind == "attempt"]
    counts: Counter = Counter(event.reason_code for event in disconnects if event.reason_code is not None)
    primary_code = counts.most_common(1)[0][0] if counts else None
    reason = lookup_wifi_reason(primary_code)
    reason_name = None
    for event in disconnects:
        if event.reason_name:
            reason_name = event.reason_name
            break
    if reason and not reason_name:
        reason_name = reason.name

    loop = len(disconnects) >= 3
    summary = "The station was disconnected %d time%s in this log" % (
        len(disconnects),
        "" if len(disconnects) == 1 else "s",
    )
    if attempts:
        summary += " across %d connection attempt%s" % (len(attempts), "" if len(attempts) == 1 else "s")
    if primary_code is not None:
        summary += ", most often with reason %d" % primary_code
        if reason_name:
            summary += " (%s)" % reason_name
    summary += "."

    explanation_parts: List[str] = []
    if reason:
        explanation_parts.append("Reason %d means: %s" % (reason.code, reason.meaning))
    elif primary_code is not None:
        explanation_parts.append(
            "Reason %d is not in this tool's table of ESP-IDF Wi-Fi reasons; check `wifi_err_reason_t` in "
            "your ESP-IDF version for its exact meaning." % primary_code
        )
    else:
        explanation_parts.append(
            "The log does not include a reason code, so the cause is not visible here. Printing the reason "
            "is the single most useful change you can make."
        )
    if len(counts) > 1:
        breakdown = ", ".join(
            "%d x %d" % (number, code) for code, number in counts.most_common()
        )
        explanation_parts.append("Reasons seen in this log: %s." % breakdown)
    if loop:
        explanation_parts.append(
            "Because it repeats, the station never keeps an IP long enough to do its work, and every retry "
            "costs CPU and radio time. The fix is to correct the underlying reason, not to retry faster."
        )

    steps: List[str] = list(reason.steps) if reason else []
    steps.extend(GENERIC_STEPS)

    evidence = [Evidence(event.line_no, event.text.rstrip()) for event in disconnects[:6]]
    return [
        Finding(
            rule_id="wifi.disconnect_loop" if loop else "wifi.disconnect",
            title=_title(loop, primary_code, reason_name),
            severity="high" if loop else "medium",
            summary=summary,
            explanation=" ".join(explanation_parts),
            next_steps=steps,
            evidence=evidence,
            references=[WIFI],
            confidence="high" if reason else "medium",
            session=disconnects[0].session,
            detail={
                "disconnects": len(disconnects),
                "attempts": len(attempts),
                "primary_reason": primary_code,
                "primary_reason_name": reason_name,
                "reasons": {str(code): number for code, number in counts.items()},
                "loop": loop,
            },
        )
    ]
