"""Boot-level problems: reset reasons, download mode, blank flash, boot loops.

A log that never reaches application code is still a log with an answer. These
detectors cover the cases where the problem is in the image, the flash or the
strapping pins rather than in a line of C.
"""

from collections import Counter
from typing import Dict, List, Optional, Tuple

from ..data import lookup_boot, lookup_reset
from ..model import Evidence, Finding
from ..parser import Log, Session
from ..references import SYSTEM

#: reasons that another detector already explains in detail
_OWNED_BY_POWER = {"RTCWDT_BROWN_OUT_RESET"}
_OWNED_BY_WATCHDOG = {
    "TG0WDT_SYS_RESET",
    "TG1WDT_SYS_RESET",
    "RTCWDT_SYS_RESET",
    "TGWDT_CPU_RESET",
    "RTCWDT_CPU_RESET",
    "OWDT_RESET",
}


def _banner(log: Log, session: Session) -> Optional[Evidence]:
    for line_no in range(session.start_line, min(session.start_line + 3, session.end_line + 1)):
        text = log.line(line_no)
        if text.strip().startswith("rst:"):
            return Evidence(line_no, text.rstrip())
    text = log.line(session.start_line)
    return Evidence(session.start_line, text.rstrip()) if text else None


def _reset_history(log: Log) -> List[Finding]:
    sessions = [
        session
        for session in log.sessions
        if session.reset_code is not None or session.reset_name is not None
    ]
    if not sessions:
        return []
    counts: Counter = Counter()
    for session in sessions:
        counts[(session.reset_code, session.reset_name)] += 1
    parts = []
    for (code, name), number in counts.items():
        entry = lookup_reset(code, name)
        label = "rst:0x%x (%s)" % (code, name) if code is not None else str(name)
        parts.append("%s x%d - %s" % (label, number, entry.meaning.rstrip(".")))
    summary = "The log contains %d boot%s: %s." % (
        len(sessions),
        "" if len(sessions) == 1 else "s",
        "; ".join(parts),
    )
    evidence = [item for item in (_banner(log, session) for session in sessions[:6]) if item]
    return [
        Finding(
            rule_id="reset.history",
            title="Reset history",
            severity="info",
            summary=summary,
            explanation=(
                "Every boot starts with the ROM banner, which names the reason for the reset. That reason is "
                "the fastest way to tell a crash apart from a watchdog, a power problem or a deliberate "
                "restart."
            ),
            next_steps=[],
            evidence=evidence,
            references=[SYSTEM],
            confidence="high",
            session=0,
            detail={"sessions": len(sessions), "reasons": {str(key[1] or key[0]): n for key, n in counts.items()}},
        )
    ]


def _download_mode(log: Log, session: Session) -> Finding:
    banner = _banner(log, session)
    evidence = [banner] if banner else []
    for line_no in range(session.start_line, session.end_line + 1):
        if "waiting for download" in log.line(line_no).lower():
            evidence.append(Evidence(line_no, log.line(line_no).rstrip()))
            break
    entry = lookup_boot(session.boot_code, session.boot_name)
    return Finding(
        rule_id="boot.download_mode",
        title="The board is in serial download mode, not running your app",
        severity="high",
        summary="Boot mode %s means the ROM bootloader is waiting for esptool. Nothing you flashed is "
                "running, so nothing in the application can be the cause." % (
                    "0x%x (%s)" % (session.boot_code, session.boot_name) if session.boot_code is not None else "download"
                ),
        explanation=(
            "The ESP32 chooses its boot mode from the strapping pins at reset. GPIO0 low at reset means "
            "'wait for a serial download', which is exactly what the BOOT button does. A board stuck here "
            "usually has BOOT held down, a wire pulling GPIO0 low, or a serial tool that asserted DTR/RTS "
            "and never released it."
        ),
        next_steps=[
            "Release the BOOT button and press EN/RST once; the board should boot from flash.",
            "Check anything wired to GPIO0: a button, a sensor, a pull-down that is too strong.",
            "If you are flashing on purpose, this is the expected state - run `idf.py flash` (or esptool) "
            "and let it reset the board afterwards.",
            "If a serial monitor keeps the board in download mode, close it before resetting, or use "
            "`idf.py monitor` which handles DTR/RTS correctly.",
        ],
        evidence=evidence,
        references=[SYSTEM],
        confidence="high",
        session=session.index,
        detail={"boot_mode": entry.name, "meaning": entry.meaning},
    )


def _invalid_header(log: Log, line_nos: List[int], value: str) -> Finding:
    blank = value.lower() in ("0xffffffff", "0x0")
    return Finding(
        rule_id="boot.invalid_image",
        title="The flash has no valid application image",
        severity="critical",
        summary="The bootloader rejected the image at the app offset: `invalid header: %s`%s."
        % (value, " (%d times in this log)" % len(line_nos) if len(line_nos) > 1 else ""),
        explanation=(
            "The first bytes of a valid ESP32 image are a magic number. %s"
            % (
                "0xffffffff is erased flash, so the app was never written, was erased, or sits at a "
                "different offset than the bootloader is reading."
                if blank
                else "A value other than 0xffffffff means something is written there, but it is not a valid "
                "image: a partial write, a corrupted flash chip, or an image built for a different layout."
            )
        ),
        next_steps=[
            "Erase and reflash: `idf.py erase-flash` then `idf.py flash`. This clears a half-written image "
            "and any stale OTA data.",
            "Check the flash settings match the board: `idf.py menuconfig` -> Serial flasher config -> flash "
            "size (4MB is the common DevKit value) and flash mode (DIO is the safe choice).",
            "Check the partition table: the app offset in `partitions.csv` must be the one the bootloader "
            "reads (0x10000 by default).",
            "If this is a custom board, confirm the flash chip is supported and that GPIO6-11 are not used "
            "for anything else.",
        ],
        evidence=[Evidence(line_no, log.line(line_no).rstrip()) for line_no in line_nos[:6]],
        references=[SYSTEM],
        confidence="high",
        session=log.session_at(line_nos[0]).index,
        detail={"header": value, "blank_flash": blank, "occurrences": len(line_nos)},
    )


def _flash_read_error(log: Log, line_no: int, detail: str) -> Finding:
    return Finding(
        rule_id="boot.flash_read_error",
        title="The bootloader cannot read the flash chip",
        severity="high",
        summary="The ROM reported `flash read err, %s`: the flash chip did not answer." % detail,
        explanation=(
            "This happens before your code runs. Either the flash mode/size configuration does not match the "
            "chip, the chip is not connected properly, or it is damaged."
        ),
        next_steps=[
            "Set the flash mode to DIO and the size to the chip's real size in menuconfig, then reflash.",
            "Try a slower flash frequency (40 MHz or 26 MHz) to rule out signal integrity.",
            "Check the board's 3V3 supply and the flash chip's solder joints if this is a custom board.",
        ],
        evidence=[Evidence(line_no, log.line(line_no).rstrip())],
        references=[SYSTEM],
        confidence="medium",
        session=log.session_at(line_no).index,
        detail={"detail": detail},
    )


def _signature(log: Log, session: Session) -> Tuple[str, Optional[int]]:
    for panic in log.panics:
        if panic.session == session.index:
            return (panic.cause, panic.pc)
    for abort in log.aborts:
        if abort.session == session.index:
            return ("abort", abort.pc)
    return ("reset:%s" % (session.reset_name or session.reset_code), None)


def _boot_loop(log: Log) -> List[Finding]:
    if len(log.sessions) < 3:
        return []
    counts: Counter = Counter()
    for session in log.sessions:
        counts[_signature(log, session)] += 1
    repeated = [(signature, number) for signature, number in counts.items() if number >= 2]
    repeated.sort(key=lambda item: item[1], reverse=True)
    if repeated:
        signature, number = repeated[0]
        kind, pc = signature
        if kind.startswith("reset:") and (
            kind.split(":", 1)[1] in _OWNED_BY_POWER or kind.split(":", 1)[1] in _OWNED_BY_WATCHDOG
        ):
            return []
        if kind.startswith("reset:"):
            return []
        where = " at PC 0x%08x" % pc if pc is not None else ""
        evidence: List[Evidence] = []
        for panic in log.panics:
            if panic.cause == kind and panic.pc == pc and len(evidence) < 4:
                evidence.append(Evidence(panic.line_no, log.line(panic.line_no).rstrip()))
        return [
            Finding(
                rule_id="bootloop.repeat",
                title="Boot loop: the same crash repeats on every boot",
                severity="critical",
                summary="The board rebooted %d times and crashed the same way each time: %s%s." % (
                    number,
                    kind.replace("_", " ").title(),
                    where,
                ),
                explanation=(
                    "The same failure at the same place on every boot is the good case: it is deterministic, "
                    "so it will reproduce on your desk. It usually means the crash happens early in startup, "
                    "before anything depends on timing or the network."
                ),
                next_steps=[
                    "Decode the backtrace from the first boot against the exact build, and fix that one "
                    "place; the later boots add no new information.",
                    "Add a serial print at the top of app_main and step through init until the print stops: "
                    "the last line printed before the crash is the function that fails.",
                    "If the crash is in an init function, check what it depends on: NVS, a driver, a mutex, "
                    "or a config value that is missing on a fresh board.",
                ],
                evidence=evidence,
                references=[],
                confidence="high",
                session=0,
                detail={"repeats": number, "cause": kind, "pc": None if pc is None else "0x%08x" % pc},
            )
        ]
    if log.brownouts or log.task_wdts:
        return []  # already explained in detail by the power/watchdog detectors
    reasons = Counter(session.reset_name or "unknown" for session in log.sessions)
    return [
        Finding(
            rule_id="bootloop.reset_loop",
            title="The board keeps resetting",
            severity="high",
            summary="The log contains %d boots with no single repeating crash." % len(log.sessions),
            explanation=(
                "The board resets repeatedly without one fixed crash address. That pattern fits a watchdog, "
                "a power problem, a crash whose address moves (heap corruption), or an intentional restart "
                "in a loop. Reset reasons in this log: %s."
                % ", ".join("%s x%d" % (name, number) for name, number in reasons.most_common())
            ),
            next_steps=[
                "Work out which reset reason dominates: a watchdog points at a stuck task, brownout points "
                "at the supply, SW_RESET points at a panic or an explicit esp_restart().",
                "Print `esp_reset_reason()` at startup and log it, so the reason is in every capture.",
                "Add a delay or a safe-mode flag at boot (for example hold a GPIO to skip the failing init) "
                "so you can get a serial console on a board that will not stay up.",
            ],
            evidence=[
                item
                for item in (_banner(log, session) for session in log.sessions[:6])
                if item is not None
            ],
            references=[SYSTEM],
            confidence="medium",
            session=0,
            detail={"sessions": len(log.sessions)},
        )
    ]


def detect_boot(log: Log) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(_reset_history(log))
    for session in log.sessions:
        if session.boot_code == 0x03:
            findings.append(_download_mode(log, session))
    headers: Dict[str, List[int]] = {}
    flash_errors: Dict[str, List[int]] = {}
    for problem in log.boot_problems:
        if problem.kind == "invalid_header":
            headers.setdefault(problem.detail, []).append(problem.line_no)
        elif problem.kind == "flash_read_error":
            flash_errors.setdefault(problem.detail, []).append(problem.line_no)
    for value, line_nos in headers.items():
        findings.append(_invalid_header(log, line_nos, value))
    for detail, line_nos in flash_errors.items():
        findings.append(_flash_read_error(log, line_nos[0], detail))
    findings.extend(_boot_loop(log))
    return findings
