"""Parse an ESP32 serial log into structured facts.

The parser is deliberately forgiving. Serial logs arrive mangled: lines are
interleaved, a monitor is attached halfway through a boot, CR/LF is mixed,
ANSI colour codes survive, and a panic block can be cut in half by a reset.
Every extractor here works on a best-effort basis and records the line numbers
it used, so the report can quote the log instead of paraphrasing it.
"""

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .data import canonical_panic_cause
from .model import Facts, Session

#: how far past a trigger line a block parser will look
MAX_BLOCK_LINES = 120

#: a block is also closed by these, so one panic never swallows the next
BLOCK_BREAK = re.compile(
    r"^(rst:0x|ets\s+Jun|Guru Meditation Error:|ELF file SHA256:)"
)

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


# ---------------------------------------------------------------------------
# event records
# ---------------------------------------------------------------------------


@dataclass
class Event:
    line_no: int
    text: str


@dataclass
class Panic:
    line_no: int
    session: int
    core: str
    cause_raw: str
    cause: str
    excvaddr: Optional[int] = None
    pc: Optional[int] = None
    backtrace: List[int] = field(default_factory=list)
    in_isr: bool = False
    debug_reason: Optional[str] = None
    register_lines: List[Event] = field(default_factory=list)
    backtrace_lines: List[Event] = field(default_factory=list)
    block: List[Event] = field(default_factory=list)

    @property
    def signature(self) -> Tuple[str, Optional[int]]:
        return (self.cause, self.pc)


@dataclass
class TaskWdt:
    line_no: int
    session: int
    starving: List[Tuple[str, int]] = field(default_factory=list)
    running: List[Tuple[int, str]] = field(default_factory=list)
    lines: List[Event] = field(default_factory=list)


@dataclass
class StackOverflow:
    line_no: int
    session: int
    task: Optional[str]
    kind: str  # "watchpoint" | "message"
    block: List[Event] = field(default_factory=list)


@dataclass
class Abort:
    line_no: int
    session: int
    pc: Optional[int]
    core: str


@dataclass
class AssertFailure:
    line_no: int
    session: int
    raw: str
    expression: Optional[str] = None
    file: Optional[str] = None
    file_line: Optional[int] = None
    function: Optional[str] = None
    style: str = "esp"


@dataclass
class EspErrorCheck:
    line_no: int
    session: int
    code: Optional[int]
    name: Optional[str]
    pc: Optional[int]
    file: Optional[str] = None
    file_line: Optional[int] = None
    func: Optional[str] = None
    expression: Optional[str] = None


@dataclass
class HeapFailure:
    line_no: int
    session: int
    text: str
    size: Optional[int] = None


@dataclass
class WifiEvent:
    line_no: int
    session: int
    kind: str  # "disconnect" | "attempt"
    reason_code: Optional[int] = None
    reason_name: Optional[str] = None
    text: str = ""


@dataclass
class BootProblem:
    line_no: int
    session: int
    kind: str  # "download_mode" | "invalid_header" | "flash_read_error" | "waiting_for_download"
    detail: str = ""


@dataclass
class Log:
    text: str
    lines: List[str]
    sessions: List[Session]
    facts: Facts
    line_session: List[int] = field(default_factory=list)
    panics: List[Panic] = field(default_factory=list)
    task_wdts: List[TaskWdt] = field(default_factory=list)
    brownouts: List[Event] = field(default_factory=list)
    stack_overflows: List[StackOverflow] = field(default_factory=list)
    stack_smashes: List[Event] = field(default_factory=list)
    heap_corruptions: List[Event] = field(default_factory=list)
    aborts: List[Abort] = field(default_factory=list)
    asserts: List[AssertFailure] = field(default_factory=list)
    esp_errors: List[EspErrorCheck] = field(default_factory=list)
    heap_failures: List[HeapFailure] = field(default_factory=list)
    wifi_events: List[WifiEvent] = field(default_factory=list)
    boot_problems: List[BootProblem] = field(default_factory=list)

    def session_at(self, line_no: int) -> Session:
        if not self.sessions:
            return Session(0, 1, max(1, len(self.lines)))
        idx = 0
        if 0 < line_no <= len(self.line_session):
            idx = self.line_session[line_no - 1]
        return self.sessions[min(idx, len(self.sessions) - 1)]

    def line(self, line_no: int) -> str:
        if 1 <= line_no <= len(self.lines):
            return self.lines[line_no - 1]
        return ""


# ---------------------------------------------------------------------------
# regular expressions
# ---------------------------------------------------------------------------

RE_RST = re.compile(
    r"^rst:0x([0-9a-fA-F]+)\s*\(([^)]*)\)\s*,\s*boot:0x([0-9a-fA-F]+)\s*\(?([^)]*)\)?"
)
RE_RST_ONLY = re.compile(r"^rst:0x([0-9a-fA-F]+)\s*\(([^)]*)\)")
RE_ETS = re.compile(r"^ets\s+(Jun\s+8\s+2016|[A-Z][a-z]{2}\s+\d+\s+\d{4})")

RE_PANIC = re.compile(r"Guru Meditation Error:\s*Core\s+(\d+)\s+panic'ed\s*\(([^)]*)\)")
RE_EXCVADDR = re.compile(r"EXCVADDR:\s*0x([0-9a-fA-F]+)")
RE_PC = re.compile(r"^PC\s*:\s*0x([0-9a-fA-F]+)")
RE_BACKTRACE = re.compile(r"Backtrace:\s*(.*)")
RE_ISR_CONTEXT = re.compile(r"Core\s+\d+\s+was running in ISR context")
RE_DEBUG_REASON = re.compile(r"Debug exception reason:\s*(.+)")

RE_TASK_WDT = re.compile(r"Task watchdog got triggered")
RE_TWDT_STARVING = re.compile(r"task_wdt:\s*-\s*(\S+)\s*\(CPU\s*(\d+)\)")
RE_TWDT_RUNNING = re.compile(r"task_wdt:\s*CPU\s*(\d+):\s*(\S+)")

RE_BROWNOUT = re.compile(r"brownout detector was triggered", re.IGNORECASE)
RE_STACK_MESSAGE = re.compile(r"A stack overflow in task\s+(\S+)\s+has been detected")
RE_STACK_CANARY = re.compile(r"Stack canary watchpoint triggered\s*\(([^)]+)\)")
RE_STACK_SMASH = re.compile(r"Stack smashing protect failure", re.IGNORECASE)
RE_HEAP_CORRUPT = re.compile(r"CORRUPT HEAP:", re.IGNORECASE)
RE_ABORT = re.compile(r"abort\(\) was called at PC 0x([0-9a-fA-F]+) on core (\d+)")

RE_ASSERT_ESP = re.compile(r"assert failed:\s*(.+)")
RE_ASSERT_NEWLIB = re.compile(
    r'assertion\s+"(.+)"\s+failed:\s+file\s+"(.+)"\s*,\s*line\s+(\d+)\s*,\s*function:\s*(\S+)'
)
RE_ESP_ERROR = re.compile(
    r"ESP_ERROR_CHECK failed:\s*esp_err_t 0x([0-9a-fA-F]+)\s*\(([A-Z0-9_]+)\)\s*at\s*0x([0-9a-fA-F]+)"
)
RE_ERR_FILE = re.compile(r'^file:\s*"(.+)"\s+line\s+(\d+)')
RE_ERR_FUNC = re.compile(r"^func:\s*(\S+)")
RE_ERR_EXPR = re.compile(r"^expression:\s*(.+)")

RE_HEAP_FAILURE = re.compile(
    r"malloc[^\n]{0,20}failed"
    r"|failed to allocate"
    r"|not enough memory"
    r"|out of memory"
    r"|alloc(?:ation)? failed"
    r"|no mem(?:ory)?\b"
    r"|ESP_ERR_NO_MEM",
    re.IGNORECASE,
)
RE_SIZE = re.compile(r"(?:size[=:]\s*|request(?:ed)?\s+)(\d+)", re.IGNORECASE)

RE_WIFI_REASON_ARDUINO = re.compile(r"Reason:\s*(\d{1,3})\s*-\s*([A-Z0-9_]+)")
RE_WIFI_REASON_NAMED = re.compile(r"WIFI_REASON_([A-Z0-9_]+)")
RE_WIFI_REASON_GENERIC = re.compile(r"\breason[:\s]+(\d{1,3})\b", re.IGNORECASE)
RE_WIFI_DISCONNECT = re.compile(
    r"STA_DISCONNECTED|Arduino Event:\s*5\b|WiFi disconnected|sta is disconnected"
    r"|wifi:state:\s*run\s*->|wifi:state:\s*5\s*->",
    re.IGNORECASE,
)
RE_WIFI_ATTEMPT = re.compile(
    r"wifi:state:\s*(?:init|auth|assoc)\s*->|WiFi Reconnect Running|wifi:connect"
    r"|Connecting to (?:WiFi|wifi|SSID)",
    re.IGNORECASE,
)

RE_INVALID_HEADER = re.compile(r"invalid header:\s*0x([0-9a-fA-F]+)")
RE_FLASH_READ_ERR = re.compile(r"flash read err,?\s*(\d+)")
RE_WAITING_DOWNLOAD = re.compile(r"waiting for download", re.IGNORECASE)

RE_CHIP = re.compile(r"\bchip(?: is|:)?\s+(ESP32[^\s,()]*)", re.IGNORECASE)
RE_CHIP_REV = re.compile(r"\(revision\s+([0-9.]+)\)")
RE_IDF = re.compile(r"ESP-IDF[:\s]+(v[0-9][0-9A-Za-z.\-]*)")
RE_ELF_SHA = re.compile(r"ELF file SHA256:\s*([0-9a-fA-F]+)")
RE_PROJECT = re.compile(r"Project name:\s+(\S+)")
RE_APP_VERSION = re.compile(r"App version:\s+(\S+)")


# ---------------------------------------------------------------------------
# sessions
# ---------------------------------------------------------------------------


def _split_sessions(lines: List[str]) -> Tuple[List[Session], List[int]]:
    """Split the log on ROM reset banners and map each line to a session."""
    starts: List[int] = []  # 0-based index of the first line of each boot
    for i, raw in enumerate(lines):
        line = raw.strip()
        if RE_RST.match(line) or RE_RST_ONLY.match(line):
            start = i
            # the ROM prints "ets Jun  8 2016 00:22:57" right before the rst line
            for back in (1, 2):
                if i - back >= 0 and RE_ETS.match(lines[i - back].strip()):
                    start = i - back
                    break
            if not starts or start > starts[-1]:
                starts.append(start)

    if not starts:
        session = Session(0, 1, max(1, len(lines)))
        return [session], [0] * len(lines)

    sessions: List[Session] = []
    line_session: List[int] = [0] * len(lines)
    for idx, start in enumerate(starts):
        end = (starts[idx + 1] - 1) if idx + 1 < len(starts) else len(lines)
        session = Session(idx, start + 1, end)
        for pos in range(start, end):
            line_session[pos] = idx
        # the banner line is the rst line itself (or the ets line before it)
        for pos in range(start, min(start + 3, len(lines))):
            stripped = lines[pos].strip()
            match = RE_RST.match(stripped)
            if match:
                session.reset_code = int(match.group(1), 16)
                session.reset_name = match.group(2).strip()
                session.boot_code = int(match.group(3), 16)
                session.boot_name = (match.group(4) or "").strip()
                break
            match = RE_RST_ONLY.match(stripped)
            if match:
                session.reset_code = int(match.group(1), 16)
                session.reset_name = match.group(2).strip()
                break
        sessions.append(session)
    return sessions, line_session


# ---------------------------------------------------------------------------
# block parsers
# ---------------------------------------------------------------------------


def _block(lines: List[str], start: int, session_end: int, max_lines: int = MAX_BLOCK_LINES) -> List[Event]:
    """Collect the lines that belong to a block starting at ``start`` (0-based)."""
    block: List[Event] = []
    limit = min(session_end, start + max_lines)
    for pos in range(start, limit):
        text = lines[pos].rstrip()
        if pos > start and BLOCK_BREAK.match(text.strip()):
            break
        block.append(Event(pos + 1, text))
    return block


def _parse_backtrace(text: str) -> List[int]:
    addresses: List[int] = []
    for token in text.split():
        if token.startswith("0x") and ":" in token:
            head = token.split(":", 1)[0]
            try:
                addresses.append(int(head, 16))
            except ValueError:
                continue
        elif token == "0":
            break
    return addresses


def _parse_panic(lines: List[str], pos: int, session_end: int, session: int) -> Panic:
    match = RE_PANIC.search(lines[pos])
    assert match is not None
    panic = Panic(
        line_no=pos + 1,
        session=session,
        core=match.group(1),
        cause_raw=match.group(2).strip(),
        cause=canonical_panic_cause(match.group(2)),
    )
    panic.block = _block(lines, pos, session_end)
    in_backtrace = False
    for event in panic.block:
        text = event.text
        if RE_ISR_CONTEXT.search(text):
            panic.in_isr = True
        if panic.excvaddr is None:
            exc = RE_EXCVADDR.search(text)
            if exc:
                panic.excvaddr = int(exc.group(1), 16)
        if panic.pc is None:
            pc = RE_PC.match(text.strip())
            if pc:
                panic.pc = int(pc.group(1), 16)
        debug = RE_DEBUG_REASON.search(text)
        if debug:
            panic.debug_reason = debug.group(1).strip()
        bt = RE_BACKTRACE.search(text)
        if bt:
            in_backtrace = True
            panic.backtrace_lines.append(event)
            panic.backtrace.extend(_parse_backtrace(bt.group(1)))
            continue
        if in_backtrace:
            stripped = text.strip()
            if stripped.startswith("0x") or stripped == "0":
                panic.backtrace_lines.append(event)
                panic.backtrace.extend(_parse_backtrace(stripped))
                continue
            in_backtrace = False
        if "register dump" in text or re.match(r"^[A-Z][A-Z0-9]+\s*:", text.strip()):
            panic.register_lines.append(event)
    return panic


def _parse_task_wdt(lines: List[str], pos: int, session_end: int, session: int) -> TaskWdt:
    event = TaskWdt(line_no=pos + 1, session=session)
    limit = min(session_end, pos + 25)
    for scan in range(pos, limit):
        text = lines[scan].rstrip()
        if scan > pos and BLOCK_BREAK.match(text.strip()):
            break
        if "task_wdt" in text:
            event.lines.append(Event(scan + 1, text))
        starving = RE_TWDT_STARVING.search(text)
        if starving:
            event.starving.append((starving.group(1), int(starving.group(2))))
        running = RE_TWDT_RUNNING.search(text)
        if running:
            event.running.append((int(running.group(1)), running.group(2)))
    return event


# ---------------------------------------------------------------------------
# the main parse
# ---------------------------------------------------------------------------


def _merge_wifi_events(log: Log) -> None:
    """Fold a "Reason: N" line into the disconnect event it belongs to.

    Arduino and many app-level loggers print the disconnect and its reason on
    two consecutive lines; counting both would double every disconnect.
    """
    merged: List[WifiEvent] = []
    for event in log.wifi_events:
        if (
            merged
            and event.kind == "disconnect"
            and event.reason_code is not None
            and merged[-1].kind == "disconnect"
            and 0 <= event.line_no - merged[-1].line_no <= 3
        ):
            merged[-1].reason_code = event.reason_code
            merged[-1].reason_name = event.reason_name or merged[-1].reason_name
            continue
        merged.append(event)
    log.wifi_events = merged


def parse_log(text: str, source: str = "<input>") -> Log:
    """Parse ``text`` into a :class:`Log`. Never raises on malformed input."""
    text = ANSI.sub("", text)
    lines = text.splitlines()
    sessions, line_session = _split_sessions(lines)
    facts = Facts()
    log = Log(text=text, lines=lines, sessions=sessions, facts=facts, line_session=line_session)

    for pos, raw in enumerate(lines):
        line = raw.rstrip()
        stripped = line.strip()
        session = line_session[pos] if pos < len(line_session) else 0
        session_end = sessions[session].end_line if sessions else len(lines)

        # build facts (first occurrence wins)
        if facts.chip is None:
            chip = RE_CHIP.search(line)
            if chip:
                facts.chip = chip.group(1).strip()
                rev = RE_CHIP_REV.search(line)
                if rev:
                    facts.chip_revision = rev.group(1)
        if facts.idf_version is None:
            idf = RE_IDF.search(line)
            if idf:
                facts.idf_version = idf.group(1)
        if facts.elf_sha256 is None:
            sha = RE_ELF_SHA.search(line)
            if sha:
                facts.elf_sha256 = sha.group(1)
        if facts.project_name is None:
            project = RE_PROJECT.search(line)
            if project:
                facts.project_name = project.group(1)
        if facts.app_version is None:
            version = RE_APP_VERSION.search(line)
            if version:
                facts.app_version = version.group(1)

        # panics
        if RE_PANIC.search(line):
            log.panics.append(_parse_panic(lines, pos, session_end, session))
            continue

        # task watchdog
        if RE_TASK_WDT.search(line):
            log.task_wdts.append(_parse_task_wdt(lines, pos, session_end, session))
            continue

        # stack
        stack = RE_STACK_MESSAGE.search(line)
        if stack:
            log.stack_overflows.append(
                StackOverflow(pos + 1, session, stack.group(1), "message", _block(lines, pos, session_end, 40))
            )
            continue
        canary = RE_STACK_CANARY.search(line)
        if canary:
            log.stack_overflows.append(
                StackOverflow(pos + 1, session, canary.group(1), "watchpoint", _block(lines, pos, session_end, 40))
            )
            continue
        if RE_STACK_SMASH.search(line):
            log.stack_smashes.append(Event(pos + 1, line))
            continue

        # memory
        if RE_HEAP_CORRUPT.search(line):
            log.heap_corruptions.append(Event(pos + 1, line))
            continue
        if RE_HEAP_FAILURE.search(line) and "ESP_ERROR_CHECK failed" not in line:
            size = RE_SIZE.search(line)
            log.heap_failures.append(
                HeapFailure(pos + 1, session, line, int(size.group(1)) if size else None)
            )
            continue

        # assert / abort / ESP_ERROR_CHECK
        newlib = RE_ASSERT_NEWLIB.search(line)
        if newlib:
            log.asserts.append(
                AssertFailure(
                    line_no=pos + 1,
                    session=session,
                    raw=line,
                    expression=newlib.group(1),
                    file=newlib.group(2),
                    file_line=int(newlib.group(3)),
                    function=newlib.group(4),
                    style="newlib",
                )
            )
            continue
        esp_assert = RE_ASSERT_ESP.search(line)
        if esp_assert:
            detail = esp_assert.group(1).strip()
            expression = detail
            file_name = None
            file_line = None
            function = None
            parts = detail.split()
            for part in parts:
                if re.match(r"^[\w./\-]+\.(?:c|cc|cpp|h|hpp):\d+$", part):
                    file_name, _, number = part.rpartition(":")
                    file_line = int(number)
            paren = re.search(r"\(([^()]*)\)\s*$", detail)
            if paren:
                condition = paren.group(1).strip()
                if condition:
                    expression = condition
                if parts and parts[0] not in ("(",):
                    function = parts[0]
            log.asserts.append(
                AssertFailure(
                    line_no=pos + 1,
                    session=session,
                    raw=line,
                    expression=expression,
                    file=file_name,
                    file_line=file_line,
                    function=function,
                    style="esp",
                )
            )
            continue
        abort = RE_ABORT.search(line)
        if abort:
            log.aborts.append(Abort(pos + 1, session, int(abort.group(1), 16), abort.group(2)))
            continue
        esp_error = RE_ESP_ERROR.search(line)
        if esp_error:
            error = EspErrorCheck(
                line_no=pos + 1,
                session=session,
                code=int(esp_error.group(1), 16),
                name=esp_error.group(2),
                pc=int(esp_error.group(3), 16),
            )
            for scan in range(pos + 1, min(session_end, pos + 6)):
                follow = lines[scan]
                if error.file is None:
                    match_file = RE_ERR_FILE.match(follow.strip())
                    if match_file:
                        error.file = match_file.group(1)
                        error.file_line = int(match_file.group(2))
                        continue
                if error.func is None:
                    match_func = RE_ERR_FUNC.match(follow.strip())
                    if match_func:
                        error.func = match_func.group(1)
                        continue
                if error.expression is None:
                    match_expr = RE_ERR_EXPR.match(follow.strip())
                    if match_expr:
                        error.expression = match_expr.group(1).strip()
                        break
            log.esp_errors.append(error)
            continue

        # power
        if RE_BROWNOUT.search(line):
            log.brownouts.append(Event(pos + 1, line))
            continue

        # wifi
        reason_code: Optional[int] = None
        reason_name: Optional[str] = None
        arduino = RE_WIFI_REASON_ARDUINO.search(line)
        if arduino:
            reason_code = int(arduino.group(1))
            reason_name = arduino.group(2)
        else:
            named = RE_WIFI_REASON_NAMED.search(line)
            if named:
                reason_name = named.group(1)
            if RE_WIFI_DISCONNECT.search(line) or "reason" in line.lower():
                generic = RE_WIFI_REASON_GENERIC.search(line)
                if generic:
                    reason_code = int(generic.group(1))
        if RE_WIFI_DISCONNECT.search(line) or reason_code is not None:
            log.wifi_events.append(
                WifiEvent(pos + 1, session, "disconnect", reason_code, reason_name, line)
            )
            continue
        if RE_WIFI_ATTEMPT.search(line):
            log.wifi_events.append(WifiEvent(pos + 1, session, "attempt", None, None, line))
            continue

        # boot / flash problems
        header = RE_INVALID_HEADER.search(line)
        if header:
            log.boot_problems.append(
                BootProblem(pos + 1, session, "invalid_header", "0x" + header.group(1).lower())
            )
            continue
        flash_err = RE_FLASH_READ_ERR.search(line)
        if flash_err:
            log.boot_problems.append(BootProblem(pos + 1, session, "flash_read_error", flash_err.group(1)))
            continue
        if RE_WAITING_DOWNLOAD.search(line):
            log.boot_problems.append(BootProblem(pos + 1, session, "waiting_for_download"))
            continue

    _merge_wifi_events(log)

    # boot modes that never run the app
    for session in sessions:
        if session.boot_code == 0x03:
            log.boot_problems.append(
                BootProblem(session.start_line, session.index, "download_mode", session.boot_name or "")
            )
    return log


def parse_file(path: str) -> Log:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return parse_log(handle.read(), source=path)
