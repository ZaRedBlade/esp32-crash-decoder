"""Explain Guru Meditation panics, one playbook per cause.

The panic handler prints a cause in parentheses and, for the memory faults,
the address that faulted (``EXCVADDR``). Those two facts are enough to say
what class of bug this is, which is why every playbook here starts from them
instead of from a generic checklist.
"""

from typing import Dict, List, Optional, Tuple

from ..model import Evidence, Finding
from ..parser import Log, Panic
from ..references import FATAL_ERRORS, HEAP_DEBUG, INTERRUPTS

#: causes that another detector owns, so this one stays quiet
HANDLED_ELSEWHERE = {"interrupt_wdt"}


def _hex(value: Optional[int]) -> Optional[str]:
    return None if value is None else "0x%08x" % value


def _addr2line_command(log: Log, panic: Panic) -> str:
    chip = (log.facts.chip or "").upper()
    tool = "riscv32-esp-elf-addr2line" if ("-C" in chip or "-H" in chip) else "xtensa-esp32-elf-addr2line"
    project = log.facts.project_name or "<project>"
    addresses = " ".join(_hex(address) for address in panic.backtrace[:8])
    if not addresses:
        addresses = _hex(panic.pc) or "<address>"
    return "%s -pfiaC -e build/%s.elf %s" % (tool, project, addresses)


def _excvaddr_note(panic: Panic, writing: bool) -> Tuple[str, List[str]]:
    """Explain what the faulting address says about the bug."""
    address = panic.excvaddr
    verb = "written to" if writing else "read"
    if address is None:
        return (
            "The log has no EXCVADDR line, so the faulting address is not in this capture. "
            "Enable the full panic output (do not set CONFIG_ESP_SYSTEM_PANIC_SILENT_REBOOT) and capture the whole block.",
            [],
        )
    if address == 0:
        return (
            "EXCVADDR is 0x00000000, so the pointer itself was NULL. Something returned NULL and the code "
            "used it without checking: a failed malloc, a lookup that found nothing, a struct field that was "
            "never set, or a pointer cleared by memset.",
            [],
        )
    if address < 0x1000:
        return (
            "EXCVADDR is 0x%08x, a tiny address: that is a NULL pointer plus a struct field offset. "
            "Code like `p->field` with `p == NULL` reads address `offsetof(field)`." % address,
            [
                "Check the struct pointer before the field access, not the field itself.",
            ],
        )
    if address >= 0xFFFFFF00:
        return (
            "EXCVADDR is 0x%08x, which looks like a pointer filled with ones: an uninitialised variable, "
            "or one that a buffer overrun overwrote." % address,
            [
                "Initialise the pointer where it is declared, and look at the buffer written just before it "
                "on the stack or in the struct.",
            ],
        )
    if 0x3F400000 <= address < 0x3F800000:
        return (
            "EXCVADDR is 0x%08x, inside the flash-mapped read-only region (0x3F4xxxxx). "
            "%s there means the pointer was aimed at constant data - a string literal or a const object - "
            "when the code wanted writable memory." % (address, "Writing" if writing else "Reading"),
            [
                "Look for a pointer to a string literal or const buffer being used as a destination "
                "(declare it `char buf[] = \"...\"` instead of `char *buf = \"...\"`).",
            ],
        )
    if 0x3FF00000 <= address < 0x40000000 or 0x40070000 <= address < 0x40100000:
        return (
            "EXCVADDR is 0x%08x, inside the ESP32's internal RAM. The address is mapped, so the pointer "
            "was probably valid once: this points at a use-after-free (the block was freed and reused) or a "
            "pointer overwritten by a buffer overrun, rather than a plain NULL." % address,
            [
                "Enable `CONFIG_HEAP_POISONING_COMPREHENSIVE` to turn use-after-free into a clean crash at "
                "the free site, and `CONFIG_HEAP_TRACING_STANDALONE` to see who allocated and freed the block.",
                "Check any buffer written near that pointer: an off-by-one in a loop or a strcpy into a "
                "fixed array is the usual culprit.",
            ],
        )
    if address >= 0x60000000:
        return (
            "EXCVADDR is 0x%08x, in the peripheral register range: a driver handle or a register base "
            "pointer was never initialised, or points at a peripheral that was never enabled." % address,
            [
                "Check that the driver was initialised and that its handle is the one being used "
                "(a zeroed handle struct is a common cause).",
            ],
        )
    return (
        "EXCVADDR is 0x%08x, which is not a normal RAM or flash address. Treat it as a corrupted pointer." % address,
        [],
    )


def _playbook(cause: str, panic: Panic, log: Log) -> Dict[str, object]:
    """Return the text for one cause. Unknown causes get an honest generic path."""
    command = _addr2line_command(log, panic)

    if cause == "load_prohibited":
        note, extra = _excvaddr_note(panic, writing=False)
        return {
            "title": "Read from an invalid address (Guru Meditation: LoadProhibited)",
            "what": "The CPU tried to read memory it is not allowed to read. Nothing handled the exception, "
                    "so the panic handler stopped the chip.",
            "why": "A pointer was dereferenced that was NULL, never initialised, already freed, or corrupted. "
                   + note,
            "steps": [
                "Decode the backtrace against the exact build that was flashed: `" + command + "`. "
                "The top frame is where the bad read happened; the frame under it is usually the caller "
                "that passed the bad pointer.",
                "Open that line and find the pointer being read. Add a check at the point of use and fix "
                "whatever left it unset (task start order, a failed init, a missing event-group wait).",
            ] + extra + [
                "Turn on core dumps (`CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH`) so the next crash can be opened "
                "in GDB with the full stack instead of guessed at.",
            ],
            "refs": [FATAL_ERRORS],
            "confidence": "high",
        }

    if cause == "store_prohibited":
        note, extra = _excvaddr_note(panic, writing=True)
        return {
            "title": "Write to an invalid address (Guru Meditation: StoreProhibited)",
            "what": "The CPU tried to write to memory it is not allowed to write, and the exception was "
                    "not handled.",
            "why": "Either a NULL pointer was written through, a write went past the end of a buffer, or the "
                   "pointer had been freed or corrupted. " + note,
            "steps": [
                "Decode the backtrace: `" + command + "`. The top frame is the store instruction; the "
                "frame below it is usually the buffer or pointer being written.",
                "Check every length in that function against the size of the destination: `memcpy`, "
                "`strcpy`, `sprintf`, array indexes and struct field writes are the usual suspects.",
            ] + extra + [
                "Enable `CONFIG_HEAP_POISONING_COMPREHENSIVE` and `CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK` "
                "while you hunt: they turn silent overruns into an immediate, located crash.",
            ],
            "refs": [FATAL_ERRORS, HEAP_DEBUG],
            "confidence": "high",
        }

    if cause == "instr_fetch_prohibited":
        return {
            "title": "Jump to an address that is not code (Guru Meditation: InstrFetchProhibited)",
            "what": "The program counter jumped somewhere that does not hold executable code, so the CPU "
                    "could not fetch an instruction.",
            "why": "A function pointer was corrupted, uninitialised, or called after the object behind it was "
                   "freed. A smashed return address from a stack overflow produces the same panic.",
            "steps": [
                "Decode the backtrace: `" + command + "`. The first frame is the bad address; the second "
                "frame is the code that called through the pointer - that is the line to read.",
                "Check every callback and handler you register (esp_timer, gpio_isr_handler_add, FreeRTOS "
                "task functions, C++ virtual calls) and make sure the object is still alive when it fires.",
                "Rule out a stack overflow: the overflow check usually catches it first, but a return "
                "address can be smashed without tripping the canary.",
            ],
            "refs": [FATAL_ERRORS],
            "confidence": "high",
        }

    if cause == "illegal_instruction":
        return {
            "title": "Illegal instruction (Guru Meditation: IllegalInstruction)",
            "what": "The CPU fetched bytes that are not a valid instruction for this chip.",
            "why": "Usually one of: firmware built for a different target, a half-written or corrupted flash "
                   "image, a jump into data, or a return address smashed by a stack overflow.",
            "steps": [
                "Confirm the build target matches the board: `idf.py set-target esp32` for a classic ESP32, "
                "`esp32s3` for an S3. A wrong target produces code this chip cannot run.",
                "Erase and reflash: `idf.py erase-flash` then `idf.py flash`. A partially written image "
                "gives exactly this panic.",
                "Decode the backtrace: `" + command + "` to see whether the jump came from your code or "
                "from a library.",
                "If the crash is inside a task, check its stack for overflow before blaming the image.",
            ],
            "refs": [FATAL_ERRORS],
            "confidence": "medium",
        }

    if cause == "divide_by_zero":
        return {
            "title": "Integer division by zero (Guru Meditation: IntegerDivideByZero)",
            "what": "The code divided or took a modulo by zero.",
            "why": "The divisor came from a sensor reading, a config value or a computed count that turned "
                   "out to be zero.",
            "steps": [
                "Decode the backtrace to find the division: `" + command + "`.",
                "Guard the divisor (`if (d != 0)`) and decide what the code should return when it is zero "
                "instead of letting it crash.",
                "Check where the divisor comes from: a failed sensor read, an empty list, or a config "
                "field that defaults to 0.",
            ],
            "refs": [FATAL_ERRORS],
            "confidence": "high",
        }

    if cause == "alignment":
        return {
            "title": "Unaligned memory access (Guru Meditation: LoadStoreAlignment)",
            "what": "The CPU was asked to read or write a multi-byte value at an address that is not aligned "
                    "for that width.",
            "why": "Casting a byte pointer to a wider type (`*(uint32_t *)buf`) where buf is not 4-byte "
                   "aligned, a packed struct, or a DMA buffer with the wrong alignment.",
            "steps": [
                "Decode the backtrace: `" + command + "` and look for a cast from `uint8_t *` to a wider "
                "pointer type.",
                "Copy through `memcpy` instead of casting: the compiler emits safe unaligned loads for it.",
                "Align buffers that hardware reads or writes: `__attribute__((aligned(4)))`, or allocate "
                "with `heap_caps_aligned_alloc`.",
                "Check any `__attribute__((packed))` struct that is accessed through a pointer.",
            ],
            "refs": [FATAL_ERRORS],
            "confidence": "high",
        }

    if cause == "cache_disabled":
        return {
            "title": "Code ran from flash while the cache was disabled",
            "what": "The CPU tried to execute or read flash-mapped code or data while the flash cache was "
                    "off, which is not possible on the ESP32.",
            "why": "This is the classic ISR mistake: an interrupt handler (or a critical section) runs while "
                   "the cache is disabled, and it calls something that lives in flash - printf, a String, "
                   "malloc, a JSON library, most of the Wi-Fi stack. It also happens when code runs during a "
                   "flash write/erase.",
            "steps": [
                "Mark the handler `IRAM_ATTR` and keep it to a few register reads; hand the work to a task "
                "through a queue or a notification.",
                "Never call printf, malloc, String, JSON, or Wi-Fi APIs from an ISR or from inside a critical "
                "section.",
                "If you allocate the interrupt yourself, pass `ESP_INTR_FLAG_IRAM` and make sure everything "
                "the handler touches is in IRAM/DRAM.",
                "Do not run code from flash while erasing or writing flash; use the `spi_flash` APIs and keep "
                "the critical section short.",
                "Decode the backtrace to find the flash-resident function that was called: `" + command + "`.",
            ],
            "refs": [FATAL_ERRORS, INTERRUPTS],
            "confidence": "high",
        }

    if cause == "interrupt_wdt":
        return {
            "title": "Interrupt watchdog timeout",
            "what": "Interrupts were disabled for longer than the interrupt watchdog allows, so it reset the "
                    "chip.",
            "why": "An ISR or a critical section ran too long, something looped with interrupts off, or a "
                   "flash operation blocked with the cache disabled.",
            "steps": [
                "Shorten the ISR: read the hardware, clear the interrupt, notify a task, return.",
                "Look for `portENTER_CRITICAL` / `taskENTER_CRITICAL` blocks that do real work, and for "
                "loops that wait on hardware with interrupts disabled.",
                "Do not write flash from a critical section or an ISR.",
            ],
            "refs": [FATAL_ERRORS],
            "confidence": "high",
        }

    if cause == "double_exception":
        return {
            "title": "Double exception (the panic handler itself faulted)",
            "what": "A second exception happened while the chip was already handling the first one.",
            "why": "Almost always a corrupted stack: the panic handler could not run because the stack "
                   "pointer itself was destroyed by an overflow or a wild write.",
            "steps": [
                "Treat this as a stack overflow or a heap corruption first: check the task's stack size and "
                "any buffer written just before the crash.",
                "Enable core dumps so the raw stack can be inspected in GDB.",
                "Look at the last normal log lines before the panic for the operation that started it.",
            ],
            "refs": [FATAL_ERRORS],
            "confidence": "medium",
        }

    if cause == "breakpoint":
        return {
            "title": "Breakpoint exception",
            "what": "The CPU hit a breakpoint instruction.",
            "why": "On RISC-V chips this is what `assert()` and some abort paths raise; it can also be a "
                   "leftover breakpoint or a debugger interaction.",
            "steps": [
                "Decode the backtrace to find the assert or the breakpoint: `" + command + "`.",
                "If it is an assert, fix the condition instead of removing the assert.",
            ],
            "refs": [FATAL_ERRORS],
            "confidence": "medium",
        }

    return {
        "title": "Guru Meditation panic (%s)" % panic.cause_raw,
        "what": "The panic handler stopped the chip after an exception this tool does not have a specific "
                "playbook for.",
        "why": "The cause string `%s` is not one this tool recognises, so it will not pretend to know which "
               "bug it is." % panic.cause_raw,
        "steps": [
            "Decode the backtrace: `" + command + "`.",
            "Look up the cause in the Fatal Errors guide (linked below); it lists every cause the panic "
            "handler can print.",
            "Check EXCVADDR, the core and whether the core was in an ISR: those narrow it down even when the "
            "cause name is unfamiliar.",
        ],
        "refs": [FATAL_ERRORS],
        "confidence": "low",
    }


def _evidence(panic: Panic) -> List[Evidence]:
    wanted: List[Evidence] = []
    seen = set()
    for event in panic.block:
        text = event.text
        keep = (
            event.line_no == panic.line_no
            or "EXCVADDR" in text
            or text.strip().startswith("PC ")
            or "was running in ISR context" in text
            or "Debug exception reason" in text
            or event in panic.backtrace_lines
        )
        if keep and event.line_no not in seen:
            seen.add(event.line_no)
            wanted.append(Evidence(event.line_no, text.rstrip()))
    wanted.sort(key=lambda item: item.line_no)
    return wanted[:10]


def detect_panics(log: Log) -> List[Finding]:
    """One finding per distinct crash, with repeats folded in."""
    findings: List[Finding] = []
    groups: Dict[Tuple[str, Optional[int]], List[Panic]] = {}
    for panic in log.panics:
        if panic.cause in HANDLED_ELSEWHERE:
            continue
        if panic.debug_reason and "Stack canary watchpoint triggered" in panic.debug_reason:
            # the stack detector owns this one and has more to say about it
            continue
        groups.setdefault(panic.signature, []).append(panic)

    for (cause, _pc), panics in groups.items():
        first = panics[0]
        playbook = _playbook(cause, first, log)
        occurrences = len(panics)
        summary = "Core %s panicked with %s at PC %s." % (
            first.core,
            first.cause_raw,
            _hex(first.pc) or "an address the log does not print",
        )
        if occurrences > 1:
            summary += " The same crash appears %d times in this log (first at line %d)." % (
                occurrences,
                first.line_no,
            )
        explanation = str(playbook["why"])
        if first.in_isr:
            explanation += (
                " The log also says the core was running in an ISR context, so this happened inside an "
                "interrupt handler: check what the handler touches and whether it belongs in a task instead."
            )
        finding = Finding(
            rule_id="panic.%s" % cause,
            title=str(playbook["title"]),
            severity="critical",
            summary=summary,
            explanation=explanation,
            next_steps=[str(step) for step in playbook["steps"]],
            evidence=_evidence(first),
            references=[str(ref) for ref in playbook["refs"]],
            confidence=str(playbook["confidence"]),
            session=first.session,
            detail={
                "cause": first.cause_raw,
                "core": first.core,
                "pc": _hex(first.pc),
                "excvaddr": _hex(first.excvaddr),
                "in_isr": first.in_isr,
                "occurrences": occurrences,
                "first_line": first.line_no,
                "addr2line": _addr2line_command(log, first),
            },
        )
        findings.append(finding)
    return findings
