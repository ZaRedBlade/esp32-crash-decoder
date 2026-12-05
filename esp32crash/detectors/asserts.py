"""Assertions, abort() and ESP_ERROR_CHECK failures.

These are the crashes where the firmware stopped on purpose. The interesting
part is not that it aborted - it is which condition was false, or which error
code the API returned.
"""

from typing import Dict, List, Optional, Tuple

from ..model import Evidence, Finding
from ..parser import Abort, AssertFailure, EspErrorCheck, Log
from ..references import ESP_ERR, FATAL_ERRORS, HEAP_DEBUG

#: the common esp_err_t values, so the report can translate the name
ESP_ERR_MEANINGS: Dict[int, Tuple[str, str]] = {
    0x101: ("ESP_ERR_NO_MEM", "an allocation failed: the heap is full or too fragmented"),
    0x102: ("ESP_ERR_INVALID_ARG", "a function was called with an argument it rejects (a NULL handle, a "
                                   "value out of range)"),
    0x103: ("ESP_ERR_INVALID_STATE", "the call is not valid in the driver's current state (not initialised, "
                                     "or already started)"),
    0x104: ("ESP_ERR_INVALID_SIZE", "a size or length argument is out of range"),
    0x105: ("ESP_ERR_NOT_FOUND", "the requested item does not exist (a missing NVS key, an unknown ID)"),
    0x106: ("ESP_ERR_NOT_SUPPORTED", "the operation is not supported by this chip or this configuration"),
    0x107: ("ESP_ERR_TIMEOUT", "the operation timed out waiting for hardware or a peer"),
    0x108: ("ESP_ERR_INVALID_RESPONSE", "the peer sent a response the protocol does not accept"),
    0x109: ("ESP_ERR_INVALID_CRC", "a checksum did not match: corrupted data or a bad image"),
    0x10A: ("ESP_ERR_INVALID_VERSION", "a version field does not match what this build expects"),
    0x10B: ("ESP_ERR_INVALID_MAC", "a MAC address is invalid"),
}


def _assert_finding(log: Log, failure: AssertFailure) -> Finding:
    where = ""
    if failure.file:
        where = " at `%s`" % failure.file
        if failure.file_line is not None:
            where += ":%d" % failure.file_line
    if failure.function:
        where += " in `%s`" % failure.function
    expression = failure.expression or "the condition in the log"
    summary = "The firmware hit an assertion%s and aborted." % where

    heap_related = any(
        token in (failure.file or "") + " " + expression for token in ("multi_heap", "heap_caps", "head != NULL")
    )
    explanation = (
        "An assertion is a condition the code says must always be true. It was false, so the code stopped "
        "instead of continuing in an unknown state. Either the function was called with invalid input, or "
        "the assumption it makes about its own state no longer holds."
    )
    steps = [
        "Read the condition (`%s`) and work out what made it false on this run." % expression,
        "Look at the arguments passed into that function: a NULL handle, an uninitialised struct or a zero "
        "length is the usual trigger.",
        "Decode the backtrace to see the caller: `xtensa-esp32-elf-addr2line -pfiaC -e build/<project>.elf "
        "<addresses>`.",
        "Keep assertions while developing, but replace them with real error handling where bad input is "
        "possible in production.",
    ]
    if heap_related:
        explanation += (
            " The assertion is inside the heap allocator, so the likely cause is heap corruption rather "
            "than a bad argument: something wrote past the end of an allocation, or freed a pointer twice."
        )
        steps.insert(
            0,
            "Treat this as heap corruption: enable `CONFIG_HEAP_POISONING_COMPREHENSIVE` so the next bad "
            "write crashes where it happens instead of at the next free.",
        )
    elif "queue" in expression.lower() or "xQueue" in (failure.function or "") or "semaphore" in expression.lower():
        steps.insert(
            0,
            "This is a FreeRTOS object check: make sure the queue/semaphore handle was created before this "
            "task started, was not deleted, and is not being used from an ISR with the wrong API.",
        )

    return Finding(
        rule_id="assert.failed",
        title="Assertion failed: %s" % expression,
        severity="critical",
        summary=summary,
        explanation=explanation,
        next_steps=steps,
        evidence=[Evidence(failure.line_no, failure.raw.rstrip())],
        references=[FATAL_ERRORS, HEAP_DEBUG] if heap_related else [FATAL_ERRORS],
        confidence="high",
        session=failure.session,
        detail={
            "expression": failure.expression,
            "file": failure.file,
            "file_line": failure.file_line,
            "function": failure.function,
            "style": failure.style,
            "line": failure.line_no,
        },
    )


def _esp_error_finding(log: Log, error: EspErrorCheck) -> Finding:
    known = ESP_ERR_MEANINGS.get(error.code or 0)
    name = error.name or (known[0] if known else "esp_err_t 0x%x" % (error.code or 0))
    meaning = known[1] if known else "an error code this tool does not have a description for"
    where = ""
    if error.file:
        where = " at `%s`" % error.file
        if error.file_line is not None:
            where += ":%d" % error.file_line
    summary = "`ESP_ERROR_CHECK` aborted the chip because `%s` returned %s." % (
        error.expression or "an API call",
        name,
    )
    explanation = (
        "ESP_ERROR_CHECK calls abort() whenever the wrapped call returns anything other than ESP_OK. "
        "The error name tells you what went wrong: %s. This macro is a development aid - it turns a "
        "recoverable error into a crash so you notice it." % meaning
    )
    steps = [
        "Find the call%s and look at what it returned." % where,
        "Fix the cause named by the error code before deciding whether to keep the check.",
        "In production, handle the error instead of aborting: log it, retry with a backoff, or fall back to "
        "a safe state. Keep ESP_ERROR_CHECK only where continuing would be worse than stopping.",
    ]
    if (error.code or 0) == 0x101:
        steps.append(
            "For ESP_ERR_NO_MEM, look at the largest free block, not the free total: a TLS handshake needs "
            "one large contiguous allocation."
        )
    if (error.code or 0) == 0x103:
        steps.append(
            "For ESP_ERR_INVALID_STATE, check the order of init calls: most drivers must be initialised "
            "before use and must not be started twice."
        )
    return Finding(
        rule_id="esp_error_check.failed",
        title="ESP_ERROR_CHECK failed: %s" % name,
        severity="critical",
        summary=summary,
        explanation=explanation,
        next_steps=steps,
        evidence=[Evidence(error.line_no, log.line(error.line_no).rstrip())],
        references=[ESP_ERR],
        confidence="high",
        session=error.session,
        detail={
            "code": "0x%x" % (error.code or 0),
            "name": name,
            "meaning": meaning,
            "file": error.file,
            "file_line": error.file_line,
            "function": error.func,
            "expression": error.expression,
        },
    )


def _explained(log: Log, abort: Abort) -> bool:
    """An abort() that is just the tail of a crash we already reported."""
    for panic in log.panics:
        if any(event.line_no == abort.line_no for event in panic.block):
            return True
    for failure in log.asserts:
        if failure.session == abort.session and abs(failure.line_no - abort.line_no) <= 20:
            return True
    for error in log.esp_errors:
        if error.session == abort.session and abs(error.line_no - abort.line_no) <= 20:
            return True
    for wdt in log.task_wdts:
        if wdt.session == abort.session and abs(wdt.line_no - abort.line_no) <= 20:
            return True
    return False


def _abort_finding(log: Log, abort: Abort) -> Finding:
    pc = "0x%08x" % abort.pc if abort.pc is not None else "an address the log does not print"
    return Finding(
        rule_id="abort.called",
        title="abort() was called",
        severity="critical",
        summary="Something called abort() on core %s at PC %s." % (abort.core, pc),
        explanation=(
            "abort() stops the chip immediately. It is called by failed assertions, by ESP_ERROR_CHECK, by "
            "an uncaught C++ exception, or by your own code. When none of those appear in the log, the "
            "caller is the thing to find."
        ),
        next_steps=[
            "Decode the address against the exact build: `xtensa-esp32-elf-addr2line -pfiaC -e "
            "build/<project>.elf %s`." % pc,
            "Look just above the abort for an assertion or an ESP_ERROR_CHECK message; if there is none, "
            "search the code for explicit abort() calls and for C++ exceptions that are never caught.",
        ],
        evidence=[Evidence(abort.line_no, log.line(abort.line_no).rstrip())],
        references=[FATAL_ERRORS],
        confidence="medium",
        session=abort.session,
        detail={"pc": pc, "core": abort.core, "line": abort.line_no},
    )


def detect_asserts(log: Log) -> List[Finding]:
    findings: List[Finding] = []
    for failure in log.asserts:
        findings.append(_assert_finding(log, failure))
    for error in log.esp_errors:
        findings.append(_esp_error_finding(log, error))
    for abort in log.aborts:
        if _explained(log, abort):
            continue
        findings.append(_abort_finding(log, abort))
    return findings
