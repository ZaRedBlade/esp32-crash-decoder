"""Heap exhaustion and heap corruption.

"Out of memory" on an ESP32 is rarely about total free bytes: the interesting
number is the largest contiguous block. A TLS handshake needs a single big
block, so 9 KB free with a 2 KB largest block fails exactly like an empty heap.
"""

from typing import List, Optional

from ..model import Evidence, Finding
from ..parser import HeapFailure, Log
from ..references import HEAP_DEBUG, RAM_USAGE


def _largest_block_hint(log: Log) -> Optional[str]:
    """Read a "largest free block" number out of the log when the app printed one."""
    for line in log.lines:
        lowered = line.lower()
        if "largest" in lowered and "block" in lowered:
            return line.strip()
    return None


def _heap_finding(log: Log, failures: List[HeapFailure]) -> Finding:
    biggest = max((f.size or 0) for f in failures)
    summary = "%d allocation%s failed in this log" % (len(failures), "" if len(failures) == 1 else "s")
    if biggest:
        summary += "; the largest request was %d bytes" % biggest
    summary += "."

    largest_line = _largest_block_hint(log)
    explanation = (
        "The heap could not satisfy a request, so malloc/heap_caps_malloc returned NULL. On an ESP32 the "
        "total is only about 300 KB of DRAM, and the Wi-Fi stack, lwIP and mbedTLS take a large share of it. "
        "A TLS handshake in particular needs one big contiguous block (roughly 16-40 KB), which is why a "
        "board can report several KB free and still fail to connect."
    )
    if largest_line:
        explanation += (
            " The log even prints the split between total free memory and the largest block (%s): when the "
            "largest block is much smaller than the free total, the problem is fragmentation, not just size."
            % largest_line
        )

    steps = [
        "Print the numbers before the failing call: `heap_caps_get_free_size(MALLOC_CAP_8BIT)`, "
        "`heap_caps_get_largest_free_block(MALLOC_CAP_8BIT)` and `heap_caps_print_heap_info(MALLOC_CAP_DEFAULT)`.",
        "Free what you no longer need before the big allocation (close the previous TLS session, free the "
        "JSON document) and allocate the buffers once at startup instead of per request.",
        "Check for a leak: `CONFIG_HEAP_TRACING_STANDALONE` shows who is still holding memory, and "
        "`heap_caps_get_minimum_free_size` shows the low-water mark.",
        "Reduce the peak: smaller JSON/HTTP buffers, streaming instead of buffering the whole response, "
        "fewer simultaneous TLS sessions.",
        "If the board has PSRAM, put the big buffers there: `heap_caps_malloc(size, MALLOC_CAP_SPIRAM)`.",
        "Do not raise the main task stack for this: stack and heap are different pools, and the log is "
        "talking about the heap.",
    ]

    evidence: List[Evidence] = []
    for failure in failures[:6]:
        evidence.append(Evidence(failure.line_no, failure.text.rstrip()))
    if largest_line:
        for line_no, text in enumerate(log.lines, start=1):
            if text.strip() == largest_line:
                evidence.append(Evidence(line_no, largest_line))
                break

    evidence.sort(key=lambda item: item.line_no)
    return Finding(
        rule_id="heap.exhaustion",
        title="Out of memory: allocations are failing",
        severity="high",
        summary=summary,
        explanation=explanation,
        next_steps=steps,
        evidence=evidence[:8],
        references=[HEAP_DEBUG, RAM_USAGE],
        confidence="high",
        session=failures[0].session,
        detail={
            "failures": len(failures),
            "largest_request": biggest or None,
            "largest_block_line": largest_line,
        },
    )


def _corrupt_finding(log: Log, line_no: int, text: str) -> Finding:
    return Finding(
        rule_id="heap.corrupt",
        title="Heap corruption detected",
        severity="critical",
        summary="The heap checker found a corrupted block header.",
        explanation=(
            "The heap stores a small header in front of every allocation and checks it on free and on "
            "allocation. A bad header means something wrote outside its own block (a buffer overflow), "
            "freed the same pointer twice, or freed a pointer that malloc never returned."
        ),
        next_steps=[
            "Enable `CONFIG_HEAP_POISONING_COMPREHENSIVE`: it turns the corruption into a crash at the write "
            "that caused it, with a usable backtrace.",
            "Audit every `free()` for a pointer that was not returned by malloc, and every `memcpy`/`strcpy` "
            "whose length can exceed the destination.",
            "Check for a buffer written after it was freed, and for two tasks freeing the same pointer.",
            "Look for a write just past the end of an array of structs: the next block's header is exactly "
            "what it hits.",
        ],
        evidence=[Evidence(line_no, text.rstrip())],
        references=[HEAP_DEBUG],
        confidence="high",
        session=0,
        detail={"line": line_no},
    )


def detect_memory(log: Log) -> List[Finding]:
    findings: List[Finding] = []
    if log.heap_failures:
        findings.append(_heap_finding(log, log.heap_failures))
    for event in log.heap_corruptions:
        findings.append(_corrupt_finding(log, event.line_no, event.text))
    return findings
