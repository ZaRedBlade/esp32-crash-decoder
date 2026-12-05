"""Stack overflow and stack smashing.

Two different checks report the same underlying problem: a task wrote past the
end of its stack. FreeRTOS can catch it with the end-of-stack watchpoint
("Stack canary watchpoint triggered") or with the stack check that prints
"A stack overflow in task X has been detected", and the compiler's stack
protector reports "Stack smashing protect failure" when a local array overflow
overwrites the canary.
"""

from typing import Dict, List

from ..model import Evidence, Finding
from ..parser import Log, StackOverflow
from ..references import FATAL_ERRORS, RAM_USAGE


def _finding(log: Log, overflow: StackOverflow) -> Finding:
    task = overflow.task or "a task"
    detail_text = (
        "the end-of-stack watchpoint fired"
        if overflow.kind == "watchpoint"
        else "the FreeRTOS stack check reported an overflow"
    )
    return Finding(
        rule_id="stack.overflow",
        title="Stack overflow in `%s`" % task,
        severity="critical",
        summary="Task `%s` ran out of stack: %s." % (task, detail_text),
        explanation=(
            "Every FreeRTOS task has a fixed stack, set when the task is created. Local variables, call "
            "frames, printf buffers and library calls all come out of it. When the task reaches the last "
            "bytes, the overflow check stops the chip. The usual causes are a stack that is too small for "
            "the work, a large local array, deep recursion, or a library call (JSON, TLS, printf with "
            "floats) that needs more than expected."
        ),
        next_steps=[
            "Double the stack first and see whether the crash moves: `xTaskCreate(task, \"%s\", 4096, ...)` "
            "-> 8192, or raise CONFIG_ESP_MAIN_TASK_STACK_SIZE for app_main. That confirms the diagnosis "
            "before you go looking for a subtler bug." % task,
            "Find the big consumer in that task: local arrays (`char buf[2048]`), `sprintf`/`printf` with "
            "`%%f`, cJSON documents, TLS handshakes. Move big buffers to `static` or the heap.",
            "Measure instead of guessing: print `uxTaskGetStackHighWaterMark(NULL)` after the heavy path and "
            "keep at least 1 KB of headroom.",
            "Check recursion and callbacks that re-enter the same function.",
            "Remember that an ISR runs on the stack of the task it interrupted, so a heavy ISR can overflow "
            "an innocent task's stack.",
            "Keep CONFIG_FREERTOS_CHECK_STACKOVERFLOW_CANARY enabled, and consider "
            "CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK for earlier detection.",
        ],
        evidence=[
            Evidence(event.line_no, event.text.rstrip())
            for event in overflow.block[:8]
            if event.text.strip()
        ],
        references=[FATAL_ERRORS, RAM_USAGE],
        confidence="high",
        session=overflow.session,
        detail={"task": overflow.task, "check": overflow.kind, "line": overflow.line_no},
    )


def _smash_finding(log: Log, line_no: int, text: str) -> Finding:
    return Finding(
        rule_id="stack.smashing",
        title="Stack smashing: a local buffer was written past its end",
        severity="critical",
        summary="The compiler's stack protector caught a write past the end of a local buffer.",
        explanation=(
            "The stack canary sits between local variables and the saved return address. Something wrote "
            "over it, which means a local array, a struct or a buffer on the stack was written past its "
            "size. The crash happens when the function returns, not where the overflow happened, so the "
            "backtrace points at the return path."
        ),
        next_steps=[
            "Look in the function on the top of the backtrace for writes into fixed-size locals: `strcpy`, "
            "`sprintf`, `memcpy`, loops with an index that can exceed the array.",
            "Replace `strcpy`/`sprintf` with `strlcpy`/`snprintf` and check every length against `sizeof`.",
            "Decode the backtrace against the exact build: `xtensa-esp32-elf-addr2line -pfiaC -e "
            "build/<project>.elf <addresses>`.",
        ],
        evidence=[Evidence(line_no, text.rstrip())],
        references=[FATAL_ERRORS],
        confidence="high",
        session=0,
        detail={"line": line_no},
    )


def detect_stack(log: Log) -> List[Finding]:
    findings: List[Finding] = []
    seen: Dict[str, int] = {}
    for overflow in log.stack_overflows:
        key = overflow.task or "?"
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > 1:
            continue  # one finding per task; repeats are noise
        finding = _finding(log, overflow)
        if seen[key] == 1 and len(log.stack_overflows) > 1:
            others = [o for o in log.stack_overflows if (o.task or "?") == key]
            if len(others) > 1:
                finding.summary += " It happens %d times in this log." % len(others)
        findings.append(finding)
    for event in log.stack_smashes:
        findings.append(_smash_finding(log, event.line_no, event.text))
    return findings
