"""Task and interrupt watchdog timeouts.

The task watchdog is the ESP32's way of saying "a task kept the CPU and never
came back". The log names the tasks that missed their deadline and the task
that was running on each core at that moment, which is enough to point at the
function that needs a yield.
"""

from typing import List, Optional

from ..model import Evidence, Finding
from ..parser import Log, Panic, TaskWdt
from ..references import FATAL_ERRORS, WATCHDOGS


def _suspect(wdt: TaskWdt) -> Optional[str]:
    """The task most likely to be hogging the CPU."""
    if wdt.starving and wdt.running:
        starved_cpus = {cpu for _task, cpu in wdt.starving}
        for cpu, task in wdt.running:
            if cpu in starved_cpus and not task.upper().startswith("IDLE"):
                return task
    for _task, _cpu in wdt.starving:
        if not _task.upper().startswith("IDLE"):
            return _task
    return wdt.running[0][1] if wdt.running else None


def _task_wdt_finding(log: Log, wdt: TaskWdt) -> Finding:
    suspect = _suspect(wdt)
    starved = ", ".join("%s (CPU %d)" % (task, cpu) for task, cpu in wdt.starving) or "no task named"
    running = ", ".join("CPU %d: %s" % (cpu, task) for cpu, task in wdt.running) or "not printed"
    title = "Task watchdog timeout"
    if suspect:
        title += ": `%s` never yielded" % suspect
    summary = (
        "The task watchdog fired because %s did not reset it in time. Tasks that were starved: %s. "
        "Tasks running at that moment: %s." % (suspect or "a task", starved, running)
    )
    explanation = (
        "The task watchdog expects the idle tasks - and any task you subscribe with esp_task_wdt_add - to "
        "run at least once every CONFIG_ESP_TASK_WDT_TIMEOUT_S seconds (5 s by default). A task that never "
        "blocks, yields or sleeps starves the idle task on its core, the deadline passes, and with "
        "CONFIG_ESP_TASK_WDT_PANIC the chip aborts. The task named as running on that CPU is the one that "
        "has to change."
    )
    steps = [
        "Open `%s` and find the loop that does not block: a `while (1)` with no `vTaskDelay`, a busy-wait "
        "on a flag, or `xQueueReceive(..., 0)` spinning." % (suspect or "the task named above"),
        "Add a delay inside the loop (`vTaskDelay(pdMS_TO_TICKS(10))`) or, better, block on the queue or "
        "event that actually drives the work so the task sleeps until there is something to do.",
        "Look for a call that blocks forever: `WiFi.begin()`/`esp_wifi_connect()` inside a retry loop, a "
        "mutex held by a task that already died, an I2C/SPI driver polling a bus that is stuck.",
        "If the task really must compute for seconds, split the work and yield between chunks, or pin it to "
        "the core that is not running the idle task you starved.",
        "Only after that, if the work is legitimately longer than the timeout, subscribe the task "
        "explicitly with `esp_task_wdt_add` and call `esp_task_wdt_reset()` inside the loop, or raise "
        "CONFIG_ESP_TASK_WDT_TIMEOUT_S. Raising the timeout hides the bug; it does not fix it.",
    ]
    evidence = [Evidence(line.line_no, line.text.rstrip()) for line in wdt.lines]
    return Finding(
        rule_id="watchdog.task",
        title=title,
        severity="critical",
        summary=summary,
        explanation=explanation,
        next_steps=steps,
        evidence=evidence[:10],
        references=[WATCHDOGS],
        confidence="high",
        session=wdt.session,
        detail={
            "starving": ["%s (CPU %d)" % (task, cpu) for task, cpu in wdt.starving],
            "running": ["CPU %d: %s" % (cpu, task) for cpu, task in wdt.running],
            "suspect": suspect,
            "line": wdt.line_no,
        },
    )


def _interrupt_wdt_finding(log: Log, panic: Panic) -> Finding:
    return Finding(
        rule_id="watchdog.interrupt",
        title="Interrupt watchdog timeout: interrupts were disabled too long",
        severity="critical",
        summary="The interrupt watchdog fired on core %s: interrupts stayed disabled past the limit." % panic.core,
        explanation=(
            "The interrupt watchdog runs off a timer that must be serviced by interrupts. If an ISR, a "
            "critical section or a loop with interrupts disabled runs longer than CONFIG_ESP_INT_WDT_TIMEOUT_MS "
            "(300 ms by default), it resets the chip. This is a different bug from a task watchdog timeout: "
            "here the CPU was not merely busy, it was unreachable."
        ),
        next_steps=[
            "Shorten the ISR: read the hardware register, clear the interrupt, notify a task, return. Do the "
            "work in the task.",
            "Find `portENTER_CRITICAL` / `taskENTER_CRITICAL` blocks and move everything that is not a "
            "few instructions out of them.",
            "Do not erase or write flash with interrupts disabled, and do not poll hardware in a loop with "
            "the scheduler suspended.",
            "Decode the backtrace to see which function was running: `xtensa-esp32-elf-addr2line -pfiaC -e "
            "build/<project>.elf <addresses>`.",
        ],
        evidence=[
            Evidence(event.line_no, event.text.rstrip())
            for event in panic.block
            if event.line_no == panic.line_no or event in panic.backtrace_lines
        ][:6],
        references=[FATAL_ERRORS, WATCHDOGS],
        confidence="high",
        session=panic.session,
        detail={"core": panic.core, "pc": None if panic.pc is None else "0x%08x" % panic.pc},
    )


def detect_watchdogs(log: Log) -> List[Finding]:
    findings: List[Finding] = [_task_wdt_finding(log, wdt) for wdt in log.task_wdts]
    for panic in log.panics:
        if panic.cause == "interrupt_wdt":
            findings.append(_interrupt_wdt_finding(log, panic))
    return findings
