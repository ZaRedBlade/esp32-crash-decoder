# Changelog

All notable changes to this project are listed here. One entry per released
version.

## 0.1.0 - 2026-12-05

First version.

- Parse ESP32 serial logs into boot sessions, panic blocks, task and interrupt
  watchdog events, stack overflow reports, assertions, `abort()`,
  `ESP_ERROR_CHECK` failures, heap failures, heap corruption, Wi-Fi disconnects
  and boot/flash problems. Every fact keeps its line number.
- Diagnose ten failure classes with a concrete playbook: Guru Meditation panics
  (Xtensa and RISC-V cause names), stack overflow and smashing, task watchdog,
  interrupt watchdog, brownout, assertions, `ESP_ERROR_CHECK`, heap exhaustion
  and corruption, Wi-Fi disconnect loops, boot problems and boot loops.
- Interpret `EXCVADDR` for the memory faults: NULL, NULL plus field offset,
  freed DRAM block, flash/const data, peripheral range.
- Generate the `addr2line` command with the addresses from the log, using the
  Xtensa or RISC-V toolchain based on the chip named in the log.
- Correlate resets across boots and report a boot loop when the same crash
  repeats.
- Command line: `diagnose` (text or `--json`, stdin supported, `--fail-on` for
  CI), `web` (local page, no external assets), `samples`.
- Ten sample logs and 58 tests.
