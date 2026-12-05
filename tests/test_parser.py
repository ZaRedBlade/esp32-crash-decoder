"""Tests for the log parser.

The samples are hand-written logs in the exact formats ESP-IDF and the Arduino
core print. They are fixtures, not captures from real hardware, so the tests
assert on the structure the parser must recover: sessions, causes, addresses,
reason codes and line numbers.
"""

import os
import unittest

from esp32crash.parser import parse_file, parse_log

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, os.pardir, "esp32crash", "samples")


def load(name):
    return parse_file(os.path.join(SAMPLES, name))


class SessionTests(unittest.TestCase):
    def test_splits_on_reset_banners(self):
        log = load("03_brownout_bootloop.log")
        self.assertEqual(len(log.sessions), 4)
        self.assertEqual(log.sessions[0].reset_code, 0x1)
        self.assertEqual(log.sessions[1].reset_code, 0xF)
        self.assertEqual(log.sessions[1].reset_name, "RTCWDT_BROWN_OUT_RESET")
        self.assertEqual(log.sessions[0].boot_code, 0x13)
        self.assertEqual(log.sessions[0].boot_name, "SPI_FAST_FLASH_BOOT")

    def test_session_ranges_cover_the_log(self):
        log = load("01_loadprohibited_null_pointer.log")
        self.assertEqual(log.sessions[0].start_line, 1)
        self.assertEqual(log.sessions[-1].end_line, len(log.lines))
        for earlier, later in zip(log.sessions, log.sessions[1:]):
            self.assertLess(earlier.end_line, later.start_line)

    def test_log_without_banner_is_one_session(self):
        log = parse_log("I (100) app: hello\nGuru Meditation Error: Core  0 panic'ed (LoadProhibited).\n")
        self.assertEqual(len(log.sessions), 1)
        self.assertEqual(log.sessions[0].reset_code, None)
        self.assertEqual(len(log.panics), 1)

    def test_line_to_session_mapping(self):
        log = load("02_task_watchdog.log")
        panic_line = log.task_wdts[0].line_no
        self.assertEqual(log.session_at(panic_line).index, 0)
        self.assertEqual(log.session_at(len(log.lines)).index, 1)


class PanicTests(unittest.TestCase):
    def test_load_prohibited_fields(self):
        log = load("01_loadprohibited_null_pointer.log")
        self.assertEqual(len(log.panics), 2)
        panic = log.panics[0]
        self.assertEqual(panic.core, "0")
        self.assertEqual(panic.cause_raw, "LoadProhibited")
        self.assertEqual(panic.cause, "load_prohibited")
        self.assertEqual(panic.excvaddr, 0x0)
        self.assertEqual(panic.pc, 0x400D3A2E)
        self.assertEqual(
            panic.backtrace, [0x400D3A2E, 0x400D3C0E, 0x400D3F45, 0x400E1A2A]
        )
        self.assertFalse(panic.in_isr)

    def test_debug_exception_keeps_its_reason(self):
        log = load("04_stack_overflow.log")
        self.assertEqual(len(log.panics), 1)
        panic = log.panics[0]
        self.assertEqual(panic.cause, "debug_exception")
        self.assertIn("Stack canary watchpoint triggered (parse_task)", panic.debug_reason)

    def test_same_crash_has_the_same_signature(self):
        log = load("08_bootloop_store_prohibited.log")
        self.assertEqual(len(log.panics), 3)
        signatures = {p.signature for p in log.panics}
        self.assertEqual(len(signatures), 1)
        self.assertEqual(log.panics[0].excvaddr, 0x3F400A20)

    def test_riscv_cause_names_map_to_the_same_keys(self):
        log = parse_log(
            "Guru Meditation Error: Core  0 panic'ed (Load access fault). Exception was unhandled.\n"
        )
        self.assertEqual(log.panics[0].cause, "load_prohibited")

    def test_unknown_cause_is_marked_unknown(self):
        log = parse_log("Guru Meditation Error: Core  0 panic'ed (SomethingNew). Exception was unhandled.\n")
        self.assertEqual(log.panics[0].cause, "unknown")


class WatchdogTests(unittest.TestCase):
    def test_task_watchdog_tasks(self):
        log = load("02_task_watchdog.log")
        self.assertEqual(len(log.task_wdts), 1)
        wdt = log.task_wdts[0]
        self.assertEqual(wdt.starving, [("IDLE1", 1)])
        self.assertEqual(wdt.running, [(0, "IDLE0"), (1, "sensor_task")])
        self.assertTrue(any("Aborting." in line.text for line in wdt.lines))

    def test_abort_after_watchdog_is_recorded(self):
        log = load("02_task_watchdog.log")
        self.assertEqual(len(log.aborts), 1)
        self.assertEqual(log.aborts[0].pc, 0x4008A1F3)
        self.assertEqual(log.aborts[0].core, "1")


class StackTests(unittest.TestCase):
    def test_both_overflow_forms(self):
        log = load("04_stack_overflow.log")
        self.assertEqual(len(log.stack_overflows), 2)
        kinds = [event.kind for event in log.stack_overflows]
        self.assertEqual(kinds, ["message", "watchpoint"])
        self.assertEqual(log.stack_overflows[0].task, "parse_task")
        self.assertEqual(log.stack_overflows[1].task, "parse_task")


class MemoryTests(unittest.TestCase):
    def test_heap_failures_are_collected(self):
        log = load("07_heap_exhaustion.log")
        self.assertGreaterEqual(len(log.heap_failures), 3)
        sizes = [failure.size for failure in log.heap_failures if failure.size]
        self.assertIn(16720, sizes)
        self.assertIn(32768, sizes)

    def test_esp_error_check_fields(self):
        log = load("07_heap_exhaustion.log")
        self.assertEqual(len(log.esp_errors), 1)
        error = log.esp_errors[0]
        self.assertEqual(error.code, 0x101)
        self.assertEqual(error.name, "ESP_ERR_NO_MEM")
        self.assertEqual(error.file, "../main/http_client.c")
        self.assertEqual(error.file_line, 142)
        self.assertEqual(error.func, "http_get")
        self.assertEqual(error.expression, "buf = malloc(len)")


class AssertTests(unittest.TestCase):
    def test_both_assert_dialects(self):
        log = load("06_assert_and_esp_error_check.log")
        styles = [failure.style for failure in log.asserts]
        self.assertEqual(styles, ["esp", "newlib"])
        newlib = log.asserts[1]
        self.assertEqual(newlib.expression, "head != NULL")
        self.assertEqual(newlib.file_line, 201)
        self.assertEqual(newlib.function, "multi_heap_free")

    def test_esp_error_check_not_found(self):
        log = load("06_assert_and_esp_error_check.log")
        self.assertEqual(len(log.esp_errors), 1)
        self.assertEqual(log.esp_errors[0].name, "ESP_ERR_NOT_FOUND")
        self.assertEqual(log.esp_errors[0].file_line, 87)


class WifiTests(unittest.TestCase):
    def test_disconnects_are_merged_with_their_reason(self):
        log = load("05_wifi_disconnect_loop.log")
        disconnects = [e for e in log.wifi_events if e.kind == "disconnect"]
        attempts = [e for e in log.wifi_events if e.kind == "attempt"]
        self.assertGreaterEqual(len(disconnects), 5)
        self.assertGreaterEqual(len(attempts), 5)
        reasons = {e.reason_code for e in disconnects}
        self.assertEqual(reasons, {201})

    def test_reason_name_is_kept(self):
        log = load("05_wifi_disconnect_loop.log")
        disconnects = [e for e in log.wifi_events if e.kind == "disconnect"]
        self.assertTrue(all(e.reason_name == "NO_AP_FOUND" for e in disconnects))


class BootTests(unittest.TestCase):
    def test_download_mode_and_blank_flash(self):
        log = load("09_boot_flash_problems.log")
        kinds = [problem.kind for problem in log.boot_problems]
        self.assertIn("download_mode", kinds)
        self.assertIn("waiting_for_download", kinds)
        self.assertGreaterEqual(kinds.count("invalid_header"), 5)
        header = [p for p in log.boot_problems if p.kind == "invalid_header"][0]
        self.assertEqual(header.detail, "0xffffffff")


class FactTests(unittest.TestCase):
    def test_build_facts(self):
        log = load("01_loadprohibited_null_pointer.log")
        self.assertEqual(log.facts.chip, "ESP32-D0WD-V3")
        self.assertEqual(log.facts.chip_revision, "3")
        self.assertEqual(log.facts.idf_version, "v5.1.2")
        self.assertEqual(log.facts.elf_sha256, "4d2c9e1b0f3a7c88")
        self.assertEqual(log.facts.project_name, "sensor_node")
        self.assertEqual(log.facts.app_version, "1.4.0")


class RobustnessTests(unittest.TestCase):
    def test_empty_input(self):
        log = parse_log("")
        self.assertEqual(log.lines, [])
        self.assertEqual(log.panics, [])

    def test_garbage_input(self):
        log = parse_log("hello\n\x00\x01\x02\nrst:\nGuru Meditation Error:\n")
        self.assertEqual(log.panics, [])

    def test_crlf_and_ansi(self):
        log = parse_log(
            "\x1b[0;32mI (100) app: ok\x1b[0m\r\n"
            "Guru Meditation Error: Core  1 panic'ed (StoreProhibited). Exception was unhandled.\r\n"
        )
        self.assertEqual(len(log.panics), 1)
        self.assertEqual(log.panics[0].core, "1")
        self.assertNotIn("\x1b", log.lines[0])

    def test_binary_file_does_not_raise(self):
        log = parse_log("".join(chr(c) for c in range(0, 256)))
        self.assertIsNotNone(log)


if __name__ == "__main__":
    unittest.main()
