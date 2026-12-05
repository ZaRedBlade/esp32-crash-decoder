# ESP32 Crash Decoder

Reads an ESP32 serial log and explains, in plain English, what crashed, which
lines prove it, and what to change.

It runs offline. Python 3.8+, standard library only: no API key, no account, no
network, nothing to install. Paste a log into a terminal or into a local web
page and get a diagnosis with the log lines quoted back at you.

```
$ python3 -m esp32crash esp32crash/samples/01_loadprohibited_null_pointer.log
ESP32 Crash Decoder 0.1.0
Log: esp32crash/samples/01_loadprohibited_null_pointer.log - 86 lines, 2 boots
ESP32-D0WD-V3 (rev 3)  ESP-IDF v5.1.2  sensor_node 1.4.0
Boot 1 (line 1): rst:0x1 POWERON_RESET - power-on reset: the chip was powered up (or EN was released).
Boot 2 (line 60): rst:0x3 SW_RESET - software reset of the digital core.

Findings: 1 critical, 1 info

1) [CRITICAL] Read from an invalid address (Guru Meditation: LoadProhibited)
   Core 0 panicked with LoadProhibited at PC 0x400d3a2e. The same crash appears 2 times in this log (first at line 45).
   Why: A pointer was dereferenced that was NULL, never initialised, already freed, or corrupted.
   EXCVADDR is 0x00000000, so the pointer itself was NULL. Something returned NULL and the code used it
   without checking: a failed malloc, a lookup that found nothing, a struct field that was never set, or a
   pointer cleared by memset.
   Evidence:
     L45    Guru Meditation Error: Core  0 panic'ed (LoadProhibited). Exception was unhandled.
     L53    EXCVADDR: 0x00000000  LBEG    : 0x400014fd  LEND    : 0x4000150d  LCOUNT  : 0xffffffff
     L55    Backtrace: 0x400d3a2e:0x3ffb1f60 0x400d3c0e:0x3ffb1f80 0x400d3f45:0x3ffb1fb0 0x400e1a2a:0x3ffb1fd0
   What to do:
     1. Decode the backtrace against the exact build that was flashed:
        `xtensa-esp32-elf-addr2line -pfiaC -e build/sensor_node.elf 0x400d3a2e 0x400d3c0e 0x400d3f45 0x400e1a2a`
     2. Open that line and find the pointer being read. Add a check at the point of use and fix whatever left
        it unset (task start order, a failed init, a missing event-group wait).
```

## Quick start

Nothing to install:

```bash
python3 -m esp32crash path/to/log.txt          # explain one log
python3 -m esp32crash - < log.txt              # read from stdin
python3 -m esp32crash path/to/log.txt --json   # machine-readable report
python3 -m esp32crash web --open               # local page: paste or open a file
python3 -m esp32crash samples                  # list the bundled example logs
```

Optional, if you want the `esp32-crash-decoder` command on your PATH:

```bash
pip install .
esp32-crash-decoder path/to/log.txt
```

Exit codes: `0` no finding at the chosen level, `1` a finding at or above
`--fail-on` (default `high`), `2` the log could not be read. That makes it
usable in CI: `esp32-crash-decoder crash.log --fail-on critical`.

## What it handles

Ten failure classes, each with its own playbook. The count is deliberately
small: every entry here is something the tool can point at in a log and explain
from evidence.

| Failure | What the tool uses |
| --- | --- |
| Guru Meditation panics: LoadProhibited, StoreProhibited, InstrFetchProhibited, IllegalInstruction, IntegerDivideByZero, alignment, cache-disabled, double exception, plus the RISC-V names (load/store access fault, illegal instruction, misaligned) | The cause, `PC`, `EXCVADDR`, the backtrace and whether the core was in an ISR. The faulting address is interpreted (NULL, NULL+offset, freed DRAM block, flash/const data, peripheral range) |
| Stack overflow and stack smashing | `A stack overflow in task X has been detected`, `Stack canary watchpoint triggered (X)`, `Stack smashing protect failure` |
| Task watchdog timeout | The starving tasks and the task running on each core when the deadline passed |
| Interrupt watchdog timeout | The panic cause, with the interrupts-disabled playbook |
| Brownout resets | `Brownout detector was triggered` and `rst:0xf (RTCWDT_BROWN_OUT_RESET)`, correlated with the Wi-Fi start that caused the current spike |
| Assertions and `abort()` | Both dialects: `assert failed: ...` and `assertion "x" failed: file ..., line ..., function: ...` |
| `ESP_ERROR_CHECK` failures | The `esp_err_t` name plus a meaning for the common codes |
| Heap exhaustion and heap corruption | Every failed allocation, the requested size, and any printed "largest free block" line, to separate "full" from "fragmented"; `CORRUPT HEAP:` headers |
| Wi-Fi disconnect loops | The reason code (`wifi_err_reason_t`), translated into a cause and a fix, counted across attempts |
| Boot problems and boot loops | `rst:0x..` reset reasons, download mode (`boot:0x3`), `invalid header`, `flash read err`, and a boot loop when the same crash repeats on every boot |

Every finding carries the log lines it came from, with line numbers, so you can
check the reasoning instead of trusting it.

## Three worked examples

### 1. A null pointer dereference

`esp32crash/samples/01_loadprohibited_null_pointer.log` is a sensor node that
crashes two seconds after boot, twice.

```bash
python3 -m esp32crash esp32crash/samples/01_loadprohibited_null_pointer.log
```

What the tool says: `LoadProhibited` with `EXCVADDR: 0x00000000` is a NULL
pointer read, not a corrupted pointer. It tells you to decode
`0x400d3a2e 0x400d3c0e 0x400d3f45 0x400e1a2a` with `addr2line` against
`build/sensor_node.elf`, then fix the pointer at the top frame. It also points
out that the same crash repeats, so it is deterministic.

### 2. A task that never yields

`esp32crash/samples/02_task_watchdog.log` is a greenhouse controller whose
`sensor_task` runs for 15 seconds without yielding.

```bash
python3 -m esp32crash esp32crash/samples/02_task_watchdog.log
```

The report names `sensor_task` as the suspect (it was running on CPU 1 while
`IDLE1` starved), explains that the watchdog expects a yield every 5 seconds,
and gives the concrete fix: block on the queue that drives the work, or add
`vTaskDelay(pdMS_TO_TICKS(10))` in the loop. It also warns that raising the
timeout hides the bug.

### 3. A brownout boot loop

`esp32crash/samples/03_brownout_bootloop.log` is a camera node that resets
three times, each reset right after `wifi:state: init -> auth`.

```bash
python3 -m esp32crash esp32crash/samples/03_brownout_bootloop.log
```

The tool says this is electrical, not firmware: the radio's transmit burst
sags the rail. It gives the checks in order (supply and cable, measure 3V3
under load, add bulk capacitance, keep motors off the 3V3 pin, check the
regulator on battery) and a way to prove it (lower `esp_wifi_set_max_tx_power`
and see whether the resets stop).

More samples: a stack overflow, a Wi-Fi `NO_AP_FOUND` loop, an assertion plus a
failed `ESP_ERROR_CHECK`, heap exhaustion, a `StoreProhibited` boot loop, a
blank-flash board, and a clean boot for contrast. `python3 -m esp32crash
samples` lists them all.

## The local web page

```bash
python3 -m esp32crash web --open
```

It serves one page on `127.0.0.1:8321` with a paste box, a file picker and the
bundled samples. The page has no external assets and the server binds to
localhost, so the log stays on the machine. `--host` and `--port` change that
if you know what you are doing.

## What it does not do

Being straight about the limits is part of the tool:

- **It cannot turn addresses into function names by itself.** `addr2line` needs
  the `.elf` from the exact build. The report gives you the command with the
  addresses from your log filled in; it does not guess the file.
- **It does not read core dumps.** `CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH` output
  needs GDB; the tool will tell you to enable it, not parse it.
- **Unknown panic causes are reported as unknown**, with a low confidence and
  the generic path, rather than mapped onto the nearest cause it knows.
- **The Wi-Fi table follows `wifi_err_reason_t`.** A code that is not in it is
  printed with its number and marked unknown.
- **It covers the ESP32 family's shared failure modes, not every chip.** Chip
  specific peripherals (USB Serial/JTAG, camera, LCD) have no playbooks.
- **Brownout advice is electrical guidance, not a measurement.** The tool can
  tell you the supply is the suspect; only a meter can confirm it.
- **The bundled sample logs are hand-written fixtures** in the documented
  formats (ESP-IDF v4.4/v5.1 and Arduino-ESP32), not captures from hardware.
  They exist so the tests can assert on known-good input; real logs are messier,
  which is why the parser is forgiving about interleaving, ANSI codes and
  truncated blocks.

## How it works

```
log text -> parser.py   -> sessions, panics, watchdogs, asserts, Wi-Fi events (line numbers kept)
         -> detectors/  -> one playbook per failure class
         -> engine.py   -> dedupe, sort, notes
         -> report.py   -> text or JSON          web.py -> the same report in a page
```

`data.py` holds the reference tables (reset reasons from `rom/rtc.h`, panic
causes from the Fatal Errors guide, Wi-Fi reasons from `esp_wifi_types.h`) and
`references.py` holds the documentation links, each one checked before it was
written down.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

58 tests: parser structure, one diagnosis per sample, evidence that must match
the log line it quotes, exit codes, JSON shape, and the web endpoints.

## Licence and contact

MIT. See `LICENSE`.

Found a log it gets wrong? That is the most useful bug report there is. Send it
to **Elbrensh9@gmail.com**, or open an issue at
https://github.com/Adhamsofts/esp32-crash-decoder. See `CHANGELOG.md` for what
changed between versions.
