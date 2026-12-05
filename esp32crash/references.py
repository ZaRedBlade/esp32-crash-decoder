"""Documentation links used in reports.

Every URL here was fetched and checked before it was written down; they point
at the ESP-IDF v5.2 documentation set, which stays published even when the
"stable" docs move to a newer release.
"""

_BASE = "https://docs.espressif.com/projects/esp-idf/en/v5.2/esp32"

#: panic handler, Guru Meditation causes, stack overflow, heap corruption
FATAL_ERRORS = _BASE + "/api-guides/fatal-errors.html"

#: task watchdog, interrupt watchdog, how to subscribe a task
WATCHDOGS = _BASE + "/api-reference/system/wdts.html"

#: heap tracing, poisoning and the heap debugging tools
HEAP_DEBUG = _BASE + "/api-reference/system/heap_debug.html"

#: esp_err_t names and the ESP_ERROR_CHECK macro
ESP_ERR = _BASE + "/api-reference/system/esp_err.html"

#: Wi-Fi driver guide: station mode, disconnect reasons, power save
WIFI = _BASE + "/api-guides/wifi.html"

#: interrupt allocation, IRAM ISRs, interrupt levels
INTERRUPTS = _BASE + "/api-reference/system/intr_alloc.html"

#: reset reasons (esp_reset_reason) and the brownout detector
SYSTEM = _BASE + "/api-reference/system/misc_system_api.html"

#: how to shrink RAM use, useful when the heap is tight
RAM_USAGE = _BASE + "/api-guides/performance/ram-usage.html"
