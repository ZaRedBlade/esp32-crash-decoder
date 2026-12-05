"""Reference tables used by the detectors.

Everything in here is data, not logic: reset reasons, boot modes, panic cause
names and Wi-Fi disconnect reason codes, each with a short meaning and, where
the tool has something genuinely useful to say, a concrete fix.

Sources:

* Reset reasons: Espressif's ROM header ``esp_rom/include/esp32/rom/rtc.h``
  (the ``RESET_REASON`` enum printed in ``rst:0xNN (NAME)``).
* Boot modes: the ROM bootloader banner, as documented in the ESP-IDF
  "Bootloader" / boot-mode pages (``boot:0x13`` is the normal flash boot).
* Panic causes: the ESP-IDF "Fatal Errors" guide, section
  "Guru Meditation Errors".
* Wi-Fi reasons: ``wifi_err_reason_t`` in ``esp_wifi_types.h``.

Only the codes this tool has a real playbook for carry advice. Unknown codes
are reported as unknown rather than guessed at.
"""

from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple


@dataclass(frozen=True)
class Entry:
    """One row of a lookup table."""

    name: str
    meaning: str
    hint: str = ""


# ---------------------------------------------------------------------------
# rst:0xNN (RESET_REASON)
# ---------------------------------------------------------------------------

RESET_REASONS: Dict[int, Entry] = {
    0x1: Entry(
        "POWERON_RESET",
        "power-on reset: the chip was powered up (or EN was released).",
        "A normal cold boot. If you see this over and over, the supply is dropping out - check the power path.",
    ),
    0x3: Entry(
        "SW_RESET",
        "software reset of the digital core.",
        "Your code called esp_restart(), or the panic handler reset the chip after a crash. Look further up the log for the panic.",
    ),
    0x4: Entry(
        "OWDT_RESET",
        "legacy watchdog reset.",
        "The old-style watchdog fired. Treat it like a task or interrupt watchdog timeout: something stopped yielding.",
    ),
    0x5: Entry(
        "DEEPSLEEP_RESET",
        "woke up from deep sleep.",
        "Not a fault by itself. If the board keeps waking and rebooting, check your deep-sleep wake source and the code path after wake.",
    ),
    0x6: Entry(
        "SDIO_RESET",
        "reset by the SDIO/SLC peripheral.",
        "Usually an external host reset the chip over SDIO. Check the host side.",
    ),
    0x7: Entry(
        "TG0WDT_SYS_RESET",
        "timer group 0 watchdog reset the system.",
        "A watchdog fired. Look above for a task watchdog or a stuck interrupt.",
    ),
    0x8: Entry(
        "TG1WDT_SYS_RESET",
        "timer group 1 watchdog reset the system.",
        "A watchdog fired. Look above for a task watchdog or a stuck interrupt.",
    ),
    0x9: Entry(
        "RTCWDT_SYS_RESET",
        "RTC watchdog reset the system.",
        "A watchdog fired while the main system was stuck. Look above for a panic or a hung task.",
    ),
    0xA: Entry(
        "INTRUSION_RESET",
        "intrusion-test reset.",
        "Only happens when the intrusion test is enabled. Check your security configuration.",
    ),
    0xB: Entry(
        "TGWDT_CPU_RESET",
        "timer group watchdog reset the CPU.",
        "A watchdog fired. Look above for a task watchdog or a stuck interrupt.",
    ),
    0xC: Entry(
        "SW_CPU_RESET",
        "software CPU reset: panic handler or esp_restart().",
        "Either your code restarted the chip on purpose or it panicked and rebooted. Search the log for a panic, an assert or abort().",
    ),
    0xD: Entry(
        "RTCWDT_CPU_RESET",
        "RTC watchdog reset the CPU.",
        "A watchdog fired. Look above for a panic or a hung task.",
    ),
    0xE: Entry(
        "EXT_CPU_RESET",
        "CPU was reset by the other core.",
        "On a dual-core ESP32 this usually follows a panic on the other core.",
    ),
    0xF: Entry(
        "RTCWDT_BROWN_OUT_RESET",
        "brownout: the supply voltage dropped below the brownout threshold.",
        "This is electrical, not a code bug. Check the supply, the USB cable/port and the decoupling before changing firmware.",
    ),
    0x10: Entry(
        "RTCWDT_RTC_RESET",
        "RTC watchdog reset the digital core and the RTC module.",
        "Common right after flashing an incomplete image, or when the app hangs very early. Check the image and the first lines after boot.",
    ),
}


# ---------------------------------------------------------------------------
# boot:0xNN (BOOT_MODE)
# ---------------------------------------------------------------------------

BOOT_MODES: Dict[int, Entry] = {
    0x13: Entry(
        "SPI_FAST_FLASH_BOOT",
        "normal boot from flash.",
        "",
    ),
    0x03: Entry(
        "DOWNLOAD_BOOT",
        "serial download mode: the ROM bootloader is waiting for esptool, your app is not running.",
        "GPIO0 (the BOOT button) was held low while the chip reset. Release BOOT and press EN/RST, or check for something pulling GPIO0 down.",
    ),
    0x07: Entry(
        "SPI_FLASH_BOOT",
        "boot from SPI flash (an unsupported/slow mode on most boards).",
        "Unusual. Check the strapping pins and the flash mode in menuconfig.",
    ),
}


def lookup_reset(code: Optional[int], printed_name: Optional[str] = None) -> Entry:
    """Best effort decode of a reset code, falling back to the printed name."""
    if code is not None and code in RESET_REASONS:
        return RESET_REASONS[code]
    if printed_name:
        for entry in RESET_REASONS.values():
            if entry.name == printed_name:
                return entry
        return Entry(printed_name, "reset reason printed by the ROM (not in this tool's table).", "")
    return Entry("UNKNOWN", "unknown reset reason.", "")


def lookup_boot(code: Optional[int], printed_name: Optional[str] = None) -> Entry:
    if code is not None and code in BOOT_MODES:
        return BOOT_MODES[code]
    if printed_name:
        if printed_name.startswith("DOWNLOAD"):
            return Entry(printed_name, "serial download mode: the app is not running.", BOOT_MODES[0x03].hint)
        return Entry(printed_name, "boot mode printed by the ROM (not in this tool's table).", "")
    return Entry("UNKNOWN", "unknown boot mode.", "")


# ---------------------------------------------------------------------------
# Guru Meditation causes
# ---------------------------------------------------------------------------

#: log spelling (lower-cased, punctuation removed) -> canonical cause key
PANIC_ALIASES: Dict[str, str] = {
    # Xtensa (ESP32, ESP32-S2, ESP32-S3)
    "loadprohibited": "load_prohibited",
    "storeprohibited": "store_prohibited",
    "instrfetchprohibited": "instr_fetch_prohibited",
    "illegalinstruction": "illegal_instruction",
    "integerdividebyzero": "divide_by_zero",
    "loadstorealignmentcause": "alignment",
    "loadstorealignment": "alignment",
    "cache disabled but cached memory region accessed": "cache_disabled",
    "cachedisabled": "cache_disabled",
    "cache error": "cache_error",
    "interrupt wdt timeout on cpu0": "interrupt_wdt",
    "interrupt wdt timeout on cpu1": "interrupt_wdt",
    "interruptwdt": "interrupt_wdt",
    "unhandled debug exception": "debug_exception",
    "double exception": "double_exception",
    "unknown": "unknown",
    # RISC-V (ESP32-C3, C6, H2)
    "load access fault": "load_prohibited",
    "store access fault": "store_prohibited",
    "instruction access fault": "instr_fetch_prohibited",
    "illegal instruction": "illegal_instruction",
    "load address misaligned": "alignment",
    "store address misaligned": "alignment",
    "breakpoint": "breakpoint",
}


def canonical_panic_cause(raw: str) -> str:
    """Map the cause text printed by the panic handler to a stable key."""
    text = " ".join(raw.strip().lower().replace("'", "").split())
    if text in PANIC_ALIASES:
        return PANIC_ALIASES[text]
    # tolerate trailing punctuation and extra words
    for alias, key in PANIC_ALIASES.items():
        if text.startswith(alias):
            return key
    return "unknown"


# ---------------------------------------------------------------------------
# Wi-Fi disconnect reasons (wifi_err_reason_t)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WifiReason:
    code: int
    name: str
    meaning: str
    steps: Tuple[str, ...] = field(default_factory=tuple)


WIFI_REASONS: Dict[int, WifiReason] = {
    1: WifiReason(1, "UNSPECIFIED", "the driver reported a disconnect with no specific reason."),
    2: WifiReason(
        2,
        "AUTH_EXPIRE",
        "authentication expired: the access point stopped answering during authentication.",
        (
            "Move the board closer to the router and check the antenna; a weak signal is the usual cause.",
            "Check the router for MAC filtering or a client limit.",
            "Try another access point to separate a router problem from a board problem.",
        ),
    ),
    3: WifiReason(3, "AUTH_LEAVE", "the access point deauthenticated us (it kicked the station off)."),
    4: WifiReason(4, "ASSOC_EXPIRE", "association expired: the AP stopped answering."),
    5: WifiReason(
        5,
        "ASSOC_TOOMANY",
        "the access point refused more stations: it is at its client limit.",
        ("Disconnect another client, or raise the limit on the router.",),
    ),
    6: WifiReason(6, "NOT_AUTHED", "we sent a frame while not authenticated (state machine out of order)."),
    7: WifiReason(7, "NOT_ASSOCED", "we sent a frame while not associated (state machine out of order)."),
    8: WifiReason(
        8,
        "ASSOC_LEAVE",
        "we left the network ourselves (disconnect() was called, or the AP deauthenticated us).",
        ("Check whether your code calls disconnect() in a retry path, or the AP is roaming.",),
    ),
    9: WifiReason(9, "ASSOC_NOT_AUTHED", "association request arrived while not authenticated."),
    10: WifiReason(10, "DISASSOC_PWRCAP_BAD", "the AP rejected our power-save capability."),
    11: WifiReason(11, "DISASSOC_SUPCHAN_BAD", "the AP rejected our supported-channel list."),
    13: WifiReason(13, "IE_INVALID", "the AP rejected one of our information elements (invalid IE)."),
    14: WifiReason(14, "MIC_FAILURE", "MIC failure: the encryption key does not match, or the traffic was corrupted."),
    15: WifiReason(
        15,
        "4WAY_HANDSHAKE_TIMEOUT",
        "the WPA2 4-way handshake timed out: the password or the security mode does not match.",
        (
            "Re-check the password character by character (the most common cause by far).",
            "Set the access point to WPA2-PSK (AES). WPA3-only, WPA2/WPA3 mixed mode and 'PMF required' all break older ESP-IDF builds.",
            "Check that the SSID is the 2.4 GHz one - ESP32 radios are 2.4 GHz only.",
            "If it used to work and stopped, check whether the router changed security mode after a firmware update.",
        ),
    ),
    16: WifiReason(16, "GROUP_KEY_UPDATE_TIMEOUT", "the group key update timed out: the AP stopped answering."),
    17: WifiReason(17, "IE_IN_4WAY_DIFFERS", "the AP's information elements changed mid-handshake."),
    18: WifiReason(18, "GROUP_CIPHER_INVALID", "the AP offered a group cipher we do not support."),
    19: WifiReason(19, "PAIRWISE_CIPHER_INVALID", "the AP offered a pairwise cipher we do not support."),
    20: WifiReason(20, "AKMP_INVALID", "the AP offered a key-management suite we do not support."),
    21: WifiReason(21, "UNSUPP_RSN_IE_VERSION", "the AP uses an RSN IE version we do not support."),
    22: WifiReason(22, "INVALID_RSN_IE_CAP", "the AP's RSN capabilities are not valid for us."),
    23: WifiReason(23, "802_1X_AUTH_FAILED", "802.1X (enterprise) authentication failed."),
    24: WifiReason(24, "CIPHER_SUITE_REJECTED", "the AP rejected our cipher suite."),
    200: WifiReason(
        200,
        "BEACON_TIMEOUT",
        "we stopped hearing the access point's beacons (about 6 seconds of silence).",
        (
            "Check range, interference and whether the router rebooted or changed channel.",
            "If it happens when the board is busy, check the power supply: a sagging rail drops the radio.",
            "Try disabling Wi-Fi power save for the test (esp_wifi_set_ps(WIFI_PS_NONE)).",
        ),
    ),
    201: WifiReason(
        201,
        "NO_AP_FOUND",
        "the scan never found an access point with that SSID.",
        (
            "Check the SSID spelling and case exactly - hidden networks need the SSID configured explicitly.",
            "Make sure the network is 2.4 GHz: ESP32 (all classic ESP32 boards) cannot see 5 GHz-only networks.",
            "Check that the AP is on a channel your build allows (channels 12-13 are blocked in some country configurations).",
            "Scan from the board (WiFi.scanNetworks() or esp_wifi_scan_start) and print what it actually sees.",
            "Move the board closer; a board with a bad antenna or a metal enclosure can miss a nearby AP.",
        ),
    ),
    202: WifiReason(
        202,
        "AUTH_FAIL",
        "authentication failed: wrong password, or the AP rejects this station.",
        (
            "Re-check the password (AUTH_FAIL with WPA2 usually means the key is wrong).",
            "Check MAC filtering and any 'block new devices' setting on the router.",
        ),
    ),
    203: WifiReason(
        203,
        "ASSOC_FAIL",
        "association failed: the AP accepted authentication but refused to associate.",
        (
            "The AP is often full (client limit) or filtering by MAC; check the router's client list.",
            "Some APs refuse stations that ask for unsupported rates or WMM settings; try another AP.",
        ),
    ),
    204: WifiReason(
        204,
        "HANDSHAKE_TIMEOUT",
        "the handshake timed out (the umbrella code for a failed WPA handshake).",
        (
            "Treat it like 15 (4WAY_HANDSHAKE_TIMEOUT): check the password and the security mode first.",
            "Then check range and interference; a handshake that times out with the right password usually means a weak signal.",
        ),
    ),
    205: WifiReason(
        205,
        "CONNECTION_FAIL",
        "the connection failed after the handshake (often DHCP or the AP dropping the station).",
        (
            "Check the router's DHCP pool: a full pool gives an address of 0.0.0.0 and a drop.",
            "Check the router log for the disconnect; many home routers drop idle stations.",
        ),
    ),
    206: WifiReason(206, "AP_TSF_RESET", "the access point reset its timing synchronisation (it rebooted or restarted its radio)."),
    207: WifiReason(207, "ROAMING", "the station roamed to another AP."),
}


def lookup_wifi_reason(code: Optional[int]) -> Optional[WifiReason]:
    if code is None:
        return None
    return WIFI_REASONS.get(code)
