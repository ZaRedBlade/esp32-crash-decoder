"""The detectors, in the order their findings are produced."""

from .asserts import detect_asserts
from .boot import detect_boot
from .memory import detect_memory
from .panics import detect_panics
from .power import detect_power
from .stack import detect_stack
from .watchdog import detect_watchdogs
from .wifi import detect_wifi

DETECTORS = (
    detect_panics,
    detect_watchdogs,
    detect_stack,
    detect_memory,
    detect_power,
    detect_wifi,
    detect_asserts,
    detect_boot,
)

__all__ = [
    "DETECTORS",
    "detect_asserts",
    "detect_boot",
    "detect_memory",
    "detect_panics",
    "detect_power",
    "detect_stack",
    "detect_watchdogs",
    "detect_wifi",
]
