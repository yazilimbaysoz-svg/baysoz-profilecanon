"""profilecanon — offline OpenTelemetry Profiles conformance oracle.

Baysöz Labs <baysozlabs@proton.me>
Copyright (c) 2026 Baysöz Labs. MIT licensed.
"""

from __future__ import annotations

from .attribution import EMAIL, LAB, PROJECT, TOOL_URI, VERSION
from .canon import ValidationResult, validate
from .model import RULES, Finding, Rule
from .wire import DecodeError, load_document, sniff_format

__all__ = [
    "EMAIL",
    "LAB",
    "PROJECT",
    "RULES",
    "TOOL_URI",
    "VERSION",
    "DecodeError",
    "Finding",
    "Rule",
    "ValidationResult",
    "load_document",
    "sniff_format",
    "validate",
]

__author__ = LAB
__email__ = EMAIL
__version__ = VERSION
