"""Finding and rule model for the OTLP Profiles conformance oracle.

Baysöz Labs <baysozlabs@proton.me>
Copyright (c) 2026 Baysöz Labs. MIT licensed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Severity = Literal["error", "warning"]


@dataclass(frozen=True, slots=True)
class Rule:
    """A single deterministic conformance rule."""

    rule_id: str
    title: str
    description: str
    severity: Severity


@dataclass(frozen=True, slots=True)
class Finding:
    """One rule violation anchored to a JSON-style document path."""

    rule_id: str
    path: str
    message: str
    severity: Severity | None = None

    @property
    def effective_severity(self) -> Severity:
        if self.severity is not None:
            return self.severity
        return RULES[self.rule_id].severity

    def as_dict(self) -> dict[str, str]:
        return {
            "rule": self.rule_id,
            "severity": self.effective_severity,
            "path": self.path,
            "message": self.message,
        }


RULES: dict[str, Rule] = {
    "PRF001": Rule(
        "PRF001",
        "Unknown field",
        "The document contains a field that is not part of the OTLP Profiles schema.",
        "error",
    ),
    "PRF002": Rule(
        "PRF002",
        "Type mismatch",
        "A field uses the wrong JSON/protobuf wire type or an alias is duplicated.",
        "error",
    ),
    "PRF003": Rule(
        "PRF003",
        "Missing dictionary",
        "Profiles are present but the shared ProfilesDictionary of v1.7+ is absent.",
        "error",
    ),
    "PRF004": Rule(
        "PRF004",
        "Invalid dictionary zero entry",
        "Each present dictionary table must contain a zero value at index 0.",
        "error",
    ),
    "PRF005": Rule(
        "PRF005",
        "Invalid dictionary reference",
        "An index does not resolve inside its referenced dictionary table.",
        "error",
    ),
    "PRF006": Rule(
        "PRF006",
        "Orphaned dictionary entry",
        "A dictionary entry is never referenced and should be removed or wired in.",
        "warning",
    ),
    "PRF007": Rule(
        "PRF007",
        "Duplicate dictionary entry",
        "Dictionary items should be unique by value; duplicates defeat compaction.",
        "warning",
    ),
    "PRF008": Rule(
        "PRF008",
        "Empty sample",
        "A sample must carry at least one value or one timestamp.",
        "error",
    ),
    "PRF009": Rule(
        "PRF009",
        "Sample shape mismatch",
        "Sample values and timestamps must have equal length when both are populated.",
        "error",
    ),
    "PRF010": Rule(
        "PRF010",
        "Inconsistent sample shape",
        "All samples in one profile should use the same data recording style.",
        "warning",
    ),
    "PRF011": Rule(
        "PRF011",
        "Timestamp outside profile window",
        "Sample timestamps should fall inside [time_unix_nano, time_unix_nano + duration_nano).",
        "warning",
    ),
    "PRF012": Rule(
        "PRF012",
        "Invalid profile ID",
        "profile_id must be exactly 16 non-zero bytes when set.",
        "error",
    ),
    "PRF013": Rule(
        "PRF013",
        "Duplicate profile ID",
        "A profile_id must be globally unique within the exported document.",
        "warning",
    ),
    "PRF014": Rule(
        "PRF014",
        "Invalid sampling period",
        "A non-zero period requires a typed period_type and must not be negative.",
        "error",
    ),
    "PRF015": Rule(
        "PRF015",
        "Invalid sample type",
        "Every profile must declare a non-empty sample_type with resolvable type and unit.",
        "error",
    ),
    "PRF016": Rule(
        "PRF016",
        "Function without identity",
        "Every non-zero function entry must provide a name, system name, or filename.",
        "error",
    ),
    "PRF017": Rule(
        "PRF017",
        "Invalid mapping range",
        "Mapping.memory_limit must not precede Mapping.memory_start when both are set.",
        "error",
    ),
    "PRF018": Rule(
        "PRF018",
        "Address outside mapping",
        "A location address should fall inside its mapped image address range.",
        "warning",
    ),
    "PRF019": Rule(
        "PRF019",
        "Unpaired original payload",
        "original_payload_format and original_payload must be set together or both omitted.",
        "error",
    ),
    "PRF020": Rule(
        "PRF020",
        "Invalid schema URL",
        "A schema_url should be an absolute http(s) URL carrying a schema version.",
        "warning",
    ),
    "PRF021": Rule(
        "PRF021",
        "Duplicate attribute key",
        "attribute_indices on one element must not repeat the same resolved key.",
        "error",
    ),
    "PRF022": Rule(
        "PRF022",
        "Empty attribute key",
        "A non-zero attribute_table entry must resolve to a non-empty key string.",
        "error",
    ),
    "PRF023": Rule(
        "PRF023",
        "Invalid link identifiers",
        "Non-zero links should carry a 16-byte trace_id and an 8-byte span_id.",
        "warning",
    ),
    "PRF024": Rule(
        "PRF024",
        "Duplicate sample identity",
        "Samples sharing stack, attributes and link identity should be combined.",
        "warning",
    ),
    "PRF025": Rule(
        "PRF025",
        "Empty document",
        "The document contains no profiles and therefore carries no signal.",
        "warning",
    ),
    "PRF026": Rule(
        "PRF026",
        "Nesting limit exceeded",
        "The decoder stopped because the message nesting exceeded the safety limit.",
        "error",
    ),
}
