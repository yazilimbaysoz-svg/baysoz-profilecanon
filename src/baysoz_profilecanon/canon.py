"""Deterministic conformance rule engine for OTLP Profiles documents.

Baysöz Labs <baysozlabs@proton.me>
Copyright (c) 2026 Baysöz Labs. MIT licensed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from .model import Finding

TABLES = (
    "mapping_table",
    "location_table",
    "function_table",
    "link_table",
    "string_table",
    "attribute_table",
    "stack_table",
)


@dataclass(frozen=True, slots=True)
class ValidationResult:
    """Findings plus the structural counters shown by the CLI."""

    findings: tuple[Finding, ...]
    profile_count: int
    sample_count: int

    @property
    def error_count(self) -> int:
        return sum(1 for finding in self.findings if finding.effective_severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for finding in self.findings if finding.effective_severity == "warning")

    @property
    def passed(self) -> bool:
        return self.error_count == 0


def validate(document: dict[str, Any]) -> ValidationResult:
    """Run every rule and return a deterministic result."""

    validator = _Validator(document)
    validator.run()
    ordered = tuple(
        sorted(
            validator.findings,
            key=lambda finding: (finding.path, finding.rule_id, finding.message),
        )
    )
    return ValidationResult(ordered, validator.profile_count, validator.sample_count)


class _Validator:
    def __init__(self, document: dict[str, Any]) -> None:
        self.document = document if isinstance(document, dict) else {}
        self.findings: list[Finding] = []
        dictionary = self.document.get("dictionary")
        self.dictionary: dict[str, Any] = dictionary if isinstance(dictionary, dict) else {}
        self.refs: dict[str, set[int]] = {table: set() for table in TABLES}
        self.profile_ids: dict[bytes, str] = {}
        self.profile_count = 0
        self.sample_count = 0

    def add(self, rule_id: str, path: str, message: str) -> None:
        self.findings.append(Finding(rule_id, path, message))

    def run(self) -> None:
        self._check_dictionary()
        self._walk_profiles()
        self._check_orphans()
        if self.profile_count == 0:
            self.add("PRF025", "$.resource_profiles", "document contains no profiles")

    def _table(self, name: str) -> list[Any]:
        value = self.dictionary.get(name)
        return value if isinstance(value, list) else []

    def _table_path(self, name: str) -> str:
        return f"$.dictionary.{name}"

    def _check_dictionary(self) -> None:
        resource_profiles = self.document.get("resource_profiles")
        if not self.dictionary:
            if isinstance(resource_profiles, list) and resource_profiles:
                self.add(
                    "PRF003",
                    "$.dictionary",
                    "ProfilesDictionary is required for v1.7+ OTLP Profiles payloads",
                )
            return
        for name in TABLES:
            raw = self.dictionary.get(name)
            if raw is None:
                continue
            path = self._table_path(name)
            if not isinstance(raw, list):
                self.add("PRF002", path, "dictionary table must be an array")
                continue
            if not raw:
                self.add("PRF004", path, "dictionary table must contain a zero entry at index 0")
                continue
            self._check_zero_entry(name, raw, path)
            self._check_duplicates(name, raw, path)
            self._check_table_entries(name, raw, path)

    def _check_zero_entry(self, name: str, entries: list[Any], path: str) -> None:
        zero = entries[0]
        if name == "string_table":
            if zero != "":
                self.add("PRF004", f"{path}[0]", 'string_table[0] must be the empty string ""')
            return
        if not _is_zero_entry(name, zero):
            self.add("PRF004", f"{path}[0]", f"{name}[0] must be the zero value")

    def _check_duplicates(self, name: str, entries: list[Any], path: str) -> None:
        seen: dict[Any, int] = {}
        for index, entry in enumerate(entries):
            key = _freeze(entry)
            if key in seen:
                self.add(
                    "PRF007",
                    f"{path}[{index}]",
                    f"duplicates {name} entry at index {seen[key]}",
                )
            else:
                seen[key] = index

    def _check_table_entries(self, name: str, entries: list[Any], path: str) -> None:
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            entry_path = f"{path}[{index}]"
            if name == "mapping_table":
                self._check_mapping(entry, entry_path)
            elif name == "location_table":
                self._check_location(entry, entry_path)
            elif name == "function_table":
                self._check_function(entry, index, entry_path)
            elif name == "link_table":
                self._check_link(entry, index, entry_path)
            elif name == "attribute_table":
                self._check_attribute_entry(entry, index, entry_path)
            elif name == "stack_table":
                self._check_stack(entry, entry_path)

    def _check_mapping(self, entry: dict[str, Any], path: str) -> None:
        start = entry.get("memory_start", 0)
        limit = entry.get("memory_limit", 0)
        if _is_int(start) and _is_int(limit) and start and limit and limit < start:
            self.add(
                "PRF017",
                path,
                f"memory_limit {limit} precedes memory_start {start}",
            )
        self._string_ref(
            entry.get("filename_strindex", 0), f"{path}.filename_strindex", "filename"
        )
        self._check_attributes(entry.get("attribute_indices", []), path)

    def _check_location(self, entry: dict[str, Any], path: str) -> None:
        mapping_index = entry.get("mapping_index", 0)
        if self._check_ref("mapping_table", mapping_index, f"{path}.mapping_index", "mapping"):
            mapping = self._table("mapping_table")
            address = entry.get("address", 0)
            if mapping_index and address and mapping_index < len(mapping):
                target = mapping[mapping_index]
                if isinstance(target, dict):
                    start = target.get("memory_start", 0)
                    limit = target.get("memory_limit", 0)
                    if _is_int(address) and _is_int(start) and _is_int(limit) and limit:
                        if address < start or address > limit:
                            self.add(
                                "PRF018",
                                f"{path}.address",
                                f"address {address} is outside [{start}, {limit}]",
                            )
        lines = entry.get("lines", [])
        if isinstance(lines, list):
            for line_index, line in enumerate(lines):
                if isinstance(line, dict):
                    self._check_ref(
                        "function_table",
                        line.get("function_index", 0),
                        f"{path}.lines[{line_index}].function_index",
                        "function",
                    )
        self._check_attributes(entry.get("attribute_indices", []), path)

    def _check_function(self, entry: dict[str, Any], index: int, path: str) -> None:
        indices = (
            entry.get("name_strindex", 0),
            entry.get("system_name_strindex", 0),
            entry.get("filename_strindex", 0),
        )
        for field_name, value in zip(
            ("name_strindex", "system_name_strindex", "filename_strindex"),
            indices,
            strict=True,
        ):
            self._string_ref(value, f"{path}.{field_name}", field_name)
        if index > 0 and all(value == 0 for value in indices):
            self.add(
                "PRF016",
                path,
                "function needs at least one of name, system_name or filename",
            )

    def _check_link(self, entry: dict[str, Any], index: int, path: str) -> None:
        if index == 0:
            return
        trace_id = entry.get("trace_id", b"")
        span_id = entry.get("span_id", b"")
        if isinstance(trace_id, bytes) and len(trace_id) not in (0, 16):
            self.add("PRF023", f"{path}.trace_id", "trace_id should be 16 bytes")
        if isinstance(span_id, bytes) and len(span_id) not in (0, 8):
            self.add("PRF023", f"{path}.span_id", "span_id should be 8 bytes")

    def _check_attribute_entry(self, entry: dict[str, Any], index: int, path: str) -> None:
        key_index = entry.get("key_strindex", 0)
        key = self._string_ref(key_index, f"{path}.key_strindex", "attribute key")
        if index > 0 and (key_index == 0 or key == ""):
            self.add("PRF022", path, "non-zero attribute entry needs a non-empty key")
        self._string_ref(entry.get("unit_strindex", 0), f"{path}.unit_strindex", "attribute unit")

    def _check_stack(self, entry: dict[str, Any], path: str) -> None:
        indices = entry.get("location_indices", [])
        if isinstance(indices, list):
            for index, value in enumerate(indices):
                self._check_ref(
                    "location_table",
                    value,
                    f"{path}.location_indices[{index}]",
                    "location",
                )

    def _walk_profiles(self) -> None:
        resource_profiles = self.document.get("resource_profiles", [])
        if not isinstance(resource_profiles, list):
            return
        for resource_index, resource_profile in enumerate(resource_profiles):
            if not isinstance(resource_profile, dict):
                continue
            resource_path = f"$.resource_profiles[{resource_index}]"
            self._check_schema_url(
                resource_profile.get("schema_url"), f"{resource_path}.schema_url"
            )
            scope_profiles = resource_profile.get("scope_profiles", [])
            if not isinstance(scope_profiles, list):
                continue
            for scope_index, scope_profile in enumerate(scope_profiles):
                if not isinstance(scope_profile, dict):
                    continue
                scope_path = f"{resource_path}.scope_profiles[{scope_index}]"
                self._check_schema_url(
                    scope_profile.get("schema_url"), f"{scope_path}.schema_url"
                )
                profiles = scope_profile.get("profiles", [])
                if not isinstance(profiles, list):
                    continue
                for profile_index, profile in enumerate(profiles):
                    if isinstance(profile, dict):
                        path = f"{scope_path}.profiles[{profile_index}]"
                        self._check_profile(profile, path)

    def _check_profile(self, profile: dict[str, Any], path: str) -> None:
        self.profile_count += 1
        sample_type_name = self._value_type_name(
            profile.get("sample_type"), f"{path}.sample_type"
        )
        if not sample_type_name:
            self.add("PRF015", f"{path}.sample_type", "sample_type must declare a non-empty type")

        period = profile.get("period", 0)
        period_type = profile.get("period_type")
        period_type_name = None
        if isinstance(period_type, dict):
            period_type_name = self._value_type_name(period_type, f"{path}.period_type")
        if _is_int(period) and period < 0:
            self.add("PRF014", f"{path}.period", "period must not be negative")
        elif _is_int(period) and period > 0 and not period_type_name:
            self.add(
                "PRF014",
                f"{path}.period",
                "non-zero period requires a typed period_type",
            )

        self._check_profile_id(profile.get("profile_id"), f"{path}.profile_id")
        self._check_payload(profile, path)
        self._check_attributes(profile.get("attribute_indices", []), path)

        start = profile.get("time_unix_nano", 0)
        duration = profile.get("duration_nano", 0)
        samples = profile.get("samples", [])
        shapes: set[str] = set()
        identities: set[tuple[Any, ...]] = set()
        if not isinstance(samples, list):
            return
        for sample_index, sample in enumerate(samples):
            if not isinstance(sample, dict):
                continue
            self.sample_count += 1
            sample_path = f"{path}.samples[{sample_index}]"
            self._check_ref(
                "stack_table",
                sample.get("stack_index", 0),
                f"{sample_path}.stack_index",
                "stack",
            )
            self._check_ref(
                "link_table",
                sample.get("link_index", 0),
                f"{sample_path}.link_index",
                "link",
            )
            attributes = sample.get("attribute_indices", [])
            self._check_attributes(attributes, sample_path)
            values = sample.get("values", [])
            timestamps = sample.get("timestamps_unix_nano", [])
            values_list = values if isinstance(values, list) else []
            timestamps_list = timestamps if isinstance(timestamps, list) else []
            if not values_list and not timestamps_list:
                self.add(
                    "PRF008",
                    sample_path,
                    "sample must have at least one value or timestamp",
                )
            elif values_list and timestamps_list and len(values_list) != len(timestamps_list):
                self.add(
                    "PRF009",
                    sample_path,
                    f"{len(values_list)} values do not match {len(timestamps_list)} timestamps",
                )
            shapes.add(_sample_shape(values_list, timestamps_list))
            identity = _sample_identity(sample, attributes)
            if identity in identities:
                self.add(
                    "PRF024",
                    sample_path,
                    "sample shares stack, attributes and link identity with an earlier sample",
                )
            else:
                identities.add(identity)
            if (
                _is_int(start)
                and _is_int(duration)
                and start > 0
                and duration > 0
                and timestamps_list
            ):
                end = start + duration
                outside = [
                    timestamp
                    for timestamp in timestamps_list
                    if _is_int(timestamp) and (timestamp < start or timestamp >= end)
                ]
                if outside:
                    self.add(
                        "PRF011",
                        sample_path,
                        f"{len(outside)} timestamp(s) fall outside the profile window",
                    )
        if len(shapes) > 1:
            self.add(
                "PRF010",
                path,
                f"profile mixes sample shapes: {', '.join(sorted(shapes))}",
            )

    def _value_type_name(self, value_type: Any, path: str) -> str | None:
        if not isinstance(value_type, dict):
            return None
        name = self._string_ref(
            value_type.get("type_strindex", 0), f"{path}.type_strindex", "type"
        )
        self._string_ref(
            value_type.get("unit_strindex", 0), f"{path}.unit_strindex", "unit"
        )
        return name

    def _check_profile_id(self, profile_id: Any, path: str) -> None:
        if not isinstance(profile_id, bytes) or not profile_id:
            return
        if len(profile_id) != 16 or not any(profile_id):
            self.add("PRF012", path, "profile_id must be 16 non-zero bytes")
            return
        previous = self.profile_ids.get(profile_id)
        if previous is not None:
            self.add("PRF013", path, f"profile_id duplicates the ID at {previous}")
        else:
            self.profile_ids[profile_id] = path

    def _check_payload(self, profile: dict[str, Any], path: str) -> None:
        payload_format = profile.get("original_payload_format", "")
        payload = profile.get("original_payload", b"")
        format_set = isinstance(payload_format, str) and payload_format != ""
        payload_set = isinstance(payload, bytes) and len(payload) > 0
        if format_set != payload_set:
            self.add(
                "PRF019",
                path,
                "original_payload_format and original_payload must be set together",
            )

    def _check_schema_url(self, value: Any, path: str) -> None:
        if not isinstance(value, str) or not value:
            return
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            self.add(
                "PRF020",
                path,
                "schema_url should be an absolute http(s) URL with a version",
            )

    def _check_attributes(self, indices: Any, path: str) -> None:
        if not isinstance(indices, list):
            return
        seen_keys: dict[str, int] = {}
        for index, value in enumerate(indices):
            if not self._check_ref(
                "attribute_table",
                value,
                f"{path}.attribute_indices[{index}]",
                "attribute",
            ):
                continue
            if not _is_int(value) or value == 0:
                continue
            attributes = self._table("attribute_table")
            if value >= len(attributes):
                continue
            entry = attributes[value]
            if not isinstance(entry, dict):
                continue
            key = self._string_ref(
                entry.get("key_strindex", 0),
                f"{self._table_path('attribute_table')}[{value}].key_strindex",
                "attribute key",
            )
            if key:
                previous = seen_keys.get(key)
                if previous is not None:
                    self.add(
                        "PRF021",
                        f"{path}.attribute_indices[{index}]",
                        f"attribute key {key!r} repeats index {previous}",
                    )
                else:
                    seen_keys[key] = index

    def _string_ref(self, index: Any, path: str, what: str) -> str | None:
        if not _is_int(index):
            return None
        if index == 0:
            if "string_table" in self.dictionary:
                self.refs["string_table"].add(0)
            return ""
        table = self._table("string_table")
        if index < 0 or index >= len(table):
            self.add(
                "PRF005",
                path,
                f"{what} string index {index} is outside string_table (size {len(table)})",
            )
            return None
        self.refs["string_table"].add(index)
        value = table[index]
        if not isinstance(value, str):
            self.add("PRF002", path, f"string_table[{index}] is not a string")
            return None
        return value

    def _check_ref(self, table_name: str, index: Any, path: str, what: str) -> bool:
        if not _is_int(index):
            return False
        if index == 0:
            if table_name in self.dictionary and self._table(table_name):
                self.refs[table_name].add(0)
            return True
        table = self._table(table_name)
        if index < 0 or index >= len(table):
            self.add(
                "PRF005",
                path,
                f"{what} index {index} is outside {table_name} (size {len(table)})",
            )
            return False
        self.refs[table_name].add(index)
        return True

    def _check_orphans(self) -> None:
        for name in TABLES:
            entries = self._table(name)
            for index in range(1, len(entries)):
                if index not in self.refs[name]:
                    self.add(
                        "PRF006",
                        f"{self._table_path(name)}[{index}]",
                        f"{name} entry is never referenced",
                    )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_zero_entry(name: str, entry: Any) -> bool:
    if not isinstance(entry, dict):
        return _is_default(entry)
    if name == "link_table":
        for field_name in ("trace_id", "span_id"):
            value = entry.get(field_name, b"")
            if isinstance(value, bytes):
                if any(value):
                    return False
            elif value:
                return False
        return all(
            _is_default(value)
            for field_name, value in entry.items()
            if field_name not in {"trace_id", "span_id"}
        )
    return _is_default(entry)


def _is_default(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, bool):
        return not value
    if isinstance(value, (bytes, str)):
        return value == b"" if isinstance(value, bytes) else value == ""
    if isinstance(value, (int, float)):
        return value == 0
    if isinstance(value, list):
        return not value
    if isinstance(value, dict):
        return all(_is_default(item) for item in value.values())
    return False


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return ("dict", tuple(sorted((key, _freeze(item)) for key, item in value.items())))
    if isinstance(value, list):
        return ("list", tuple(_freeze(item) for item in value))
    if isinstance(value, bytes):
        return ("bytes", value.hex())
    return ("value", type(value).__name__, value)


def _sample_shape(values: list[Any], timestamps: list[Any]) -> str:
    if values and timestamps:
        return "paired"
    if timestamps:
        return "timestamps-only"
    return "aggregated"


def _sample_identity(
    sample: dict[str, Any], attributes: Any
) -> tuple[Any, ...]:
    attribute_set = ()
    if isinstance(attributes, list):
        attribute_set = tuple(sorted(value for value in attributes if _is_int(value)))
    return (
        sample.get("stack_index", 0),
        attribute_set,
        sample.get("link_index", 0),
    )
