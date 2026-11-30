"""OTLP Profiles v1development field schema used by both decoders.

Only fields reachable from ProfilesData/ExportProfilesServiceRequest are
modelled. The schema is intentionally explicit so unknown wire fields and
unknown JSON keys can be reported instead of silently ignored.

Baysöz Labs <baysozlabs@proton.me>
Copyright (c) 2026 Baysöz Labs. MIT licensed.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache


@dataclass(frozen=True, slots=True)
class Field:
    """One protobuf field and its JSON (protojson) alias."""

    name: str
    json_name: str
    kind: str
    message: str | None = None


def _f(number: int, name: str, json_name: str, kind: str, message: str | None = None) -> tuple:
    return number, Field(name, json_name, kind, message)


MESSAGES: dict[str, dict[int, Field]] = {
    "ProfilesData": dict(
        [
            _f(1, "resource_profiles", "resourceProfiles", "repeated_message", "ResourceProfiles"),
            _f(2, "dictionary", "dictionary", "message", "ProfilesDictionary"),
        ]
    ),
    "ResourceProfiles": dict(
        [
            _f(1, "resource", "resource", "message", "Resource"),
            _f(2, "scope_profiles", "scopeProfiles", "repeated_message", "ScopeProfiles"),
            _f(3, "schema_url", "schemaUrl", "string"),
        ]
    ),
    "Resource": dict(
        [
            _f(1, "attributes", "attributes", "repeated_message", "KeyValue"),
            _f(2, "dropped_attributes_count", "droppedAttributesCount", "uint"),
        ]
    ),
    "InstrumentationScope": dict(
        [
            _f(1, "name", "name", "string"),
            _f(2, "version", "version", "string"),
            _f(3, "attributes", "attributes", "repeated_message", "KeyValue"),
            _f(4, "dropped_attributes_count", "droppedAttributesCount", "uint"),
        ]
    ),
    "KeyValue": dict(
        [
            _f(1, "key", "key", "string"),
            _f(2, "value", "value", "message", "AnyValue"),
        ]
    ),
    "AnyValue": dict(
        [
            _f(1, "string_value", "stringValue", "string"),
            _f(2, "bool_value", "boolValue", "bool"),
            _f(3, "int_value", "intValue", "int"),
            _f(4, "double_value", "doubleValue", "double"),
            _f(5, "array_value", "arrayValue", "message", "ArrayValue"),
            _f(6, "kvlist_value", "kvlistValue", "message", "KeyValueList"),
            _f(7, "bytes_value", "bytesValue", "bytes"),
        ]
    ),
    "ArrayValue": dict(
        [_f(1, "values", "values", "repeated_message", "AnyValue")],
    ),
    "KeyValueList": dict(
        [_f(1, "values", "values", "repeated_message", "KeyValue")],
    ),
    "ProfilesDictionary": dict(
        [
            _f(1, "mapping_table", "mappingTable", "repeated_message", "Mapping"),
            _f(2, "location_table", "locationTable", "repeated_message", "Location"),
            _f(3, "function_table", "functionTable", "repeated_message", "Function"),
            _f(4, "link_table", "linkTable", "repeated_message", "Link"),
            _f(5, "string_table", "stringTable", "repeated_string"),
            _f(6, "attribute_table", "attributeTable", "repeated_message", "KeyValueAndUnit"),
            _f(7, "stack_table", "stackTable", "repeated_message", "Stack"),
        ]
    ),
    "ScopeProfiles": dict(
        [
            _f(1, "scope", "scope", "message", "InstrumentationScope"),
            _f(2, "profiles", "profiles", "repeated_message", "Profile"),
            _f(3, "schema_url", "schemaUrl", "string"),
        ]
    ),
    "Profile": dict(
        [
            _f(1, "sample_type", "sampleType", "message", "ValueType"),
            _f(2, "samples", "samples", "repeated_message", "Sample"),
            _f(3, "time_unix_nano", "timeUnixNano", "uint"),
            _f(4, "duration_nano", "durationNano", "uint"),
            _f(5, "period_type", "periodType", "message", "ValueType"),
            _f(6, "period", "period", "int"),
            _f(7, "profile_id", "profileId", "bytes"),
            _f(8, "dropped_attributes_count", "droppedAttributesCount", "uint"),
            _f(9, "original_payload_format", "originalPayloadFormat", "string"),
            _f(10, "original_payload", "originalPayload", "bytes"),
            _f(11, "attribute_indices", "attributeIndices", "repeated_int"),
        ]
    ),
    "ValueType": dict(
        [
            _f(1, "type_strindex", "typeStrindex", "int"),
            _f(2, "unit_strindex", "unitStrindex", "int"),
        ]
    ),
    "Sample": dict(
        [
            _f(1, "stack_index", "stackIndex", "int"),
            _f(2, "attribute_indices", "attributeIndices", "repeated_int"),
            _f(3, "link_index", "linkIndex", "int"),
            _f(4, "values", "values", "repeated_int"),
            _f(5, "timestamps_unix_nano", "timestampsUnixNano", "repeated_fixed64"),
        ]
    ),
    "Mapping": dict(
        [
            _f(1, "memory_start", "memoryStart", "uint"),
            _f(2, "memory_limit", "memoryLimit", "uint"),
            _f(3, "file_offset", "fileOffset", "uint"),
            _f(4, "filename_strindex", "filenameStrindex", "int"),
            _f(5, "attribute_indices", "attributeIndices", "repeated_int"),
        ]
    ),
    "Stack": dict(
        [_f(1, "location_indices", "locationIndices", "repeated_int")],
    ),
    "Location": dict(
        [
            _f(1, "mapping_index", "mappingIndex", "int"),
            _f(2, "address", "address", "uint"),
            _f(3, "lines", "lines", "repeated_message", "Line"),
            _f(4, "attribute_indices", "attributeIndices", "repeated_int"),
        ]
    ),
    "Line": dict(
        [
            _f(1, "function_index", "functionIndex", "int"),
            _f(2, "line", "line", "int"),
            _f(3, "column", "column", "int"),
        ]
    ),
    "Function": dict(
        [
            _f(1, "name_strindex", "nameStrindex", "int"),
            _f(2, "system_name_strindex", "systemNameStrindex", "int"),
            _f(3, "filename_strindex", "filenameStrindex", "int"),
            _f(4, "start_line", "startLine", "int"),
        ]
    ),
    "KeyValueAndUnit": dict(
        [
            _f(1, "key_strindex", "keyStrindex", "int"),
            _f(2, "value", "value", "message", "AnyValue"),
            _f(3, "unit_strindex", "unitStrindex", "int"),
        ]
    ),
    "Link": dict(
        [
            _f(1, "trace_id", "traceId", "bytes"),
            _f(2, "span_id", "spanId", "bytes"),
        ]
    ),
}


@lru_cache(maxsize=None)
def field_lookup(message: str) -> dict[str, Field]:
    """Return both snake_case and lowerCamelCase aliases for a message."""

    lookup: dict[str, Field] = {}
    for field in MESSAGES[message].values():
        lookup[field.name] = field
        lookup[field.json_name] = field
    return lookup
