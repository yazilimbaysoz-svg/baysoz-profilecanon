"""Bounded OTLP Profiles decoders for protojson and protobuf wire data.

The protobuf decoder is deliberately small: it implements only the wire types
used by OTLP Profiles and never allocates unbounded buffers. Both decoders
produce the same canonical dictionary (snake_case keys, bytes for byte fields,
Python ints for 64-bit numbers), which keeps the rule engine format agnostic.

Baysöz Labs <baysozlabs@proton.me>
Copyright (c) 2026 Baysöz Labs. MIT licensed.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import struct
from typing import Any

from .model import Finding
from .schema import MESSAGES, Field, field_lookup

MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_DEPTH = 64
UINT64_MAX = (1 << 64) - 1
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1

_INTEGER = re.compile(r"^[+-]?[0-9]+$")
_MISSING = object()


class DecodeError(ValueError):
    """Raised when a document cannot be decoded as OTLP Profiles at all."""


class _WireError(ValueError):
    """Internal framing error that is promoted to DecodeError by the loader."""


def load_document(raw: bytes, input_format: str = "auto") -> tuple[dict[str, Any], list[Finding]]:
    """Decode *raw* into a canonical document plus structural findings."""

    if len(raw) > MAX_INPUT_BYTES:
        raise DecodeError(f"input exceeds {MAX_INPUT_BYTES} byte safety limit")
    fmt = sniff_format(raw) if input_format == "auto" else input_format
    if fmt == "json":
        return _load_json(raw)
    if fmt == "protobuf":
        return _load_protobuf(raw)
    raise DecodeError(f"unsupported input format: {fmt!r}")


def sniff_format(raw: bytes) -> str:
    """Choose JSON for object/array payloads, protobuf for wire bytes."""

    head = raw.lstrip()
    if head.startswith(b"{") or head.startswith(b"["):
        return "json"
    return "protobuf"


def _load_json(raw: bytes) -> tuple[dict[str, Any], list[Finding]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecodeError(f"input is not valid UTF-8 JSON: {exc}") from exc
    try:
        document = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise DecodeError(f"invalid JSON: {exc}") from exc
    findings: list[Finding] = []
    if not isinstance(document, dict):
        raise DecodeError("OTLP Profiles JSON root must be an object")
    canonical = _json_message(document, "ProfilesData", "$", findings, 0)
    return canonical, findings


def _json_message(
    value: Any,
    message: str,
    path: str,
    findings: list[Finding],
    depth: int,
) -> dict[str, Any]:
    if depth > MAX_DEPTH:
        findings.append(
            Finding("PRF026", path, f"message nesting exceeded {MAX_DEPTH} levels")
        )
        return {}
    if not isinstance(value, dict):
        findings.append(Finding("PRF002", path, f"expected an object for {message}"))
        return {}
    lookup = field_lookup(message)
    output: dict[str, Any] = {}
    seen: set[str] = set()
    for key, raw_value in value.items():
        field = lookup.get(key)
        if field is None:
            findings.append(
                Finding("PRF001", f"{path}.{key}", f"unknown {message} field {key!r}")
            )
            continue
        if field.name in seen:
            findings.append(
                Finding("PRF002", f"{path}.{key}", f"duplicate alias for {field.name!r}")
            )
            continue
        seen.add(field.name)
        if raw_value is None:
            continue
        converted = _json_convert(
            raw_value, field, f"{path}.{key}", findings, depth + 1
        )
        if converted is not _MISSING:
            output[field.name] = converted
    return output


def _json_convert(
    value: Any,
    field: Field,
    path: str,
    findings: list[Finding],
    depth: int,
) -> Any:
    kind = field.kind
    if kind == "string":
        if isinstance(value, str):
            return value
        findings.append(Finding("PRF002", path, "expected a JSON string"))
        return _MISSING
    if kind == "bytes":
        return _json_bytes(value, path, findings)
    if kind in {"uint", "int"}:
        return _json_integer(value, kind, path, findings)
    if kind == "bool":
        if isinstance(value, bool):
            return value
        findings.append(Finding("PRF002", path, "expected a JSON boolean"))
        return _MISSING
    if kind == "double":
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        findings.append(Finding("PRF002", path, "expected a JSON number"))
        return _MISSING
    if kind == "message":
        return _json_message(value, field.message or "", path, findings, depth)
    if kind == "repeated_message":
        return _json_repeated_message(value, field, path, findings, depth)
    if kind == "repeated_string":
        return _json_repeated_string(value, path, findings)
    if kind in {"repeated_int", "repeated_uint", "repeated_fixed64"}:
        return _json_repeated_integer(value, kind, path, findings)
    findings.append(Finding("PRF002", path, f"unsupported schema kind {kind!r}"))
    return _MISSING


def _json_bytes(value: Any, path: str, findings: list[Finding]) -> Any:
    if not isinstance(value, str):
        findings.append(Finding("PRF002", path, "expected a base64 JSON string"))
        return _MISSING
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        findings.append(Finding("PRF002", path, "invalid base64 byte string"))
        return _MISSING


def _json_integer(value: Any, kind: str, path: str, findings: list[Finding]) -> Any:
    parsed: int | None = None
    if isinstance(value, int) and not isinstance(value, bool):
        parsed = value
    elif isinstance(value, str) and _INTEGER.match(value.strip()):
        parsed = int(value)
    if parsed is None:
        findings.append(Finding("PRF002", path, "expected an integer or decimal string"))
        return _MISSING
    low, high = (0, UINT64_MAX) if kind == "uint" else (INT64_MIN, INT64_MAX)
    if parsed < low or parsed > high:
        findings.append(
            Finding("PRF002", path, f"integer {parsed} is outside the {kind} range")
        )
        return _MISSING
    return parsed


def _json_repeated_message(
    value: Any,
    field: Field,
    path: str,
    findings: list[Finding],
    depth: int,
) -> Any:
    if not isinstance(value, list):
        findings.append(Finding("PRF002", path, "expected a JSON array"))
        return _MISSING
    output: list[Any] = []
    for index, item in enumerate(value):
        output.append(
            _json_message(
                item,
                field.message or "",
                f"{path}[{index}]",
                findings,
                depth,
            )
        )
    return output


def _json_repeated_string(value: Any, path: str, findings: list[Finding]) -> Any:
    if not isinstance(value, list):
        findings.append(Finding("PRF002", path, "expected a JSON array of strings"))
        return _MISSING
    output: list[str] = []
    for index, item in enumerate(value):
        if isinstance(item, str):
            output.append(item)
        else:
            findings.append(
                Finding("PRF002", f"{path}[{index}]", "expected a JSON string")
            )
    return output


def _json_repeated_integer(
    value: Any, kind: str, path: str, findings: list[Finding]
) -> Any:
    if not isinstance(value, list):
        findings.append(Finding("PRF002", path, "expected a JSON array of integers"))
        return _MISSING
    output: list[int] = []
    numeric_kind = "uint" if kind in {"repeated_uint", "repeated_fixed64"} else "int"
    for index, item in enumerate(value):
        converted = _json_integer(item, numeric_kind, f"{path}[{index}]", findings)
        if converted is not _MISSING:
            output.append(converted)
    return output


def _load_protobuf(raw: bytes) -> tuple[dict[str, Any], list[Finding]]:
    findings: list[Finding] = []
    try:
        document = _protobuf_message(raw, "ProfilesData", "$", findings, 0)
    except _WireError as exc:
        raise DecodeError(f"invalid protobuf wire data: {exc}") from exc
    return document, findings


def _protobuf_message(
    data: bytes,
    message: str,
    path: str,
    findings: list[Finding],
    depth: int,
) -> dict[str, Any]:
    if depth > MAX_DEPTH:
        findings.append(
            Finding("PRF026", path, f"message nesting exceeded {MAX_DEPTH} levels")
        )
        return {}
    try:
        fields = list(_read_fields(data))
    except _WireError:
        raise
    schema = MESSAGES[message]
    output: dict[str, Any] = {}
    for number, wire_type, raw_value in fields:
        field = schema.get(number)
        if field is None:
            findings.append(
                Finding("PRF001", f"{path}.#{number}", f"unknown {message} field number {number}")
            )
            continue
        converted = _protobuf_convert(
            raw_value, wire_type, field, f"{path}.{field.name}", findings, depth
        )
        if converted is _MISSING:
            continue
        if field.kind.startswith("repeated_"):
            output.setdefault(field.name, []).extend(converted)
        else:
            output[field.name] = converted
    return output


def _protobuf_convert(
    raw_value: int | bytes,
    wire_type: int,
    field: Field,
    path: str,
    findings: list[Finding],
    depth: int,
) -> Any:
    kind = field.kind
    if kind == "string":
        if wire_type != 2 or not isinstance(raw_value, bytes):
            return _wrong_wire(wire_type, path, findings)
        try:
            return raw_value.decode("utf-8")
        except UnicodeDecodeError:
            findings.append(Finding("PRF002", path, "string field is not valid UTF-8"))
            return _MISSING
    if kind == "bytes":
        if wire_type != 2 or not isinstance(raw_value, bytes):
            return _wrong_wire(wire_type, path, findings)
        return raw_value
    if kind == "uint":
        if wire_type != 0 or not isinstance(raw_value, int):
            return _wrong_wire(wire_type, path, findings)
        return raw_value
    if kind == "int":
        if wire_type != 0 or not isinstance(raw_value, int):
            return _wrong_wire(wire_type, path, findings)
        return _to_signed(raw_value)
    if kind == "bool":
        if wire_type != 0 or not isinstance(raw_value, int):
            return _wrong_wire(wire_type, path, findings)
        return bool(raw_value)
    if kind == "double":
        if wire_type != 1 or not isinstance(raw_value, int):
            return _wrong_wire(wire_type, path, findings)
        return struct.unpack("<d", raw_value.to_bytes(8, "little"))[0]
    if kind == "message":
        if wire_type != 2 or not isinstance(raw_value, bytes):
            return _wrong_wire(wire_type, path, findings)
        return _protobuf_message(raw_value, field.message or "", path, findings, depth + 1)
    if kind == "repeated_message":
        if wire_type != 2 or not isinstance(raw_value, bytes):
            return _wrong_wire(wire_type, path, findings)
        item = _protobuf_message(
            raw_value, field.message or "", f"{path}[*]", findings, depth + 1
        )
        return [item]
    if kind == "repeated_string":
        if wire_type != 2 or not isinstance(raw_value, bytes):
            return _wrong_wire(wire_type, path, findings)
        try:
            return [raw_value.decode("utf-8")]
        except UnicodeDecodeError:
            findings.append(Finding("PRF002", path, "string field is not valid UTF-8"))
            return _MISSING
    if kind == "repeated_int":
        return _protobuf_repeated_int(raw_value, wire_type, path, findings, signed=True)
    if kind == "repeated_uint":
        return _protobuf_repeated_int(raw_value, wire_type, path, findings, signed=False)
    if kind == "repeated_fixed64":
        return _protobuf_repeated_fixed64(raw_value, wire_type, path, findings)
    findings.append(Finding("PRF002", path, f"unsupported schema kind {kind!r}"))
    return _MISSING


def _wrong_wire(wire_type: int, path: str, findings: list[Finding]) -> Any:
    findings.append(
        Finding("PRF002", path, f"unexpected protobuf wire type {wire_type}")
    )
    return _MISSING


def _protobuf_repeated_int(
    raw_value: int | bytes,
    wire_type: int,
    path: str,
    findings: list[Finding],
    *,
    signed: bool,
) -> Any:
    if wire_type == 0 and isinstance(raw_value, int):
        return [_to_signed(raw_value) if signed else raw_value]
    if wire_type == 2 and isinstance(raw_value, bytes):
        values: list[int] = []
        position = 0
        while position < len(raw_value):
            value, position = _read_varint(raw_value, position)
            values.append(_to_signed(value) if signed else value)
        return values
    return _wrong_wire(wire_type, path, findings)


def _protobuf_repeated_fixed64(
    raw_value: int | bytes,
    wire_type: int,
    path: str,
    findings: list[Finding],
) -> Any:
    if wire_type == 1 and isinstance(raw_value, int):
        return [raw_value]
    if wire_type == 2 and isinstance(raw_value, bytes):
        if len(raw_value) % 8 != 0:
            findings.append(
                Finding("PRF002", path, "packed fixed64 payload is not a multiple of 8 bytes")
            )
            return _MISSING
        return [
            int.from_bytes(raw_value[index : index + 8], "little")
            for index in range(0, len(raw_value), 8)
        ]
    return _wrong_wire(wire_type, path, findings)


def _read_fields(data: bytes) -> list[tuple[int, int, int | bytes]]:
    fields: list[tuple[int, int, int | bytes]] = []
    position = 0
    while position < len(data):
        tag, position = _read_varint(data, position)
        number = tag >> 3
        wire_type = tag & 0x07
        if number == 0:
            raise _WireError("field number 0 is invalid")
        if wire_type == 0:
            value, position = _read_varint(data, position)
        elif wire_type == 1:
            if position + 8 > len(data):
                raise _WireError("truncated fixed64 field")
            value = int.from_bytes(data[position : position + 8], "little")
            position += 8
        elif wire_type == 2:
            length, position = _read_varint(data, position)
            if length > len(data) - position:
                raise _WireError("length-delimited field exceeds the buffer")
            value = data[position : position + length]
            position += length
        elif wire_type == 5:
            if position + 4 > len(data):
                raise _WireError("truncated fixed32 field")
            value = int.from_bytes(data[position : position + 4], "little")
            position += 4
        else:
            raise _WireError(f"unsupported wire type {wire_type}")
        fields.append((number, wire_type, value))
    return fields


def _read_varint(data: bytes, position: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(10):
        if position >= len(data):
            raise _WireError("truncated varint")
        byte = data[position]
        position += 1
        if byte < 0x80:
            result |= byte << shift
            if result > UINT64_MAX:
                raise _WireError("varint exceeds 64 bits")
            return result, position
        result |= (byte & 0x7F) << shift
        shift += 7
    raise _WireError("varint exceeds 10 bytes")


def _to_signed(value: int) -> int:
    if value >= 1 << 63:
        return value - (1 << 64)
    return value
