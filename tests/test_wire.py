"""Decoder tests for OTLP Profiles protojson and protobuf wire payloads.

Baysöz Labs <baysozlabs@proton.me>
Copyright (c) 2026 Baysöz Labs. MIT licensed.
"""

from __future__ import annotations

import pytest

from baysoz_profilecanon import DecodeError, load_document, validate


def _varint(value: int) -> bytes:
    if value < 0:
        value += 1 << 64
    output = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            output.append(byte | 0x80)
        else:
            output.append(byte)
            return bytes(output)


def _tag(field: int, wire_type: int) -> bytes:
    return _varint((field << 3) | wire_type)


def _varint_field(field: int, value: int) -> bytes:
    return _tag(field, 0) + _varint(value)


def _bytes_field(field: int, payload: bytes) -> bytes:
    return _tag(field, 2) + _varint(len(payload)) + payload


def _string_field(field: int, value: str) -> bytes:
    return _bytes_field(field, value.encode("utf-8"))


def _value_type(type_index: int, unit_index: int) -> bytes:
    return _varint_field(1, type_index) + _varint_field(2, unit_index)


def _line(function_index: int, line: int) -> bytes:
    return _varint_field(1, function_index) + _varint_field(2, line)


def _location(function_index: int, line: int, address: int) -> bytes:
    return (
        _varint_field(2, address)
        + _bytes_field(3, _line(function_index, line))
    )


def _function(name_index: int, filename_index: int, start_line: int) -> bytes:
    return (
        _varint_field(1, name_index)
        + _varint_field(3, filename_index)
        + _varint_field(4, start_line)
    )


def _sample(stack_index: int, value: int, timestamp: int) -> bytes:
    return (
        _varint_field(1, stack_index)
        + _bytes_field(4, _varint(value))
        + _bytes_field(5, timestamp.to_bytes(8, "little"))
    )


def _profile() -> bytes:
    return (
        _bytes_field(1, _value_type(1, 2))
        + _bytes_field(2, _sample(1, 1_000_000, 1_700_000_000_100_000_000))
        + _varint_field(3, 1_700_000_000_000_000_000)
        + _varint_field(4, 10_000_000_000)
        + _bytes_field(5, _value_type(1, 2))
        + _varint_field(6, 10_000_000)
        + _bytes_field(7, b"\x01" * 16)
    )


def _dictionary() -> bytes:
    location_table = _bytes_field(2, b"") + _bytes_field(
        2, _location(function_index=1, line=10, address=4096)
    )
    function_table = _bytes_field(3, b"") + _bytes_field(
        3, _function(name_index=1, filename_index=3, start_line=10)
    )
    string_table = b"".join(
        _string_field(5, value) for value in ("", "cpu", "nanoseconds", "worker.py")
    )
    stack_table = _bytes_field(7, b"") + _bytes_field(
        7, _bytes_field(1, _varint(1))
    )
    return (
        _bytes_field(1, b"")
        + location_table
        + function_table
        + _bytes_field(4, b"")
        + string_table
        + _bytes_field(6, b"")
        + stack_table
    )


def _document() -> bytes:
    scope_profiles = _bytes_field(2, _profile())
    resource_profiles = _bytes_field(2, scope_profiles)
    return _bytes_field(1, resource_profiles) + _bytes_field(2, _dictionary())


def test_protobuf_valid_document_has_no_findings() -> None:
    document, structural = load_document(_document(), "protobuf")
    result = validate(document)
    assert structural == []
    assert result.findings == ()
    assert result.profile_count == 1
    assert result.sample_count == 1


def test_protobuf_unpacked_and_packed_repeated_fields_are_equivalent() -> None:
    packed = _document()
    unpacked_sample = (
        _varint_field(1, 1)
        + _varint_field(4, 1_000_000)
        + _bytes_field(5, (1_700_000_000_100_000_000).to_bytes(8, "little"))
    )
    profile = (
        _bytes_field(1, _value_type(1, 2))
        + _bytes_field(2, unpacked_sample)
        + _varint_field(3, 1_700_000_000_000_000_000)
        + _varint_field(4, 10_000_000_000)
        + _bytes_field(5, _value_type(1, 2))
        + _varint_field(6, 10_000_000)
        + _bytes_field(7, b"\x01" * 16)
    )
    scope_profiles = _bytes_field(2, profile)
    unpacked = (
        _bytes_field(1, _bytes_field(2, scope_profiles))
        + _bytes_field(2, _dictionary())
    )
    packed_document, _ = load_document(packed, "protobuf")
    unpacked_document, _ = load_document(unpacked, "protobuf")
    assert packed_document == unpacked_document


def test_protobuf_truncated_varint_is_fatal() -> None:
    with pytest.raises(DecodeError):
        load_document(b"\x80", "protobuf")


def test_protobuf_truncated_length_is_fatal() -> None:
    with pytest.raises(DecodeError):
        load_document(b"\x0a\x05ab", "protobuf")


def test_unknown_protobuf_field_is_reported() -> None:
    document, structural = load_document(_varint_field(99, 1), "protobuf")
    assert document == {}
    assert any(finding.rule_id == "PRF001" for finding in structural)


def test_wrong_wire_type_is_reported() -> None:
    _document_value, structural = load_document(_varint_field(1, 1), "protobuf")
    assert any(finding.rule_id == "PRF002" for finding in structural)


def test_input_size_limit_is_enforced() -> None:
    with pytest.raises(DecodeError):
        load_document(b"{" + b" " * (70 * 1024 * 1024), "json")
