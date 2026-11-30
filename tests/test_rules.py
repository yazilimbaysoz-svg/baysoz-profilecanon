"""Rule-by-rule adversarial tests for the OTLP Profiles oracle.

Baysöz Labs <baysozlabs@proton.me>
Copyright (c) 2026 Baysöz Labs. MIT licensed.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from baysoz_profilecanon import RULES, load_document, validate

FIXTURES = Path(__file__).parent / "fixtures"
VALID = FIXTURES / "valid_otlp_profiles.json"


def _raw() -> dict[str, Any]:
    data = json.loads(VALID.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _valid() -> dict[str, Any]:
    document, structural = load_document(VALID.read_bytes())
    assert structural == []
    return document


def _result(document: dict[str, Any]) -> Any:
    return validate(copy.deepcopy(document))


def _rules(document: dict[str, Any]) -> set[str]:
    return {finding.rule_id for finding in _result(document).findings}


def _profile(document: dict[str, Any]) -> dict[str, Any]:
    return document["resource_profiles"][0]["scope_profiles"][0]["profiles"][0]


def test_valid_fixture_is_clean() -> None:
    result = _result(_valid())
    assert result.findings == ()
    assert result.profile_count == 1
    assert result.sample_count == 2


def test_unknown_json_field_is_reported() -> None:
    document = _raw()
    document["surprise"] = True
    decoded, structural = load_document(json.dumps(document).encode())
    assert decoded["resource_profiles"]
    assert any(finding.rule_id == "PRF001" for finding in structural)


def test_json_type_mismatch_is_reported() -> None:
    document = _raw()
    document["dictionary"]["stringTable"].append(7)
    _decoded, structural = load_document(json.dumps(document).encode())
    assert any(finding.rule_id == "PRF002" for finding in structural)


def test_duplicate_json_alias_is_reported() -> None:
    document = _raw()
    document["resource_profiles"] = copy.deepcopy(document["resourceProfiles"])
    _decoded, structural = load_document(json.dumps(document).encode())
    assert any(finding.rule_id == "PRF002" for finding in structural)


def test_prf003_missing_dictionary() -> None:
    document = _valid()
    document.pop("dictionary")
    assert "PRF003" in _rules(document)


def test_prf004_invalid_zero_entry() -> None:
    document = _valid()
    document["dictionary"]["string_table"][0] = "not-empty"
    assert "PRF004" in _rules(document)


def test_prf005_bad_reference() -> None:
    document = _valid()
    _profile(document)["samples"][0]["stack_index"] = 99
    assert "PRF005" in _rules(document)


def test_prf006_orphaned_entry() -> None:
    document = _valid()
    document["dictionary"]["string_table"].append("unused-unit")
    assert "PRF006" in _rules(document)


def test_prf007_duplicate_dictionary_entry() -> None:
    document = _valid()
    document["dictionary"]["string_table"][2] = "cpu"
    assert "PRF007" in _rules(document)


def test_prf008_empty_sample() -> None:
    document = _valid()
    profile = _profile(document)
    profile["samples"][0]["values"] = []
    profile["samples"][0]["timestamps_unix_nano"] = []
    assert "PRF008" in _rules(document)


def test_prf009_sample_shape_mismatch() -> None:
    document = _valid()
    _profile(document)["samples"][0]["values"] = [1, 2]
    assert "PRF009" in _rules(document)


def test_prf010_inconsistent_sample_shape() -> None:
    document = _valid()
    sample = _profile(document)["samples"][1]
    sample["values"] = []
    assert "PRF010" in _rules(document)


def test_prf011_timestamp_outside_window() -> None:
    document = _valid()
    _profile(document)["samples"][0]["timestamps_unix_nano"] = [1]
    assert "PRF011" in _rules(document)


def test_prf012_invalid_profile_id() -> None:
    document = _valid()
    _profile(document)["profile_id"] = b"\x00" * 16
    assert "PRF012" in _rules(document)


def test_prf013_duplicate_profile_id() -> None:
    document = _valid()
    profiles = document["resource_profiles"][0]["scope_profiles"][0]["profiles"]
    profiles.append(copy.deepcopy(profiles[0]))
    assert "PRF013" in _rules(document)


def test_prf014_invalid_period() -> None:
    document = _valid()
    _profile(document).pop("period_type")
    assert "PRF014" in _rules(document)


def test_prf015_invalid_sample_type() -> None:
    document = _valid()
    _profile(document)["sample_type"]["type_strindex"] = 0
    assert "PRF015" in _rules(document)


def test_prf016_function_without_identity() -> None:
    document = _valid()
    document["dictionary"]["function_table"][1] = {"start_line": 10}
    assert "PRF016" in _rules(document)


def test_prf017_invalid_mapping_range() -> None:
    document = _valid()
    document["dictionary"]["mapping_table"].append(
        {"memory_start": 100, "memory_limit": 50}
    )
    assert "PRF017" in _rules(document)


def test_prf018_address_outside_mapping() -> None:
    document = _valid()
    dictionary = document["dictionary"]
    dictionary["mapping_table"].append({"memory_start": 1000, "memory_limit": 2000})
    dictionary["location_table"][1]["mapping_index"] = 1
    dictionary["location_table"][1]["address"] = 5000
    assert "PRF018" in _rules(document)


def test_prf019_unpaired_original_payload() -> None:
    document = _valid()
    _profile(document)["original_payload_format"] = "pprof"
    assert "PRF019" in _rules(document)


def test_prf020_invalid_schema_url() -> None:
    document = _valid()
    document["resource_profiles"][0]["schema_url"] = "not-a-url"
    assert "PRF020" in _rules(document)


def test_prf021_duplicate_attribute_key() -> None:
    document = _valid()
    document["dictionary"]["attribute_table"].append({"key_strindex": 6})
    _profile(document)["attribute_indices"] = [1, 2]
    assert "PRF021" in _rules(document)


def test_prf022_empty_attribute_key() -> None:
    document = _valid()
    document["dictionary"]["attribute_table"].append({"key_strindex": 0})
    assert "PRF022" in _rules(document)


def test_prf023_invalid_link_ids() -> None:
    document = _valid()
    document["dictionary"]["link_table"].append(
        {"trace_id": b"\x01", "span_id": b"\x01"}
    )
    _profile(document)["samples"][0]["link_index"] = 1
    assert "PRF023" in _rules(document)


def test_prf024_duplicate_sample_identity() -> None:
    document = _valid()
    samples = _profile(document)["samples"]
    samples.append(copy.deepcopy(samples[0]))
    assert "PRF024" in _rules(document)


def test_prf025_empty_document() -> None:
    result = validate({})
    assert {finding.rule_id for finding in result.findings} == {"PRF025"}


def test_prf026_nesting_limit() -> None:
    document = _raw()
    value: dict[str, Any] = {"stringValue": "leaf"}
    for _ in range(40):
        value = {"arrayValue": {"values": [value]}}
    document["resourceProfiles"][0]["resource"]["attributes"][0]["value"] = value
    _decoded, structural = load_document(json.dumps(document).encode())
    assert any(finding.rule_id == "PRF026" for finding in structural)


def test_rule_catalog_is_complete() -> None:
    assert sorted(RULES) == [f"PRF{number:03d}" for number in range(1, 27)]
    for rule in RULES.values():
        assert rule.severity in {"error", "warning"}
        assert rule.title
        assert rule.description
