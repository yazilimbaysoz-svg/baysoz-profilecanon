"""End-to-end CLI contract tests.

Baysöz Labs <baysozlabs@proton.me>
Copyright (c) 2026 Baysöz Labs. MIT licensed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_profilecanon.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
VALID = FIXTURES / "valid_otlp_profiles.json"
ADVERSARIAL = FIXTURES / "adversarial_otlp_profiles.json"


def test_version_flag_attributes_vendor(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    output = capsys.readouterr().out
    assert "profilecanon 1.0.0" in output
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output


def test_version_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == 0
    assert "Baysöz Labs" in capsys.readouterr().out


def test_help_attributes_vendor(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["check", "--help"])
    assert excinfo.value.code == 0
    output = capsys.readouterr().out
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output


def test_check_valid_text(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(VALID)]) == 0
    output = capsys.readouterr().out
    assert "Verdict: PASS" in output
    assert "Findings: none" in output
    assert "Baysöz Labs" in output


def test_check_adversarial_text(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(ADVERSARIAL)]) == 1
    output = capsys.readouterr().out
    assert "Verdict: FAIL" in output
    assert "PRF005" in output
    assert "PRF015" in output


def test_check_valid_json_report(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(VALID), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["vendor"]["name"] == "Baysöz Labs"
    assert payload["vendor"]["email"] == "baysozlabs@proton.me"
    assert payload["verdict"] == "pass"
    assert payload["structure"] == {"profiles": 1, "samples": 2}
    assert payload["findings"] == []


def test_check_valid_sarif_report(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(VALID), "--format", "sarif"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["$schema"].startswith("https://json.schemastore.org/sarif")
    driver = payload["runs"][0]["tool"]["driver"]
    assert driver["name"] == "profilecanon"
    assert driver["organization"] == "Baysöz Labs"
    assert len(driver["rules"]) == 26
    assert payload["runs"][0]["results"] == []


def test_check_adversarial_sarif_has_results(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(ADVERSARIAL), "--format", "sarif"]) == 1
    payload = json.loads(capsys.readouterr().out)
    results = payload["runs"][0]["results"]
    assert results
    assert any(result["ruleId"] == "PRF005" for result in results)
    assert all(result["level"] in {"error", "warning"} for result in results)


def test_strict_promotes_warnings(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    document = json.loads(VALID.read_text(encoding="utf-8"))
    document["dictionary"]["stringTable"].append("unused-unit")
    warning_file = tmp_path / "warning.json"
    warning_file.write_text(json.dumps(document), encoding="utf-8")
    assert main(["check", str(warning_file)]) == 0
    assert main(["check", str(warning_file), "--strict"]) == 1
    output = capsys.readouterr().out
    assert "PRF006" in output


def test_rules_text(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    output = capsys.readouterr().out
    assert "PRF001" in output
    assert "PRF026" in output
    assert "Baysöz Labs" in output


def test_rules_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["vendor"]["name"] == "Baysöz Labs"
    assert len(payload["rules"]) == 26


def test_decode_error_exit_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert main(["check", str(broken)]) == 2
    assert "decode error" in capsys.readouterr().err


def test_missing_file_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", "does-not-exist.json"]) == 2
    assert "not a regular file" in capsys.readouterr().err


def test_max_bytes_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(VALID), "--max-bytes", "10"]) == 2
    assert "safety limit" in capsys.readouterr().err
