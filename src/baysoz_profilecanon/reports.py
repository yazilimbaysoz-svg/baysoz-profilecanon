"""Text, JSON and SARIF renderers for profilecanon.

Baysöz Labs <baysozlabs@proton.me>
Copyright (c) 2026 Baysöz Labs. MIT licensed.
"""

from __future__ import annotations

import hashlib
import json

from . import attribution
from .canon import ValidationResult
from .model import RULES, Finding

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_URI = "https://github.com/yazilimbaysoz-svg/baysoz-profilecanon"


def render_text(
    result: ValidationResult,
    source: str,
    input_format: str,
    size: int,
    *,
    strict: bool,
) -> str:
    """Render a compact terminal report with an explicit verdict."""

    lines = [
        f"profilecanon {attribution.VERSION} — {attribution.LAB} <{attribution.EMAIL}>",
        f"Input: {source} ({input_format}, {size} bytes)",
        (
            "Structure: "
            f"{result.profile_count} profile(s), {result.sample_count} sample(s)"
        ),
    ]
    if result.findings:
        lines.append(
            f"Findings: {result.error_count} error(s), {result.warning_count} warning(s)"
        )
        for finding in result.findings:
            lines.append(
                f"{finding.effective_severity.upper():7} {finding.rule_id} "
                f"{finding.path}: {finding.message}"
            )
    else:
        lines.append("Findings: none")
    verdict = _verdict(result, strict)
    lines.append(
        f"Verdict: {verdict} — {result.error_count} error(s), {result.warning_count} warning(s)"
    )
    return "\n".join(lines)


def render_json(
    result: ValidationResult,
    source: str,
    input_format: str,
    size: int,
    *,
    strict: bool,
) -> str:
    """Render a machine-readable report for CI archive steps."""

    payload = {
        "tool": "profilecanon",
        "version": attribution.VERSION,
        "vendor": {"name": attribution.LAB, "email": attribution.EMAIL},
        "input": {"source": source, "format": input_format, "bytes": size},
        "structure": {
            "profiles": result.profile_count,
            "samples": result.sample_count,
        },
        "verdict": _verdict(result, strict).lower(),
        "summary": {
            "errors": result.error_count,
            "warnings": result.warning_count,
            "total": len(result.findings),
        },
        "findings": [finding.as_dict() for finding in result.findings],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def render_sarif(result: ValidationResult, source: str, *, strict: bool) -> str:
    """Render SARIF 2.1.0 so code scanning can gate pull requests."""

    rules = [_sarif_rule(rule_id) for rule_id in sorted(RULES)]
    rule_index = {rule_id: index for index, rule_id in enumerate(sorted(RULES))}
    results = [_sarif_result(finding, source, rule_index) for finding in result.findings]
    payload = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "profilecanon",
                        "version": attribution.VERSION,
                        "semanticVersion": attribution.VERSION,
                        "informationUri": TOOL_URI,
                        "organization": attribution.LAB,
                        "rules": rules,
                    }
                },
                "columnKind": "utf16CodeUnits",
                "properties": {
                    "vendorEmail": attribution.EMAIL,
                    "strict": strict,
                    "verdict": _verdict(result, strict).lower(),
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def render_rules_text() -> str:
    lines = [
        f"profilecanon rules — {attribution.LAB} <{attribution.EMAIL}>",
    ]
    for rule_id in sorted(RULES):
        rule = RULES[rule_id]
        lines.append(f"{rule.rule_id}  {rule.severity.upper():7}  {rule.title}")
        lines.append(f"          {rule.description}")
    return "\n".join(lines)


def render_rules_json() -> str:
    payload = {
        "tool": "profilecanon",
        "version": attribution.VERSION,
        "vendor": {"name": attribution.LAB, "email": attribution.EMAIL},
        "rules": [
            {
                "id": RULES[rule_id].rule_id,
                "severity": RULES[rule_id].severity,
                "title": RULES[rule_id].title,
                "description": RULES[rule_id].description,
            }
            for rule_id in sorted(RULES)
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _verdict(result: ValidationResult, strict: bool) -> str:
    if result.error_count:
        return "FAIL"
    if strict and result.warning_count:
        return "FAIL"
    return "PASS"


def _sarif_rule(rule_id: str) -> dict:
    rule = RULES[rule_id]
    return {
        "id": rule.rule_id,
        "name": rule.title.replace(" ", ""),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "helpUri": f"{TOOL_URI}#rule-{rule.rule_id.lower()}",
        "defaultConfiguration": {"level": _sarif_level(rule.severity)},
        "properties": {"tags": ["observability", "opentelemetry", "profiles"]},
    }


def _sarif_result(finding: Finding, source: str, rule_index: dict[str, int]) -> dict:
    digest = hashlib.sha256(
        f"{finding.rule_id}|{finding.path}|{finding.message}".encode()
    ).hexdigest()[:16]
    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index[finding.rule_id],
        "level": _sarif_level(finding.effective_severity),
        "message": {"text": f"{finding.message} ({finding.path})"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": source},
                    "region": {"startLine": 1, "startColumn": 1},
                },
                "logicalLocations": [{"fullyQualifiedName": finding.path, "kind": "member"}],
            }
        ],
        "partialFingerprints": {"profilecanon/v1": digest},
        "properties": {"path": finding.path},
    }


def _sarif_level(severity: str) -> str:
    return "error" if severity == "error" else "warning"
