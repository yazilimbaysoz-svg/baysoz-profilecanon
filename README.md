# baysoz-profilecanon

**Deterministic offline conformance oracle for OpenTelemetry Profiles (OTLP).**

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-profilecanon/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-profilecanon/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Semgrep](https://img.shields.io/badge/semgrep-p%2Fdefault-purple)](https://semgrep.dev/)
[![Version](https://img.shields.io/badge/version-1.0.0-informational)](CHANGELOG.md)
[![Zero services](https://img.shields.io/badge/services-zero-success)](#security)

**Baysöz Labs** · `baysozlabs@proton.me` · MIT License

`profilecanon` validates the shared dictionary graph and signal invariants of
`opentelemetry.proto.profiles.v1development` payloads before they reach a collector or a
profiling backend. It accepts OTLP/HTTP protojson **and** protobuf wire bytes, emits text,
JSON, or SARIF 2.1.0, and runs with zero runtime dependencies, zero network access and zero
services.

> The Profiles signal is alpha and moving fast. The most expensive failure mode is not a
> crash — it is two components that both “support OTLP Profiles” and still cannot exchange
> data. `profilecanon` makes that drift visible in CI.

## Why this exists

OpenTelemetry Profiles use a shared `ProfilesDictionary` with index-based references to
strings, mappings, locations, functions, links, attributes and stacks. A decoder can happily
accept a payload whose `stack_index` points at a missing entry, whose `profile_id` is all
zeroes, whose function has no identity, or whose samples use incompatible shapes. Backends
then reject the payload with an opaque error.

Live ecosystem evidence — including the accepted Profiles signal epic in `otel-arrow`, the
OpenSearch Profiles RFC, ClickStack's end-to-end Profiles work and the pyroscope/collector
schema-drift issue — is documented in [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md).

## What it checks

26 deterministic rules across five families:

| Family | Rules |
| --- | --- |
| Schema and dictionary | `PRF001` unknown field · `PRF002` type mismatch · `PRF003` missing dictionary · `PRF004` invalid zero entry · `PRF005` dangling reference · `PRF006` orphan · `PRF007` duplicate |
| Profile envelope | `PRF012` invalid ID · `PRF013` duplicate ID · `PRF014` invalid period · `PRF015` invalid sample type · `PRF019` unpaired payload · `PRF020` invalid schema URL |
| Samples | `PRF008` empty sample · `PRF009` shape mismatch · `PRF010` mixed shapes · `PRF011` timestamp outside window · `PRF024` duplicate identity |
| Debug info and attributes | `PRF016` function without identity · `PRF017` invalid mapping range · `PRF018` address outside mapping · `PRF021` duplicate attribute key · `PRF022` empty attribute key · `PRF023` invalid link IDs |
| Document | `PRF025` empty document · `PRF026` nesting limit |

Run `profilecanon rules` for the full catalog with severities and rationale.

## Install

From source with `uv` (recommended):

```bash
git clone https://github.com/yazilimbaysoz-svg/baysoz-profilecanon.git
cd baysoz-profilecanon
uv venv
uv pip install -e .
uv run profilecanon --version
```

With pip:

```bash
python -m pip install .
profilecanon --version
```

Python 3.11+ is supported; CI runs on Python 3.13.

## Usage

```bash
profilecanon check tests/fixtures/valid_otlp_profiles.json
```

Real output:

```text
profilecanon 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
Input: tests/fixtures/valid_otlp_profiles.json (json, 3051 bytes)
Structure: 1 profile(s), 2 sample(s)
Findings: none
Verdict: PASS — 0 error(s), 0 warning(s)
```

Adversarial input fails with actionable, path-anchored findings:

```bash
profilecanon check tests/fixtures/adversarial_otlp_profiles.json
```

```text
profilecanon 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
Input: tests/fixtures/adversarial_otlp_profiles.json (json, 2828 bytes)
Structure: 2 profile(s), 3 sample(s)
Findings: 15 error(s), 8 warning(s)
ERROR   PRF022 $.dictionary.attribute_table[1]: non-zero attribute entry needs a non-empty key
WARNING PRF006 $.dictionary.function_table[1]: function_table entry is never referenced
ERROR   PRF016 $.dictionary.function_table[1]: function needs at least one of name, system_name or filename
WARNING PRF023 $.dictionary.link_table[1].span_id: span_id should be 8 bytes
WARNING PRF023 $.dictionary.link_table[1].trace_id: trace_id should be 16 bytes
WARNING PRF018 $.dictionary.location_table[1].address: address 9999 is outside [100, 50]
...
Verdict: FAIL — 15 error(s), 8 warning(s)
```

### Options

```text
profilecanon check INPUT [--format text|json|sarif]
                        [--input-format auto|json|protobuf]
                        [--strict] [--max-bytes BYTES]

profilecanon rules [--format text|json]
profilecanon version
profilecanon --version
```

- `--strict` turns warnings into a failing verdict.
- `--input-format protobuf` forces binary decoding; `auto` detects JSON from a leading `{`.
- `--max-bytes` can only lower the compiled 64 MiB safety cap.
- Exit codes: `0` pass, `1` fail, `2` unreadable/undecodable/over-limit input.

### SARIF for code scanning

```bash
profilecanon check tests/fixtures/adversarial_otlp_profiles.json \
  --format sarif --strict > profilecanon.sarif
```

The report carries the full rule catalog, `error`/`warning` levels, physical and logical
locations, and stable partial fingerprints.

### Library use

```python
from pathlib import Path
from baysoz_profilecanon import load_document, validate

raw = Path("tests/fixtures/valid_otlp_profiles.json").read_bytes()
document, structural = load_document(raw)
result = validate(document)

print(result.passed, result.error_count, result.warning_count)
for finding in (*structural, *result.findings):
    print(finding.rule_id, finding.path, finding.message)
```

## Architecture

```text
bytes → format sniff + size bound
      → protojson decoder / protobuf wire decoder
      → canonical dictionary model
      → 26-rule conformance engine
      → text | JSON | SARIF 2.1.0
```

The decoders are independent; the rule engine is format-agnostic. Both paths are bounded by
a 64 MiB input cap and a 64-level nesting cap. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design.

## Quality gates

```bash
uv venv && uv pip install -e . && uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

The test suite covers every rule, JSON/protobuf parity, malformed wire data, CLI exit codes,
strict mode, JSON reports, SARIF structure and vendor attribution.

## Security

`profilecanon` parses untrusted input offline. It performs no network calls, subprocesses,
dynamic imports, `eval`/`exec`, or service discovery. Inputs are size- and depth-bounded, and
the wire decoder rejects truncated or impossible framing. See [`SECURITY.md`](SECURITY.md)
and report vulnerabilities to **baysozlabs@proton.me**.

## Documentation

- [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) — ecosystem gap and evidence
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — decoders, model, rules, reports, bounds
- [`PLAN.md`](PLAN.md) — delivery milestones and release gates
- [`SECURITY.md`](SECURITY.md) — threat model and controls
- [`CHANGELOG.md`](CHANGELOG.md) — release history
- [`docs/JURY_VERDICT.md`](docs/JURY_VERDICT.md) — live tribunal evidence

## License

MIT © 2026 **Baysöz Labs** `<baysozlabs@proton.me>`.
