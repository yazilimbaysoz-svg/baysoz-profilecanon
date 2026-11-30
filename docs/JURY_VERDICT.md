# Supreme Grand Jury Tribunal — verdict

**Project:** `baysoz-profilecanon` 1.0.0
**Vendor:** Baysöz Labs `<baysozlabs@proton.me>`
**Date:** 2026-11-30
**Scope:** live execution of the built CLI/library against clean and adversarial OTLP Profiles
payloads, static/security evidence review, and release-integrity checks.

## Tribunal mandates

1. **Functional correctness** — the built artifact must produce the documented behaviour for
   clean JSON, adversarial JSON, malformed protobuf, empty input and over-limit input.
2. **Security and supply chain** — zero ruff `E,F,W,S,B` findings, zero semgrep `p/default`
   findings, bounded input handling and no stubs or fabricated rules.
3. **Release integrity** — vendor attribution in version/help/reports, valid SARIF/JSON, and
   a reproducible test suite.

## Evidence

### 1. Clean document passes, including strict mode

```text
$ uv run profilecanon check tests/fixtures/valid_otlp_profiles.json --strict
profilecanon 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
Input: tests/fixtures/valid_otlp_profiles.json (json, 3051 bytes)
Structure: 1 profile(s), 2 sample(s)
Findings: none
Verdict: PASS — 0 error(s), 0 warning(s)
exit=0
```

### 2. Adversarial JSON is rejected with the expected rules

```text
$ uv run profilecanon check tests/fixtures/adversarial_otlp_profiles.json | tail -1
Verdict: FAIL — 15 error(s), 8 warning(s)
exit=1
```

The live report includes `PRF004`, `PRF005`, `PRF006`, `PRF007`, `PRF008`, `PRF009`,
`PRF010`, `PRF011`, `PRF012`, `PRF014`, `PRF015`, `PRF016`, `PRF017`, `PRF018`, `PRF019`,
`PRF021`, `PRF022` and `PRF023`. No rule fired without a concrete path and message.

### 3. Unknown protobuf field is surfaced, not ignored

```text
$ uv run profilecanon check /tmp/opencode/unknown.pb
profilecanon 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
Input: /tmp/opencode/unknown.pb (protobuf, 3 bytes)
Structure: 0 profile(s), 0 sample(s)
Findings: 1 error(s), 1 warning(s)
ERROR   PRF001 $.#99: unknown ProfilesData field number 99
WARNING PRF025 $.resource_profiles: document contains no profiles
Verdict: FAIL — 1 error(s), 1 warning(s)
exit=1
```

### 4. Malformed protobuf framing fails closed

```text
$ uv run profilecanon check /tmp/opencode/truncated.pb
profilecanon: decode error: invalid protobuf wire data: truncated varint
exit=2
```

### 5. Empty input in strict mode fails without inventing findings

```text
$ printf '{"resourceProfiles":[]}' | uv run profilecanon check - --strict
profilecanon 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
Input: <stdin> (json, 23 bytes)
Structure: 0 profile(s), 0 sample(s)
Findings: 0 error(s), 1 warning(s)
WARNING PRF025 $.resource_profiles: document contains no profiles
Verdict: FAIL — 0 error(s), 1 warning(s)
exit=1
```

### 6. Oversize input fails closed

```text
$ uv run profilecanon check tests/fixtures/valid_otlp_profiles.json --max-bytes 10
profilecanon: input exceeds the 10 byte safety limit
exit=2
```

### 7. Library path agrees with the CLI

```text
$ uv run python - <<'PY'
from pathlib import Path
from baysoz_profilecanon import load_document, validate
raw = Path("tests/fixtures/valid_otlp_profiles.json").read_bytes()
doc, structural = load_document(raw)
result = validate(doc)
print({"vendor": "Baysöz Labs", "profiles": result.profile_count,
       "samples": result.sample_count, "passed": result.passed,
       "structural": len(structural)})
PY
{'vendor': 'Baysöz Labs', 'profiles': 1, 'samples': 2, 'passed': True, 'structural': 0}
```

### 8. SARIF is real and attributable

```text
$ uv run profilecanon check tests/fixtures/adversarial_otlp_profiles.json \
    --format sarif --strict | python3 -c '...'
{'schema': 'https://json.schemastore.org/sarif-2.1.0.json',
 'org': 'Baysöz Labs', 'rules': 26, 'results': 23, 'verdict': 'fail'}
```

### 9. Static and security gates

```text
$ uv run pytest -q
50 passed

$ ruff check --select E,F,W,S,B .
All checks passed!

$ semgrep --config p/default --error .
Ran 328 rules on 41 files: 0 findings.
```

### 10. No stubs or fabricated behaviour

A source scan for `TODO`, `FIXME`, `NotImplementedError`, `raise NotImplemented`,
`placeholder` and `dummy` returned no matches under `src/`.

Every one of the 26 rules has an adversarial unit test in `tests/test_rules.py`, and the
protobuf decoder is exercised by `tests/test_wire.py`, including packed/unpacked parity,
truncated varints, truncated lengths, unknown field numbers and wrong wire types.

## Deliberation

- **Functional mandate:** PASS. Clean JSON passes; adversarial JSON fails for the documented
  reasons; malformed protobuf and over-limit input fail closed with exit code `2`; library
  and CLI agree.
- **Security mandate:** PASS. Zero static/security findings; no network, subprocess, dynamic
  execution or service dependency; input size and nesting are bounded.
- **Release mandate:** PASS. Version, help, text, JSON and SARIF all name Baysöz Labs; SARIF
  is valid JSON with 26 rules; the test suite is green.

## Final verdict

**UNANIMOUS PASS — approved for public release.**

No stubs, no hallucinated rules, no fabricated CLI output, and no unresolved quality-gate
findings were found. Release authorized for `yazilimbaysoz-svg/baysoz-profilecanon`.

— **Supreme Grand Jury Tribunal**
Baysöz Labs `<baysozlabs@proton.me>`
