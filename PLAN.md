# Delivery plan

**`baysoz-profilecanon`** · Baysöz Labs `<baysozlabs@proton.me>`

## Objective

Ship a production-stable v1.0.0 offline conformance oracle for OTLP Profiles with
dictionary-integrity checks, adversarial tests, SARIF CI output and complete enterprise
documentation.

## Milestones

### M0 — Research and selection (complete)

- Inspect the existing Baysöz Labs repository catalog to avoid duplication.
- Mine live GitHub trends and open issues for observability and OpenTelemetry Profiles.
- Confirm a real, current interoperability pain point (collector/backend schema drift).
- Select Python 3.13 with `uv`, zero runtime dependencies and zero services.

**Acceptance:** documented in `docs/MARKET_RESEARCH.md` with evidence links.

### M1 — Core model and decoders (complete)

- Explicit schema for `opentelemetry.proto.profiles.v1development`.
- Bounded protojson decoder with alias support and unknown-field reporting.
- Bounded protobuf wire decoder with packed/unpacked repeated fields.
- Canonical model shared by both formats.

**Acceptance:** clean JSON and protobuf fixtures decode to equivalent documents.

### M2 — Conformance engine (complete)

- 26 rules across schema, dictionary, profile, sample, debug-info and attribute families.
- Reference tracking for dangling indices, orphans and duplicates.
- Deterministic finding ordering.
- Structured `ValidationResult` with error/warning counters.

**Acceptance:** each rule has an adversarial test that triggers it for the intended reason.

### M3 — CLI and reports (complete)

- `check`, `rules` and `version` commands.
- `--format text|json|sarif`, `--input-format auto|json|protobuf`, `--strict`,
  `--max-bytes`.
- Exit codes `0` / `1` / `2`.
- Vendor attribution in `--version`, `--help`, text, JSON and SARIF.

**Acceptance:** CLI contract tests pass for success, failure, warnings, decode errors and
over-limit input.

### M4 — Enterprise hardening (complete)

- README with badges, install, architecture and real CLI output.
- Market research, architecture, security, changelog and license.
- CI workflow with pinned actions and all zero-defect gates.
- Input size and nesting limits; no network, subprocesses or dynamic execution.

**Acceptance:** tests, ruff `E,F,W,S,B` and semgrep `p/default` all pass with zero findings.

### M5 — Tribunal and release (in progress)

- Execute the built CLI against clean and adversarial payloads.
- Confirm no stubs, no fabricated output and no hallucinated rules.
- Require unanimous pass from the release tribunal.
- Publish the public repository and record the factory result.

**Acceptance:** `docs/JURY_VERDICT.md` records live commands and outcomes; the repository is
public and the factory JSON is valid.

## Work breakdown

| Work item | Owner | Status |
| --- | --- | --- |
| Ecosystem research | systems-observability | done |
| OTLP Profiles schema map | systems-observability | done |
| Protojson decoder | systems-observability | done |
| Protobuf wire decoder | systems-observability | done |
| Dictionary rule engine | systems-observability | done |
| Text/JSON/SARIF renderers | systems-observability | done |
| CLI and exit-code contract | systems-observability | done |
| Adversarial fixture suite | systems-observability | done |
| Documentation set | systems-observability | done |
| Quality gates | systems-observability | done |
| Live tribunal run | systems-observability | in progress |
| Public release | systems-observability | pending |

## Post-1.0 roadmap

- Add an optional schema-version matrix for future `v1development` revisions.
- Add a dictionary reachability graph export for debugging transformations.
- Add a fixture generator for property-based fuzzing in downstream projects.
- Track the Profiles spec for newly ratified fields and add rules only when normative.
- Provide packaging for common CI systems without adding runtime services.

## Release gates

1. `uv venv && uv pip install -e . && uv pip install pytest`
2. `uv run pytest -q` — zero failures.
3. `ruff check --select E,F,W,S,B .` — zero findings.
4. `semgrep --config p/default --error .` — zero findings.
5. Live tribunal run — unanimous pass.
6. Public GitHub release with description and topics.

— **Baysöz Labs** `<baysozlabs@proton.me>`
