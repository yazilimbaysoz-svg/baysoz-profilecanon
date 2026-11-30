# Architecture

**`baysoz-profilecanon`** · Baysöz Labs `<baysozlabs@proton.me>`

## Overview

`profilecanon` is a pure-Python, dependency-free pipeline with four stages:

```text
             ┌──────────────────────┐
   bytes ───▶│ format sniff + bound │
             └──────────┬───────────┘
                        │
          ┌─────────────┴─────────────┐
          ▼                           ▼
 ┌─────────────────┐         ┌─────────────────┐
 │ protojson       │         │ protobuf wire   │
 │ decoder         │         │ decoder         │
 └────────┬────────┘         └────────┬────────┘
          └─────────────┬─────────────┘
                        ▼
             ┌──────────────────────┐
             │ canonical dictionary │  snake_case keys, ints, bytes
             └──────────┬───────────┘
                        ▼
             ┌──────────────────────┐
             │ 26-rule engine       │  deterministic findings
             └──────────┬───────────┘
                        ▼
        ┌───────────────┼────────────────┐
        ▼               ▼                ▼
   text report     JSON report      SARIF 2.1.0
```

The canonical model is the key design decision. Both decoders emit the same shape, so the
rule engine never branches on input format. A document validated from OTLP/HTTP JSON and the
same document validated from protobuf produce the same findings.

## Package layout

```text
src/baysoz_profilecanon/
├── attribution.py   vendor, version and URL constants
├── schema.py        explicit OTLP Profiles v1development field schema
├── wire.py          bounded protojson + protobuf decoders
├── model.py         Finding, Rule and the 26-rule catalog
├── canon.py         dictionary, profile and sample invariants
├── reports.py       text, JSON and SARIF 2.1.0 renderers
├── cli.py           argument parsing, input limits, exit codes
└── __main__.py      python -m baysoz_profilecanon
```

## Decoding

### Protojson

- Accepts both proto field names (`resource_profiles`) and lowerCamelCase
  (`resourceProfiles`) aliases.
- Accepts 64-bit integers as JSON strings or numbers, matching protojson behaviour.
- Decodes base64 byte fields with strict validation.
- Reports unknown fields (`PRF001`), wrong JSON types (`PRF002`), duplicate aliases
  (`PRF002`) and excessive nesting (`PRF026`) instead of silently dropping data.

### Protobuf wire

- Implements only the wire types used by OTLP Profiles: varint, fixed64, length-delimited
  and fixed32.
- Handles packed and unpacked repeated integers and packed fixed64 timestamps.
- Rejects truncated varints, truncated fixed-width fields, impossible lengths, field
  number zero and unsupported group wire types.
- Reports unknown field numbers (`PRF001`) and wrong wire types (`PRF002`).
- Never allocates a buffer larger than the already-bounded input.

### Auto detection

Whitespace followed by `{` or `[` selects JSON; everything else is treated as protobuf.
`--input-format json` and `--input-format protobuf` override detection.

## Canonical model

The canonical model is a nested dictionary:

- field names are proto snake_case;
- 64-bit numbers are Python integers;
- byte fields are `bytes`;
- absent fields are absent (defaults are applied by the rule engine when required);
- repeated fields are lists.

This makes the rule engine readable and makes JSON/protobuf parity testable.

## Rule engine

The engine is stateless per document and evaluates four families:

1. **Schema and dictionary integrity** (`PRF001`–`PRF007`): unknown fields, type mismatches,
   missing dictionary, invalid zero entries, dangling references, orphans and duplicates.
2. **Profile envelope** (`PRF012`–`PRF015`, `PRF019`, `PRF020`): profile IDs, sampling
   period/type, sample type, original payload pairing and schema URLs.
3. **Sample semantics** (`PRF008`–`PRF011`, `PRF024`): empty samples, shape mismatches,
   mixed shapes, timestamp windows and duplicate sample identity.
4. **Debug-info and attributes** (`PRF016`–`PRF018`, `PRF021`–`PRF023`): function identity,
   mapping ranges, addresses, attribute key uniqueness, empty attribute keys and link IDs.

A fifth family covers document-level concerns (`PRF025` empty input, `PRF026` nesting).

### Reference tracking

Every index resolution records the referenced table entry. After traversal, entries that
were never referenced are reported as orphans. This is intentionally conservative: an item
referenced by an orphaned item is not reported, which avoids false positives in partially
damaged payloads.

### Determinism

Findings are sorted by `(path, rule_id, message)` before reporting. JSON and SARIF output
are generated with stable key order and no timestamps. SARIF results include a stable
SHA-256-derived fingerprint of rule, path and message.

## Reports

### Text

Human-readable summary with vendor attribution, input metadata, structure counts, findings
and an explicit `PASS`/`FAIL` verdict.

### JSON

Machine-readable archive format containing vendor, input, structure, verdict, summary and
findings. Suitable for CI artifacts and dashboards.

### SARIF 2.1.0

Contains the full rule catalog, rule indices, error/warning levels, physical locations
(line 1 of the input file), logical locations (JSON-style document path) and stable
fingerprints. SARIF is emitted without touching the network.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | clean document, or warning-only without `--strict` |
| `1` | at least one error, or any warning under `--strict` |
| `2` | unreadable input, undecodable input, or input over the limit |

## Safety bounds

- Maximum input size: 64 MiB (`--max-bytes` can lower it, never raise it above the compiled
  default without a code change).
- Maximum message nesting: 64 levels.
- No network calls, no subprocesses, no `eval`, no `exec`, no dynamic imports based on input.
- No external services, databases, collector processes or local models.

## Extension points

To add a rule:

1. Add a `Rule` entry to `model.RULES` with a stable `PRF###` identifier.
2. Emit it from `canon._Validator` with a canonical path and actionable message.
3. Add a positive and a negative test in `tests/test_rules.py`.
4. Add a SARIF check only if the rule needs a non-default level; the renderer derives levels
   from the rule catalog.

To add an OTLP field:

1. Add the field to `schema.MESSAGES` with both proto and JSON names.
2. Extend the decoder only if a new wire kind is required.
3. Add a conformance rule if the field carries invariants; otherwise unknown-field detection
   will still surface it before the schema is updated.

— **Baysöz Labs** `<baysozlabs@proton.me>`
