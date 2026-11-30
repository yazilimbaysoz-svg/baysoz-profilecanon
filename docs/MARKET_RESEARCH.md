# Market research — why OTLP Profiles needs an independent conformance oracle

**Baysöz Labs** · `baysozlabs@proton.me` · research date: 2026-11-30

## Executive decision

Build **`baysoz-profilecanon`**, a deterministic, fully offline conformance oracle for the
OpenTelemetry **Profiles** signal (`opentelemetry.proto.profiles.v1development`), with
dictionary-integrity analysis, sample invariants, schema-drift detection, adversarial
fixtures and SARIF CI gates.

The signal is moving from design to production while the ecosystem is still disagreeing on
the shape of the shared dictionary. That is exactly the window in which an independent,
vendor-neutral gate is useful: before a broken exporter or processor writes profiles that a
backend cannot ingest.

## Method and evidence

Research was performed with live GitHub search and issue mining, not assumptions:

```bash
gh search repos --topic=observability --sort=stars --limit=20
gh search repos "opentelemetry profiles" --sort=stars --limit=15
gh search issues "opentelemetry profiles signal" --limit=15 --sort=updated
gh search issues "OTLP profiles" --limit=20 --sort=updated
gh search issues "profiles semantic conventions" --limit=10 --sort=updated
```

The repository landscape is already crowded at the platform layer: netdata, SigNoz, Jaeger,
Vector, VictoriaMetrics, OpenObserve, Cilium, SkyWalking and Langfuse all rank highly. A new
platform is neither needed nor credible for a zero-service, offline project. The gap is in
**verification tooling at the boundary** — the place where producers, collectors, and
backends exchange a still-evolving schema.

### Signals that the market is actively pulling Profiles forward

| Evidence | What it proves |
| --- | --- |
| `open-telemetry/otel-arrow#2303` — accepted epic for the Profiles signal | OTLP transport and format work is being funded upstream |
| `opensearch-project/observability-stack#569` — RFC for Profiles as a first-class signal | Storage/query vendors are planning ingestion |
| `ClickHouse/ClickStack#2415` — end-to-end Profiles support | Backend implementers need a stable wire contract |
| `canonical/pyroscope-operators#439` — “otelcol 0.130 rejects the OTLP profiles schema Pyroscope v2 needs” | Real, current schema-drift failure between two production components |
| `open-telemetry/opentelemetry-proto#555` — common string values still under discussion | Dictionary/string semantics remain a live interoperability risk |
| `open-telemetry/semantic-conventions#4370` — UCUM units for resource/log/span attributes | Attribute and unit normalization is unfinished |
| `kakkoyun/me#273` — “OTel Profiles hits alpha” | Practitioners are shipping pre-standard implementations and hitting edge cases |
| `grafana/alloy#6468`, `florianl/firepit`, `open-telemetry/opentelemetry-ebpf-profiler` | A growing producer/collector ecosystem creates many independent encoders |

The pyroscope/collector issue is the clearest pain point: two components can both claim
“OTLP Profiles” support and still fail to exchange data because of schema and dictionary
drift. A backend rejection is expensive to debug, especially when the payload is binary.

## The gap in existing tooling

There are good tools for adjacent problems, but none occupies this exact contract:

- **pprof comparators and regression tools** (including Baysöz Labs' `baysoz-profilediff`)
  compare performance profiles over time. They do not validate the OTLP Profiles dictionary
  graph or OTLP JSON/protobuf schema.
- **Collector config linters** (including `baysoz-otelgate`) validate configuration, not
  exported profile payloads.
- **OTLP conformance work for logs, metrics and traces** (including `baysoz-logcanon`,
  `baysoz-metriccanon`, `baysoz-tracecontinuity` and `baysoz-semconvproof`) covers other
  signals. Profiles have a different data model: a shared dictionary, index-based
  references, stacks, mappings, locations, functions, links and per-observation arrays.
- **Backend-specific validators** exist inside Pyroscope, ClickStack, OpenSearch and
  commercial agents, but they are not neutral, reusable pre-ingest gates.
- **Protobuf tooling** can tell you that a message decodes. It cannot tell you that
  `stack_index` points at a zero entry, that `profile_id` is all zeroes, that a non-zero
  function has no identity, or that a timestamp falls outside the profile window.

The missing product is a **vendor-neutral, deterministic, offline oracle** that can run in
a producer's CI, in a collector's compatibility suite, or in a backend's ingest contract
tests, and can emit SARIF for code scanning.

## Who needs it

1. **Profiler and SDK authors** who emit OTLP Profiles and need a fast pre-release gate.
2. **Collector and processor maintainers** who transform dictionaries and can accidentally
   create dangling indices, orphans, duplicates or inconsistent sample shapes.
3. **Backend and storage teams** who want to reject malformed payloads with a stable,
   documented reason instead of an opaque decoder error.
4. **Platform/SRE teams** who need a deterministic signal in CI without running a collector,
   a database, or a profiling backend.
5. **Security and red-team engineers** who need adversarial payloads that exercise parser
   bounds, nesting limits and dictionary abuse without network access.

## Product principles

- **Offline first:** no network, no telemetry, no local LLM, no service dependency.
- **Deterministic:** same bytes and same rules produce byte-identical reports.
- **Format neutral:** protojson and protobuf wire inputs converge on one canonical model.
- **Evidence over opinion:** every rule maps to a normative statement or a documented
  SHOULD/MUST from the Profiles proto and spec discussions.
- **CI native:** text for humans, JSON for archives, SARIF 2.1.0 for code scanning.
- **Bounded:** hard input-size and nesting limits; no unbounded allocations on hostile data.
- **Attributable:** Baysöz Labs is named in metadata, help, version output, reports and
  documentation.

## Competitive position

| Category | Typical input | Typical output | Profiles dictionary integrity | Offline | SARIF |
| --- | --- | --- | --- | --- | --- |
| `protoc` / protobuf runtime | schema | decode success/failure | no | yes | no |
| pprof diff tools | pprof | regression delta | no | yes | sometimes |
| Collector config linters | YAML | config findings | no | yes | sometimes |
| Backend ingest validators | vendor payload | accept/reject | vendor-specific | no | rarely |
| **`baysoz-profilecanon`** | OTLP JSON/protobuf | 26 deterministic rules | **yes** | **yes** | **yes** |

## Non-goals

- Replacing a profiling backend, flame-graph UI or continuous profiler.
- Storing profiles, sampling production traffic or performing network ingestion.
- Evaluating semantic quality of symbol names or the statistical validity of a profile.
- Implementing every future OTLP field before it is ratified; unknown fields are reported
  deliberately so schema drift is visible instead of silent.

## Success criteria

- A clean OTLP Profiles fixture produces zero findings in both JSON and protobuf form.
- Every one of the 26 rules has at least one adversarial test that fails for the right
  reason.
- The same fixture yields identical findings whether supplied as protojson or protobuf.
- The CLI exits `0` only for a clean document (or warning-only without `--strict`), `1` for
  a failing verdict, and `2` for undecodable or over-limit input.
- SARIF output validates as JSON and carries rule metadata, levels, locations and stable
  fingerprints.
- The full quality suite passes with zero ruff findings and zero semgrep `p/default`
  findings.

## Release thesis

Profiles are the newest OpenTelemetry signal and the one with the most index-based
indirection. The ecosystem is adding producers and backends faster than it is adding
neutral contract tests. A small, sharp, offline oracle released now can become the common
pre-ingest gate for that transition — and it can do so without competing with the platforms
it validates.

— **Baysöz Labs** `<baysozlabs@proton.me>`
