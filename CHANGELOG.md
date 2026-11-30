# Changelog

All notable changes to **`baysoz-profilecanon`** are documented here.
The format follows Keep a Changelog and the project uses semantic versioning.

Maintained by **Baysöz Labs** `<baysozlabs@proton.me>`.

## [1.0.0] — 2026-11-30

### Added

- Offline OTLP Profiles conformance oracle for the
  `opentelemetry.proto.profiles.v1development` signal.
- Bounded protojson decoder with snake_case/lowerCamelCase aliases, 64-bit string
  integers, strict base64 and unknown-field detection.
- Bounded protobuf wire decoder supporting packed and unpacked repeated fields, fixed64
  timestamps and safe length-delimited parsing.
- Shared canonical model for format-independent validation.
- 26 deterministic rules (`PRF001`–`PRF026`) covering:
  - unknown fields and wire/type mismatches;
  - missing dictionary, invalid zero entries, dangling references, orphans and duplicates;
  - empty samples, values/timestamps shape mismatch, mixed shapes and timestamp windows;
  - profile IDs, sampling periods, sample types, original payload pairing and schema URLs;
  - function identity, mapping ranges, addresses, attribute keys, link IDs and sample identity;
  - empty documents and nesting limits.
- `profilecanon check`, `profilecanon rules` and `profilecanon version` commands.
- Text, JSON and SARIF 2.1.0 reports with stable fingerprints.
- Strict mode, input-format selection and a configurable input-size limit.
- Exit codes: `0` clean, `1` failing verdict, `2` unreadable/undecodable/over-limit input.
- Adversarial JSON fixtures and a generated protobuf parity test suite.
- Enterprise documentation set: market research, architecture, plan, security policy and
  this changelog.
- GitHub Actions CI with pinned actions, pytest, ruff (`E,F,W,S,B`) and semgrep `p/default`.

### Security

- Zero runtime dependencies.
- No network access, subprocesses, dynamic imports or dynamic execution.
- 64 MiB input cap and 64-level nesting cap.
- CI supply-chain actions pinned to full commit SHAs.

### Attribution

- Every public report, `--version`, `--help`, package metadata and license names
  **Baysöz Labs** `<baysozlabs@proton.me>`.

— **Baysöz Labs** `<baysozlabs@proton.me>`
