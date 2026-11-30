# Security policy

**`baysoz-profilecanon`** · Baysöz Labs `<baysozlabs@proton.me>`

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | yes |
| < 1.0 | no |

## Reporting a vulnerability

Email **baysozlabs@proton.me** with:

- a description of the issue and its impact;
- a minimal reproducer or malicious payload (do not include real credentials);
- affected version and platform;
- any suggested remediation.

Please do not open a public issue before a fix or coordinated disclosure date is agreed.
Baysöz Labs aims to acknowledge reports within five business days.

## Threat model

`profilecanon` parses untrusted OTLP Profiles payloads in CI and developer workstations.
The relevant threats are:

1. **Resource exhaustion** from oversized inputs or deeply nested messages.
2. **Parser memory-safety bugs** in the protobuf wire path.
3. **Unexpected execution** through input-controlled code paths.
4. **Report injection** through attacker-controlled paths or messages.
5. **Supply-chain compromise** of the build or CI toolchain.
6. **Silent schema drift** where a malformed document is accepted without evidence.

## Controls

- **Input limit:** 64 MiB compiled default, enforced before decoding; the CLI exposes
  `--max-bytes` to lower it.
- **Nesting limit:** 64 message levels in both decoders (`PRF026`).
- **Bounded wire parsing:** length-delimited fields must fit inside the input; varints are
  capped at 10 bytes; fixed-width fields require enough remaining bytes; groups and field
  number zero are rejected.
- **No dynamic execution:** no `eval`, `exec`, `pickle`, `yaml.load`, dynamic imports from
  input, shelling out or subprocess creation.
- **No network:** no HTTP, DNS, sockets, telemetry or local model calls.
- **Deterministic output:** findings are sorted; JSON is produced by `json.dumps` with
  explicit keys, never by string concatenation of untrusted values.
- **SARIF validity:** rule IDs come from the static catalog; paths and messages are encoded
  as JSON strings.
- **Supply chain:** CI actions are pinned to commit SHAs; the runtime has zero third-party
  Python dependencies; semgrep `p/default` and ruff `S` rules run on every build.
- **Read-only operation:** the tool only reads the named input (or stdin) and writes to
  stdout/stderr.

## Known non-issues

- A valid profile can contain very large but bounded dictionaries; these are limited by the
  64 MiB input cap, not by a per-table entry count.
- `--max-bytes` cannot raise the cap above the compiled default without a code change; this
  is intentional.
- SARIF paths refer to the input file supplied by the caller; the tool does not resolve or
  fetch them.

## Verification

Every release must pass:

```bash
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

The tribunal run additionally executes the CLI against adversarial payloads and inspects the
output for fabricated or stubbed behaviour.

— **Baysöz Labs** `<baysozlabs@proton.me>`
