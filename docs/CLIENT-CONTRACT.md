# Client Contract Specification (`v1`)

`crates/cn-client` defines the shared JSON contract consumed by `bins/cn` (`cn profile inspect` and `cn rules explain`) and native host clients (`crates/cn-ffi`, `apps/apple`, and `apps/android`).

## 1. Design Principles

1. **Single Rust Source of Truth**: Profile size limits, SHA-256 identity hashing, format parsing, rule evaluation, and error classification live in `cn-client` rather than being duplicated in Swift, Kotlin, or CLI wrappers.
2. **Untruncated, Redacted Responses**: Proxy node and group names are returned in full UTF-8 without fixed C buffer truncation. Parse and validation failures return structured category codes without echoing raw profile lines or credentials.
3. **Explicit Observation Origin**: Offline static evaluations set `"origin": "offline_profile"` so UIs and scripts never confuse static rule predictions with live runtime telemetry.

## 2. Offline Profile Envelope (`schema_version = 1`)

Both `cn_client::inspect(format, bytes, query)` and C ABI `cn_profile_inspect_json(...)` emit a UTF-8 JSON object:

```json
{
  "schema_version": 1,
  "origin": "offline_profile",
  "status": "ok",
  "profile_id": "85c9f01188f2e92ef20e072fda95360f16f18512c762816d5624b27617fce489",
  "counts": {
    "nodes": 0,
    "groups": 1,
    "rules": 2
  },
  "decision": {
    "status": "matched",
    "rule_index": 0,
    "kind": "DOMAIN",
    "target": "route-group-with-a-name-longer-than-sixty-four-bytes-for-client-replay"
  },
  "error": null
}
```

### Field Semantics

| Field | Type | Description |
|---|---|---|
| `schema_version` | `u32` | Contract version (`1`). |
| `origin` | `string` | `"offline_profile"` for static byte evaluation (no DNS lookup, socket I/O, or live session state). |
| `status` | `"ok" \| "error"` | Overall outcome. In `cn`, `"error"` exits with a nonzero status code after writing the JSON envelope to `stdout`. |
| `profile_id` | `string \| null` | Lowercase hex SHA-256 of the exact input byte slice when `1 <= len <= 8 MiB`; `null` when empty or oversized. |
| `counts` | `object \| null` | `{ "nodes", "groups", "rules" }` excluding built-in `DIRECT`, `REJECT`, and `REJECT-DROP` pseudo-nodes; `null` before successful parse. |
| `decision` | `object \| null` | Present when a destination query succeeds (`"matched"`, `"needs_address"`, or `"no_match"`); `null` for summary-only inspection or errors. |
| `error` | `object \| null` | `{ "category": "<code_string>" }` when `status == "error"`; `null` when `status == "ok"`. |

### Input Bounds & Error Categories

- **Maximum profile size**: `MAX_PROFILE_BYTES = 8_388_608` (8 MiB, `CN_MAX_PROFILE_BYTES` in `cn_profile.h`).
- **Supported formats**: `"clash"` (`CN_FORMAT_CLASH = 0`), `"surge"` (`CN_FORMAT_SURGE = 1`), `"singbox"` (`CN_FORMAT_SINGBOX = 2`).
- **Destination query bounds**: 1–255 UTF-8 bytes, no whitespace or control characters; numeric IP literals populate `Query.destination`, hostnames populate `Query.domain`.

| Category | Condition |
|---|---|
| `empty_profile` | Input length is `0` bytes. |
| `input_too_large` | Input length exceeds `8 MiB` (`profile_id` is omitted so oversized streams are never hashed in full). |
| `invalid_encoding` | Input is not valid UTF-8. |
| `unsupported_format` | Format identifier is not `clash`, `surge`, or `singbox`. |
| `invalid_profile` | Profile syntax, node/group schema, or rule compilation failed. |
| `unsupported_mode` | Rule query requested against a profile whose `mode` is not `rule`. |
| `invalid_query` | Destination host is empty, exceeds 255 bytes, contains control/whitespace characters, or specifies an unsupported network. |

## 3. Standalone Compiled `CNRB` Query

When querying a precompiled `CNRB` v1 binary rule blob without raw source profile bytes (`cn rules explain --cnrb <file>` or `cn_cnrb_query_json`), the response is the bare decision object (`{"status":"matched","rule_index":...,"kind":...,"target":...}`, `{"status":"needs_address","rule_index":...}`, or `{"status":"no_match"}`) after verifying the `CNRB` header and SHA-256 payload digest.

## 4. Shared Cross-Platform Replay Fixture

[`fixtures/client-contract/cases.json`](../fixtures/client-contract/cases.json) is replayed identically across:
- Rust workspace unit tests (`crates/cn-client`),
- Desktop CLI process tests on Linux and Windows (`bins/cn/tests/client_contract.rs`),
- macOS Swift-to-Rust C ABI verification (`crates/cn-ffi/ProfileSummarySmoke.swift`).

## 5. Planned `v2` Runtime Extension (Stage S3)

Stage S3 extends `cn-client` with live runtime snapshots (`origin: "live_runtime"`), covering active routing mode (`rule` / `global` / `direct`), engine identity (`rust-native` vs. explicit `direct_edition` compatibility workers), group selections, node RTT/EWMA health metrics, live connection tables, traffic windows, and hop-by-hop `RouteTrace` records.
