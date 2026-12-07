# Client Contract Specification (`v1` & `v2`)

`crates/cn-client` defines the shared JSON contract consumed by `bins/cn` (`cn profile inspect`, `cn profile diff`, `cn rules explain`, `cn trace`, `cn status`, `cn mode`, `cn groups`, `cn nodes`, `cn connections`, `cn traffic`, and `cn latency`), terminal/desktop controllers, and native host clients (`crates/cn-ffi`, `apps/apple`, and `apps/android`).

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

## 5. Runtime, Route Trace & Profile Diff Contract (`schema_version = 2`)

`cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION = 2` defines three shared, secret-redacted schemas serialized identically across Rust (`crates/cn-client::v2`), CLI (`bins/cn`), loopback controllers (`HttpControllerServer` and `--control`), and C ABI (`crates/cn-ffi`).

### 5.1 Live Runtime Snapshot (`RuntimeSnapshotV2`, `origin = "live_runtime"`)

Returned by `ProxyRuntime::snapshot_v2(tun_active)`, `GET /v2/snapshot`, `--control` `{"op":"snapshot"}`, `cn status --json`, `cn_runtime_snapshot_json(handle)`, and `cn_tun_snapshot_json(handle)`:

- `schema_version`: `2`
- `origin`: `"live_runtime"`
- `status`: `"ok"`
- `sampled_unix_ms`: UTC epoch milliseconds when the snapshot was captured.
- `mode`: `"rule" | "global" | "direct"`
- `engine`: `"rust-native" | "mihomo" | "sing-box" | "xray"`
- `rule_count`: active compiled rule count.
- `takeover`: `{ "proxy_listening", "listen_addr", "tun_active", "network_scope", "dns_enabled", "sniff_enabled", "fake_ip_pool" }` where `fake_ip_pool` reports `{ "ipv4_used", "ipv4_capacity", "ipv6_used", "ipv6_capacity" }` when `SharedDns` is attached.
- `traffic`: `{ "up_bps", "down_bps", "bytes_uploaded", "bytes_downloaded", "history": [{ "unix_sec", "up_bps", "down_bps" }] }` (bounded 60-sample ring).
- `counts`: `{ "active_connections", "total_connections", "direct_connections", "proxied_connections", "rejected_connections" }`.
- `group_order` & `groups`: ordered group names (including `GLOBAL`) mapped to `{ "name", "kind", "now", "all", "url" }`.
- `nodes`: map of outbound proxy nodes with `"protocol"`, `"udp"`, `"dialer_proxy"`, `"active_connections"`, `"success_count"`, `"failure_count"`, `"healthy"`, `"last_error"`, `"last_sample_unix_ms"`, and the **4 locally measurable node metrics**:
  1. `handshake_rtt_ms`: outbound transport/TLS handshake RTT (`Option<u64>`).
  2. `probe_rtt_ms`: active end-to-end HTTP(S) probe RTT (`Option<u64>`).
  3. `ewma_rtt_ms` (plus `last_rtt_ms`): passive/active EWMA latency (`Option<u64>`).
  4. `exit_observation`: `{ "exit_ip", "country_code", "asn", "observed_unix_ms" }` (`Option<ExitObservation>`, IP-validated so arbitrary upstream bodies are never echoed).
- `connections`: active sessions with real-time per-session `upload_bps` and `download_bps`, cumulative `upload`/`download`, `rule`, `rule_index`, `rule_kind`, `dns_status` (`"fake_ip_recovered" | "dns_resolved" | "numeric_ip" | "domain_passthrough"`), and `chains`.
- `events`: bounded ring (max 128) of `{ "seq", "unix_ms", "kind", "subject", "detail" }` (`mode_changed`, `group_selected`, `profile_reloaded`, `rules_updated`, `node_failure`, `probe_completed`, `dns_error`, `memory_warning`) with credentials, UUIDs, PSKs, and bearer tokens stripped.

### 5.2 Hop-by-Hop Route Trace (`RouteTraceV2`)

Shared by `cn_client::trace_offline_with_assets` (`origin = "offline_profile"`, CLI badge `[ESTIMATED / 预计]`) and `ProxyRuntime::trace_live` / `GET /v2/trace` / `--control` `{"op":"trace"}` / `cn_runtime_trace_json` (`origin = "live_runtime"`, CLI badge `[OBSERVED / 已观测]`):

- `input`: `{ "target", "domain", "ip", "port", "network", "process", "connection_id" }`.
- `mode`: `"rule" | "global" | "direct"`.
- `dns_step`: `{ "status", "recovered_domain", "mapped_fake_ip", "resolved_ip" }`. Live target traces inspect the Fake-IP pool via side-effect-free peek helpers without allocating new Fake-IP entries; tracing by `--id <CONN_ID>` reconstructs the exact observed session route.
- `rule_step`: `{ "status": "matched" | "needs_address" | "no_match" | "bypassed_by_mode", "rule_index", "kind", "target" }`.
- `group_hops`: ordered `[{ "group", "kind", "selected" }]` hops from initial group target to leaf outbound.
- `outbound_chain`: ordered `dialer_proxy` hops from entry proxy to exit proxy (`[{ "node", "protocol", "healthy", "rtt_ms", "ewma_rtt_ms" }]`, zero credentials).
- `final_action`: `"direct" | "reject" | "reject_drop" | "proxy" | null`.

### 5.3 Static Profile Diff (`ProfileDiffV2`, `origin = "offline_profile"`)

Returned by `cn_client::diff_profiles(old_format, old_bytes, new_format, new_bytes, sample_targets)` and `cn profile diff --json`:

- `old_profile_id`, `new_profile_id`, `old_mode`, `new_mode`, `mode_changed`.
- `nodes`: `{ "added", "removed", "changed", "unchanged_count" }` (secret-redacted).
- `groups`: `{ "added", "removed", "changed", "unchanged_count" }` (membership, default selection, and order diffs).
- `rules`: `{ "old_count", "new_count", "equal", "order_changed", "added_lines", "removed_lines" }`.
- `evaluated_targets` & `target_changes`: sample targets whose matched rule, outbound hop chain, or `final_action` changed between the two profiles.

### 5.4 Controller & C ABI Surface (`v2`)

| Surface | Operation | Description |
|---|---|---|
| HTTP REST | `GET /v2/snapshot` | Full `RuntimeSnapshotV2` (`tun_active = false`). |
| HTTP REST | `GET /v2/trace?target=...&ip=...&port=...&network=...&process=...&id=...` | Live `RouteTraceV2` for a target or active connection ID. |
| HTTP REST | `POST /v2/probe` | Detailed probe (`handshake_rtt_ms`, `delay_ms`, optional `exit_url` exit-IP observation) for one `target` or all proxy nodes. |
| `--control` JSON-line | `{"op":"snapshot"}`, `{"op":"trace",...}`, `{"op":"probe",...}`, `{"op":"connections"}`, `{"op":"close_connection",...}` | Loopback control socket equivalents consumed by `cn status`, `cn trace`, `cn latency`, `cn mode`, `cn groups`, `cn nodes`, `cn connections`, and `cn traffic`. |
| `cn-ffi` C ABI | `cn_runtime_snapshot_json`, `cn_runtime_trace_json`, `cn_tun_snapshot_json` | Owned NUL-terminated UTF-8 JSON pointers released via `cn_json_free` (`cn_tun_snapshot_json` sets `tun_active: true`). |
