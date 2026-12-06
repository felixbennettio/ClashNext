# Direct Edition TS2021 control helper

`cn_mesh::tail_control::connect` takes the trusted absolute path of this executable and a `ControlConfig`. Build it separately with a supported Go toolchain (minimum 1.24). The Rust workspace and Store builds do not build, bundle or launch this helper by default.

```sh
cd tools/tail-control
go build -mod=readonly -trimpath -o tail-control .
```

Supply the control origin, auth key, dedicated machine private key, native WireGuard node public key, hostname, and any known direct UDP endpoints in `ControlConfig`. Keep the machine key in the application's credential store. The WG private key stays with the userspace WG engine. `connect` passes credentials through the child’s stdin pipe, discards child diagnostics and clears its environment. Set the executable path through trusted local configuration. Profiles must never select it.

The helper fetches `/key?v=115` using the system TLS trust store, upgrades `/ts2021` over verified HTTPS, and authenticates the machine and control server with the upstream `controlbase` implementation. It sends the auth key inside the resulting Noise/HTTP2 registration request. Registration requests an ephemeral node. After authorization it publishes known endpoints and streams uncompressed length-prefixed map responses. The helper opens only outbound control connections and never creates a VPN interface, changes routes or changes DNS settings.

Rust publishes a fresh snapshot through a Tokio watch channel. Apply a snapshot atomically. Discard peer state when the watch value becomes `None` or the channel closes. Reconnect by creating a new session after backoff. Frames are bounded at 4 MiB, with at most 2,048 peers. Link loss, malformed data, identity mismatch and expiry withdraw the snapshot. The parser merges peer replacements, patches, removals, DNSConfig, and named packet filters. `primary_routes` contains the intersection of `PrimaryRoutes` and `AllowedIPs`. `exit_routes` contains control-approved default prefixes. Selecting an exit node is a separate caller decision.

## Current boundary

The snapshot supplies routing candidates and raw filter rules. Forwarding must remain disabled until a consumer enforces the applicable tailnet ACLs. This helper does not implement DERP relaying, disco/STUN, interactive login, tailnet lock, or endpoint roaming. Tailnet-lock maps fail closed. Direct WG requires a reachable endpoint. No Store helper binary, OS VPN or system routing component is included.

The transport depends on upstream `tailscale.com` v1.82.5 under BSD-3-Clause. `go.mod` and `go.sum` pin its independent dependency graph. Preserve upstream license notices when distributing a built helper, including Go runtime and target-specific dependencies.

Run the controlled transport and map tests with `go test -mod=readonly ./...` in this directory and `cargo test -p cn-mesh --features direct_edition tail_control` at the workspace root. An authorized live tailnet with a disposable node and a directly reachable peer is still needed to verify hosted registration, map churn and WG traffic end to end.
