# Direct Edition TS2021 control helper

`cn_mesh::tail_control::connect` takes the trusted absolute path of this executable and a `ControlConfig`. Build it separately with a supported Go toolchain (minimum 1.24). The Rust workspace and Store builds do not build, bundle or launch this helper by default.

```sh
cd tools/tail-control
go build -mod=readonly -trimpath -o tail-control .
```

Supply the control origin, auth key, dedicated machine private key, native WireGuard node public key, hostname, and any known direct UDP endpoints in `ControlConfig`. Keep the machine key in the application's credential store. The WG private key stays with the userspace WG engine. `connect` passes credentials through the child’s stdin pipe, discards child diagnostics and clears its environment. Set the executable path through trusted local configuration. Profiles must never select it.

The helper fetches `/key?v=115` using the system TLS trust store, upgrades `/ts2021` over verified HTTPS, and authenticates the machine and control server with the upstream `controlbase` implementation. It sends the auth key inside the resulting Noise/HTTP2 registration request. Registration requests an ephemeral node. After authorization it publishes known endpoints and streams uncompressed length-prefixed map responses. The helper opens only outbound control connections and never creates a VPN interface, changes routes or changes DNS settings.

Rust publishes a fresh snapshot through a Tokio watch channel. Apply a snapshot atomically. Discard peer state when the watch value becomes `None` or the channel closes. Reconnect by creating a new session after backoff. Frames are bounded at 4 MiB, with at most 2,048 peers. Link loss, malformed data, identity mismatch and expiry withdraw the snapshot. The parser merges peer replacements, patches, removals, DNSConfig, and named packet filters. `primary_routes` contains the intersection of `PrimaryRoutes` and `AllowedIPs`. `exit_routes` contains control-approved default prefixes. Selecting an exit node is a separate caller decision.

## Running `cn proxy serve`

Build `cn` with `--features direct_edition`. Use a trusted absolute helper path when starting a profile that routes to a `tailscale` node.

```sh
cn proxy serve --profile profile.yaml --tail-control /absolute/path/to/tail-control --enable-dns
```

The node needs an `auth-key`. The CLI creates fresh machine and WireGuard keys for one ephemeral registration. TCP is available by default. Add `udp: true` for UDP, `accept-routes: true` for control-approved primary subnets and `exit-node: <stable-id>` for an approved exit. The Rust stack uses the assigned overlay IPv4 and optional IPv6 address. It selects the first usable numeric endpoint for each peer. This outbound-only mode advertises no local endpoint and requires a directly reachable peer.

MagicDNS answers come from the current authenticated map when control enables MagicDNS and the name falls within the configured `x-clashnext-magic-domain`. Other hostnames on a Tailscale outbound fail closed. The shared DNS listener returns zero-TTL A/AAAA records. ACL checks match the source address, destination address, port and IP protocol. Unsupported filter rules grant no access. Each replacement map closes the previous generation’s flows. Restart `cn proxy serve` to register again after loss of control. The CLI supports one routed tailnet per process.

## Current boundary

The snapshot supplies routing candidates and raw filter rules. Forwarding must remain disabled until a consumer enforces the applicable tailnet ACLs. This helper does not implement DERP relaying, disco/STUN, interactive login, tailnet lock, or endpoint roaming. Tailnet-lock maps fail closed. Direct WG requires a reachable endpoint. No Store helper binary, OS VPN or system routing component is included.

The transport depends on upstream `tailscale.com` v1.82.5 under BSD-3-Clause. `go.mod` and `go.sum` pin its independent dependency graph. Preserve upstream license notices when distributing a built helper, including Go runtime and target-specific dependencies.

Run the controlled transport and map tests with `go test -mod=readonly ./...` in this directory and `cargo test -p cn-mesh --features direct_edition tail_control` at the workspace root. An authorized live tailnet with a disposable node and a directly reachable peer is still needed to verify hosted registration, map churn and WG traffic end to end.
