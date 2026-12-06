# ClashNext

English · [简体中文](README.zh-CN.md) · [Roadmap](docs/ROADMAP.md) · [Target architecture](docs/ARCHITECTURE.md)

[![Rust and Apple CI on main](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml/badge.svg?branch=main)](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml)

ClashNext is a Rust routing project with native Apple and Android clients. Today you can inspect and convert static Clash/Surge/Sing-box profiles, compile and memory-map `CNRB` v1 binary rule indexes, explain routes, run a split DNS resolver (including `tls://` DNS-over-TLS), synchronize zero-knowledge `CNS1` encrypted vaults, and relay matched TCP/UDP sessions over a loopback Mixed (`SOCKS5` + `SOCKS5 UDP ASSOCIATE` + `HTTP CONNECT` + plain HTTP) listener through `SOCKS5` (TCP/UDP), `HTTP(S) CONNECT`, `Trojan` (TCP/UDP over TLS or WSS), `Shadowsocks AEAD` (TCP/UDP, `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`), and `VLESS` (TCP/TLS/WS/HTTPUpgrade) outbounds with `dialer-proxy` (`detour`) multi-hop chaining, `Select` / `Fallback` / `UrlTest` policy groups, Fake-IP domain recovery, live telemetry, atomic hot-reload, and a loopback Clash-compatible HTTP REST controller. The Apple hosts also embed a single-peer WireGuard packet tunnel for one private IPv4 host (`/32`). **Forwarding through the signed system VPN has not been verified on a Mac or iPhone.** Importing a node for an unimplemented protocol or transport is not evidence that it can carry traffic.

## macOS desktop GUI concept preview

[![macOS desktop GUI concept with signal flow, traffic, route inspection and live connections](docs/screenshots/desktop-preview.png)](docs/screenshots/desktop-preview.png)

## Try the CLI

With a built `cn` binary, run these commands against a local profile:

```bash
cn why example.org --profile profile.yaml
cn compile-rules --profile profile.yaml --output rules.cnrb
cn why example.org --cnrb rules.cnrb
cn convert --profile profile.yaml --from clash --to singbox --output config.json
```

`why` prints the first matching static rule as JSON without resolving the name (`--cnrb` evaluates a SHA-256-verified memory-mapped `CNRB` v1 rule blob; `--format` accepts `clash`, `surge`, or `singbox`). `convert` translates static Clash, Surge, or Sing-box profiles into Clash YAML or Sing-box JSON. If an IP rule requires an address, pass `--ip`.
```bash
cn dns --profile profile.yaml
```

For `dns`, supply a supported `dns` section with one numeric `nameserver` and one `direct-nameserver`. For example, with a resolver you control at `127.0.0.1:5353`:

```yaml
dns:
  enable: true
  listen: '127.0.0.1:1053'
  enhanced-mode: redir-host
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
```

The listener is loopback-only and does not change system DNS. Truncated UDP replies retry over TCP at the same upstream; `tls://ip[:port][#sni]` upstreams verify server certificates and never downgrade to plaintext.

```bash
cn proxy --profile profile.yaml --cnrb rules.cnrb --listen 127.0.0.1:1080 --enable-dns --http-controller 127.0.0.1:9090
cn sync push --input profile.yaml --target https://sync.example.org/vault --password-file pass.txt --bearer-token "$TOKEN"
cn sync pull --output profile.yaml --target https://sync.example.org/vault --password-file pass.txt --bearer-token "$TOKEN"
```

`proxy` binds a loopback Mixed listener (auto-detecting `SOCKS5` TCP/UDP, `HTTP CONNECT`, and plain HTTP proxy requests on the same port) and routes sessions using `profile.rules` or a memory-mapped `--cnrb` blob. Supported targets are `socks5` (TCP/UDP), `http` (plain or TLS), `trojan` (TCP/UDP over TLS or `ws`), `ss` (TCP/UDP `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`), `vless` (TCP, TLS, `ws`, or `httpupgrade`), multi-hop `dialer-proxy` (`detour`) chains, `select` / `fallback` / `url-test` policy groups, loopback `DIRECT`, and `REJECT`. `--http-controller` serves loopback Clash-compatible REST endpoints (`/version`, `/proxies`, `/rules`, `/traffic`, `/configs`, `/memory-warning`) protected by constant-time Bearer `secret` verification. `sync` encrypts and authenticates vaults locally (`XChaCha20-Poly1305` + `Argon2id`) before storing or pushing over `https://` with optional `If-Match` concurrency checks.
## Diagnose a profile and update its rules

Run `cn doctor --profile profile.yaml --cnrb rules.cnrb` to parse the profile and verify the compiled rules. Pass `--control 127.0.0.1:9091` to read Fake-IP usage from a proxy started with the same `--control` address. `--dns-name` queries the selected resolver. `--probe-url` measures a complete HTTP(S) probe through the selected `--node`. Direct-edition builds accept a trusted engine path with `--bridge-mihomo`, `--bridge-singbox` or `--bridge-xray` to read its version.

Install a publisher's signed CNRB with `cn update-rules --manifest manifest.json --public-key "$PUBLIC_KEY_HEX" --state-dir rules-state`. Obtain the 32-byte Ed25519 public key separately from the publisher. For HTTPS, replace `--manifest` with `--manifest-url`. Use an app-private `rules-state` directory writable only by trusted processes. The updater verifies the signature and observes the installed slot for ten seconds before committing it.

After the first successful install, run `cn proxy --profile profile.yaml --rule-state-dir rules-state`. Use the same directory for subsequent `update-rules` calls. The proxy polls once per second and applies a committed table to new connections after checking its CNRB digest and every target against the profile’s compiled outbounds. Established TCP streams keep their routes. A failed update leaves the last healthy table in memory. The proxy reports load errors on stderr. After an interrupted activation, the journal identifies the previous committed slot and the next updater repairs the selector. Startup requires a readable, compatible committed slot and an available updater lock.

Both controllers support diagnostics and group selection with live rules. Profile reload requests are rejected to preserve the signed rule source. Live rules are exclusive with `--cnrb` and direct-edition bridge or tail-control helpers. Reserve `--cnrb` for immutable standalone files. Updater slots are reused.

## Platform concept previews

### iOS and Android preview

[![iOS connection overview and Android proxy selection concepts](docs/screenshots/mobile-preview.png)](docs/screenshots/mobile-preview.png)

### TUI preview

[![TUI concept with traffic, route inspection, live connections and keyboard shortcuts](docs/screenshots/tui-preview.png)](docs/screenshots/tui-preview.png)

### CUI preview

[![CUI concept with fuzzy search and latency readings in an interactive node picker](docs/screenshots/cui-preview.png)](docs/screenshots/cui-preview.png)

### CLI preview

[![CLI concept with cn why commands and JSON results from YAML and CNRB rules](docs/screenshots/cli-preview.png)](docs/screenshots/cli-preview.png)

### Current platform verification

| iPhone simulator | macOS window | Android emulator |
|---|---|---|
| [Open and dismiss picker](https://github.com/felixbennettio/ClashNext/actions/runs/46677643632) | [Launch native app](https://github.com/felixbennettio/ClashNext/actions/runs/46778482216) | [Import through system picker](https://github.com/felixbennettio/ClashNext/actions/runs/46781269543) |

These are profile inspectors. Android has no VPN service yet; Windows and Linux have a CLI, not a desktop GUI. HarmonyOS NEXT is planned.

## Repository and verification

The [workspace](Cargo.toml) contains `cn-ir` (Clash/Surge/Sing-box import, bidirectional conversion, and overrides), `cn-rules` (ordered matching and `CNRB` v1 `memmap2` rule index), `cn-dns` (Fake-IP with memory-pressure eviction, split UDP/TCP/DoT DNS), `cn-mesh` (WireGuard), `cn-dataplane` (Mixed SOCKS5+HTTP+UDP listener, L3 IPv4+UDP packet engine, `dialer-proxy` chaining, WS/HTTPUpgrade transports, policy groups, telemetry, atomic reload, loopback HTTP REST controller, and SOCKS5/HTTP(S)/Trojan/SS-AEAD/VLESS connectors), `cn-ffi` (cross-platform runtime/CNRB/split-tunnel C ABI), `cn-sync` (`CNS1` zero-knowledge vault encryption, atomic CAS store, and HTTPS sync), and [`bins/cn`](bins/cn). Native apps live in [`apps/apple`](apps/apple) and [`apps/android`](apps/android).

| Workflow | What it verifies | Run history |
|---|---|---|
| [Rust and Apple](.github/workflows/cn-ir.yml) | Workspace tests, Swift ABI, Apple builds, embedded extensions and host startup | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml) |
| [Desktop CLI](.github/workflows/desktop-cli.yml) | Real `cn` commands on Windows and Linux | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/desktop-cli.yml) |
| [Android](.github/workflows/android.yml) | Debug signing, emulator install and YAML import | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/android.yml) |
| [WireGuard interop](.github/workflows/wireguard-interop.yml) | Authenticated echo against an independent Linux kernel peer | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/wireguard-interop.yml) |

Builds, tests and packaging run on GitHub Actions. Screenshots are not installable releases. The [roadmap](docs/ROADMAP.md) separates tested behavior from planned protocols, UI and release gates.

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
