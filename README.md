# ClashNext

English · [简体中文](README.zh-CN.md) · [Roadmap](docs/ROADMAP.md) · [Target architecture](docs/ARCHITECTURE.md)

[![Rust and Apple CI on main](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml/badge.svg?branch=main)](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml)

ClashNext is a Rust routing project with native Apple and Android clients. Today you can inspect and convert static Clash/Surge/Sing-box profiles, compile and memory-map `CNRB` v1 binary rule indexes, explain routes, run a split DNS resolver (including `tls://` DNS-over-TLS), and relay matched sessions over a loopback Mixed (`SOCKS5` + `HTTP CONNECT` + plain HTTP) listener through `SOCKS5`, `HTTP(S) CONNECT`, `Trojan`, `Shadowsocks AEAD` (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`), and `VLESS` (TCP/TLS) outbounds with `dialer-proxy` (`detour`) multi-hop chaining, `Select` / `Fallback` / `UrlTest` policy groups, Fake-IP domain recovery, live telemetry, and atomic hot-reload. The Apple hosts also embed a single-peer WireGuard packet tunnel for one private IPv4 host (`/32`). **Forwarding through the signed system VPN has not been verified on a Mac or iPhone.** Importing a node for an unimplemented protocol or transport is not evidence that it can carry traffic.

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
cn proxy --profile profile.yaml --listen 127.0.0.1:1080 --enable-dns --control 127.0.0.1:9091
```

`proxy` binds a loopback Mixed listener (auto-detecting `SOCKS5`, `HTTP CONNECT`, and plain HTTP proxy requests on the same port) and routes sessions using the same ordered rules as `why`. Supported targets are `socks5`, `http` (plain or TLS), `trojan` (TLS), `ss` (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`), `vless` (TCP or TLS), multi-hop `dialer-proxy` (`detour`) chains, `select` / `fallback` / `url-test` policy groups, loopback `DIRECT`, and `REJECT`. With `--enable-dns`, Fake-IP connections recover their original domain and `IP-CIDR` rules resolve on demand along the classified split-DNS route; `--control` serves loopback JSON-line `stats`, `select`, and atomic `reload` commands without dropping active sessions.
## Platform previews

| iPhone simulator | macOS window | Android emulator |
|---|---|---|
| <img src="docs/screenshots/ios-inspector.png" width="200" alt="iPhone profile inspector awaiting a YAML file"> | <img src="docs/screenshots/macos-inspector.png" width="340" alt="macOS profile inspector window"> | <img src="docs/screenshots/android-inspector.png" width="200" alt="Android shows one node, two groups and three rules"> |
| [Open and dismiss picker](https://github.com/felixbennettio/ClashNext/actions/runs/46677643632) | [Launch native app](https://github.com/felixbennettio/ClashNext/actions/runs/46778482216) | [Import through system picker](https://github.com/felixbennettio/ClashNext/actions/runs/46781269543) |

These are profile inspectors. Android has no VPN service yet; Windows and Linux have a CLI, not a desktop GUI. HarmonyOS NEXT is planned.

## Repository and verification

The [workspace](Cargo.toml) contains `cn-ir` (Clash/Surge/Sing-box import, bidirectional conversion, and overrides), `cn-rules` (ordered matching and `CNRB` v1 `memmap2` rule index), `cn-dns` (Fake-IP, split UDP/TCP/DoT DNS), `cn-mesh` (WireGuard), `cn-dataplane` (Mixed SOCKS5+HTTP listener, `dialer-proxy` chaining, policy groups, telemetry, atomic reload, and SOCKS5/HTTP(S)/Trojan/SS-AEAD/VLESS connectors), `cn-ffi` (native interfaces), `cn-sync` (offline vault encryption), and [`bins/cn`](bins/cn). Native apps live in [`apps/apple`](apps/apple) and [`apps/android`](apps/android).

| Workflow | What it verifies | Run history |
|---|---|---|
| [Rust and Apple](.github/workflows/cn-ir.yml) | Workspace tests, Swift ABI, Apple builds, embedded extensions and host startup | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml) |
| [Desktop CLI](.github/workflows/desktop-cli.yml) | Real `cn` commands on Windows and Linux | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/desktop-cli.yml) |
| [Android](.github/workflows/android.yml) | Debug signing, emulator install and YAML import | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/android.yml) |
| [WireGuard interop](.github/workflows/wireguard-interop.yml) | Authenticated echo against an independent Linux kernel peer | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/wireguard-interop.yml) |

Builds, tests and packaging run on GitHub Actions. Screenshots are not installable releases. The [roadmap](docs/ROADMAP.md) separates tested behavior from planned protocols, UI and release gates.

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
