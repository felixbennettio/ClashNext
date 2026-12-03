# ClashNext

English · [简体中文](README.zh-CN.md) · [Roadmap](docs/ROADMAP.md) · [Target architecture](docs/ARCHITECTURE.md)

[![Rust and Apple CI on main](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml/badge.svg?branch=main)](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml)

ClashNext is a Rust routing project with native Apple and Android clients. Today you can inspect a profile, explain a route, run a split DNS resolver and relay matched TCP `CONNECT` sessions through an explicit static `SOCKS5` upstream on loopback. The Apple hosts also embed a single-peer WireGuard packet tunnel for one private IPv4 host (`/32`). **Forwarding through the signed system VPN has not been verified on a Mac or iPhone.** Importing a node is not evidence that its protocol can carry traffic.

## Try the CLI

With a built `cn` binary, run these commands against a local profile:

```bash
cn why example.org --profile profile.yaml
```

`why` prints the first matching static rule as JSON without resolving the name. If an IP rule requires an address, pass `--ip`. A minimal profile for this example is `rules: ['DOMAIN,example.org,DIRECT', 'MATCH,REJECT']`.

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

The listener is loopback-only and does not change system DNS. Truncated UDP replies retry over TCP at the same upstream. Encrypted upstreams are rejected, not downgraded. [Windows/Linux process tests](https://github.com/felixbennettio/ClashNext/actions/runs/46868694369).

```bash
cn proxy --profile profile.yaml --listen 127.0.0.1:1080
```

`proxy` binds a loopback SOCKS5 listener and routes TCP `CONNECT` requests using the same ordered rules as `why`. Static `socks5` nodes (with optional username/password), loopback `DIRECT` and `REJECT` are supported; proxy groups, non-loopback `DIRECT` and unimplemented outbound protocols are rejected rather than falling back to direct connections.

## Platform previews

| iPhone simulator | macOS window | Android emulator |
|---|---|---|
| <img src="docs/screenshots/ios-inspector.png" width="200" alt="iPhone profile inspector awaiting a YAML file"> | <img src="docs/screenshots/macos-inspector.png" width="340" alt="macOS profile inspector window"> | <img src="docs/screenshots/android-inspector.png" width="200" alt="Android shows one node, two groups and three rules"> |
| [Open and dismiss picker](https://github.com/felixbennettio/ClashNext/actions/runs/46677643632) | [Launch native app](https://github.com/felixbennettio/ClashNext/actions/runs/46778482216) | [Import through system picker](https://github.com/felixbennettio/ClashNext/actions/runs/46781269543) |

These are profile inspectors. Android has no VPN service yet; Windows and Linux have a CLI, not a desktop GUI. HarmonyOS NEXT is planned.

## Repository and verification

The [workspace](Cargo.toml) contains `cn-ir` (profile import/overrides), `cn-rules` (ordered matching), `cn-dns`, `cn-mesh` (WireGuard), `cn-dataplane` (SOCKS5 loopback listener and static SOCKS5 upstream relay), `cn-ffi` (native interfaces), `cn-sync` (offline vault encryption), and [`bins/cn`](bins/cn). Native apps live in [`apps/apple`](apps/apple) and [`apps/android`](apps/android).

| Workflow | What it verifies | Run history |
|---|---|---|
| [Rust and Apple](.github/workflows/cn-ir.yml) | Workspace tests, Swift ABI, Apple builds, embedded extensions and host startup | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml) |
| [Desktop CLI](.github/workflows/desktop-cli.yml) | Real `cn` commands on Windows and Linux | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/desktop-cli.yml) |
| [Android](.github/workflows/android.yml) | Debug signing, emulator install and YAML import | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/android.yml) |
| [WireGuard interop](.github/workflows/wireguard-interop.yml) | Authenticated echo against an independent Linux kernel peer | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/wireguard-interop.yml) |

Builds, tests and packaging run on GitHub Actions. Screenshots are not installable releases. The [roadmap](docs/ROADMAP.md) separates tested behavior from planned protocols, UI and release gates.

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
