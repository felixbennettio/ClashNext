# ClashNext for Linux

The iced application runs a loopback HTTP/SOCKS proxy in the window process. Start `./clashnext-linux` and point your proxy client at the address on **Status**. The bundled policy rejects traffic until you choose another member or load a profile. `--profile PATH` reads Clash YAML, Surge `.conf`, or sing-box `.json`. `--listen 127.0.0.1:PORT` selects a fixed port. `--dark` opens the dark instrument theme.

**Routing** switches Rule, Global, and Direct mode and selects policy group members. Enter an HTTP(S) URL and press **Measure** on a node to collect its local handshake and end-to-end timings. EWMA comes from runtime samples. Supply an optional exit URL returning an IP address or supported IP JSON to observe the exit through the selected node. Missing measurements stay unmeasured. **Connections** traces the current policy for a target or the recorded route of an active session. **Profile** checks a file and optional target offline through `cn-client`. **Apply to window** explicitly replaces this session’s policy.

## Install the headless user service

From the extracted package, run the following under the intended user account. The `install` of the default profile is only needed on first setup.

```sh
install -Dm755 clashnext-linux "$HOME/.local/bin/clashnext-linux"
config=${XDG_CONFIG_HOME:-$HOME/.config}
install -Dm644 clashnext.service "$config/systemd/user/clashnext.service"
test -e "$config/clashnext/profile.yaml" || install -Dm600 default.yaml "$config/clashnext/profile.yaml"
systemctl --user daemon-reload
systemctl --user enable --now clashnext.service
systemctl --user status clashnext.service
```

The unit starts `--headless` on `127.0.0.1:7890` and reads the user’s `clashnext/profile.yaml`. Its journal entry records the mode and listener from the startup v2 snapshot. SIGTERM closes the listener and sessions. Open **User service** for its last queried systemd state and Start, Stop, or Refresh. The dashboard measures the separate in-process listener. For service logs use `journalctl --user -u clashnext.service`. To remove it from login startup, run `systemctl --user disable --now clashnext.service`.

## Build and verify a package

Use Ubuntu 24.04 x86-64. The toolchain and native prerequisites are recorded in `.github/workflows/linux-client.yml`. From `apps/linux`, set `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback` in the environment and run `cargo +stable generate-lockfile` and `cargo +stable update -p idna_adapter --precise 1.2.0`. Then run `cargo +1.82.0 build --release --locked`. To replay an artifact's dependency graph, copy its `Cargo.lock` into `apps/linux` and start at the locked build.

CI runs the user unit, negotiates SOCKS5 and verifies its default rejection. It launches the built window under Xvfb, checks both backgrounds in rendered PNGs, and uploads both captures. `package.sh BINARY THIRD_PARTY.txt OUTPUT_DIRECTORY` uses the source revision timestamp in `SOURCE_DATE_EPOCH`, an external RSA `SIGN_KEY`, and the matching public `SIGN_CERT`. CI generates a temporary self-signed certificate and compares two independent packagings of the same binary, lockfile, inventory and signing inputs byte-for-byte.

Authenticate the signer fingerprint through a trusted channel before accepting a self-signed release. From the downloaded artifact directory, verify the signed SHA-256 manifest, then unpack the checked archive.

```bash
openssl x509 -in signer.pem -noout -fingerprint -sha256
openssl verify -check_ss_sig -CAfile signer.pem signer.pem
openssl dgst -sha256 -verify <(openssl x509 -in signer.pem -pubkey -noout) -signature SHA256SUMS.sig SHA256SUMS
sha256sum -c SHA256SUMS
tar -xzf clashnext-linux-x86_64.tar.gz
```
