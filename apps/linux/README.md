# ClashNext for Linux

The iced window runs its own loopback HTTP/SOCKS listener. 首页 shows the bound address, real traffic history, the compiled CNRB image size and the most recent observed node exit. Stop closes this listener and its sessions. Start reuses the port. The bundled policy rejects traffic until you select a different member or apply a profile. Use `--listen 127.0.0.1:PORT` or `--profile PATH` to change the startup listener or profile.

策略 selects the routing mode and policy group, searches nodes and sorts measured latency. Enter an HTTP(S) probe URL to collect handshake and end-to-end timings. An optional exit observation endpoint can supply IP and ASN. 连接 displays live sessions and their recorded routes. 配置 previews a Clash YAML, Surge `.conf` or sing-box `.json` against the active profile using the v2 diff. Apply loads exactly the previewed bytes. 高级功能 traces current policy and inspects the DNS/Fake-IP pool. 设置 controls appearance and the separate systemd user service.

The default appearance follows the desktop portal via `gdbus` and falls back to light when unavailable. Select light or dark in 设置, or launch with `--dark`. The native tray uses Ayatana StatusNotifierItem via the distribution’s `/usr/bin/python3`, PyGObject and GTK 3. On Ubuntu install `python3-gi gir1.2-ayatanaappindicator3-0.1 fonts-noto-cjk libglib2.0-bin`. KDE Plasma supplies a tray host. GNOME needs the AppIndicator extension enabled. Tray commands restore the window, open any of the six pages, switch modes, control the user service or quit. Closing the window exits the application. Headless mode starts neither GTK nor iced.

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

The unit starts `--headless` on `127.0.0.1:7890` and reads the user’s `clashnext/profile.yaml`. Its journal entry records the mode and listener from the startup v2 snapshot. SIGTERM closes the listener and sessions. 设置 shows the queried systemd state with Start, Stop, and Refresh controls. For service logs use `journalctl --user -u clashnext.service`. To remove it from login startup, run `systemctl --user disable --now clashnext.service`.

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
