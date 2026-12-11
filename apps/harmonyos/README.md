# ClashNext on HarmonyOS NEXT (S5.3)

The Stage application targets API 12 on ARM64. **配置** imports a local Clash YAML profile (1 byte to 8 MiB) into the entry module's private cache. A rejected import preserves the previous profile. **策略** lists the running tunnel’s ordered groups, selected members and available protocol and latency observations. Search members or sort by probe RTT. Manual groups accept selection through the extension. **首页** requests IPv4 VPN start or stop. **连接** lists sampled connections with destinations, byte counts and recorded chains. Inspect a row to trace its connection ID against the running tunnel. The UI and extension exchange selected display fields and session-bound requests through the module’s private cache. The UI expires samples after seven seconds. **首页** retains the last timestamped traffic summary. **更多** evaluates a TCP destination offline using the Rust Contract v2 trace and saves the light, dark or system appearance preference.

The `libclashnext.so` N-API module links the repository's `cn-ffi` static archive. Both the C ABI header and Rust parser come from the workspace. Starting the VPN asks the system to start `ClashNextVpn`. The extension installs an IPv4 default route with MTU 1500 and excludes its own bundle so the Rust engine's outgoing sockets bypass the VPN. The native worker duplicates the system descriptor, passes inbound IP packets to `cn_tun_send_packet`, and writes replies from `cn_tun_recv_packet`. Teardown joins the worker, closes its duplicate and the Rust session, then calls `VpnConnection.destroy()` to release the system descriptor. IPv6 takeover and custom system DNS configuration are outside this implementation.

## Open-toolchain checks

From the repository root, `python3 -I apps/harmonyos/tools/check_project.py` checks the project configuration, Stage entry points, ArkUI navigation, native declarations and N-API registration. The SDK-aware check also reads the VPN declarations packaged with the release.

The `HarmonyOS native client` workflow downloads the OpenHarmony 5.0.0.71 Windows/Linux public SDK from the release's published URL and checks its pinned SHA-256 before extracting the Linux native tools. It resolves an MSRV-compatible dependency graph following the repository CI policy, builds `cn-ffi` with Rust 1.82.0 for `aarch64-unknown-linux-ohos` and links the adapter with the OHOS CMake toolchain. It rejects `direct_edition` in the build graph, verifies an ELF64 AArch64 shared object, checks the consumed Rust exports and N-API registration symbol, and uploads `libclashnext.so`. A green workflow run supplies evidence for those build checks. [OpenHarmony 5.0.0 release and SDK checksums](https://github.com/openharmony/docs/blob/OpenHarmony-5.0.0-Release/en/release-notes/OpenHarmony-v5.0.0-release.md)

## HarmonyOS NEXT debug HAP in GitHub Actions

The manually dispatched `HarmonyOS Debug HAP` workflow runs on `main` using GitHub-hosted `ubuntu-22.04`. Set up the `harmonyos-debug` GitHub environment before adding credentials. Restrict deployment branches to `main`, configure required reviewers, prevent self-review and disable administrator bypass. Define the following values only in that environment.

| Kind | Name | Required value |
| --- | --- | --- |
| Secret | `HARMONY_TOOLCHAIN_URL` | HTTPS download URL reachable from a GitHub-hosted runner for an authorized, untouched Huawei DevEco Linux x64 command-line tools ZIP. Use Huawei's authorized download or an approved private copy that the license permits. |
| Variable | `HARMONY_TOOLCHAIN_SHA256` | Independently established lowercase SHA-256 of that exact official ZIP, calculated from the authorized original or obtained from Huawei. Pin a version that includes the commercial HarmonyOS 5.0.0 API 12 SDK and supports the project model. |
| Variable | `HARMONY_HAP_SIGN_TOOL` | Path relative to the ZIP's `command-line-tools/` directory to the Huawei SDK's `hap-sign-tool.jar`, with `sign-app` code signing and `verify-app`/`verify-profile` support. The archive must also include its Linux Hvigor, OHPM, Node and JBR. |
| Secret | `HARMONY_DEBUG_KEYSTORE_B64` | Base64 of the PKCS#12 keystore containing the ECDSA development private key. |
| Secret | `HARMONY_DEBUG_CERT_CHAIN_B64` | Base64 of the Huawei-issued development application certificate chain in PEM format, leaf first. |
| Secret | `HARMONY_DEBUG_PROFILE_B64` | Base64 of the Huawei-signed development `.p7b` profile for `zone.routeforge.clashnext`. It must be current, contain the signing certificate and authorize the intended device UDIDs. |
| Secret | `HARMONY_DEBUG_KEY_ALIAS` | Alias of the development key in the keystore. |
| Secret | `HARMONY_DEBUG_KEY_PASSWORD` | Password of the development key entry. |
| Secret | `HARMONY_DEBUG_KEYSTORE_PASSWORD` | Password of the PKCS#12 keystore. |

Obtain the vendor toolchain and use Huawei's command-line environment and build instructions. [Download DevEco command-line tools](https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/ide-commandline-get) · [Build with Hvigor](https://developer.huawei.com/consumer/en/doc/harmonyos-guides/ide-hvigor-commandline)

After `HarmonyOS native client` succeeds on the intended `main` commit, dispatch `HarmonyOS Debug HAP` on `main` with that run's `native_run_id`. At dispatch, `main` must still resolve to that same commit. The native run must have succeeded on a push or manual dispatch in this repository and its `clashnext-ohos-arm64-store` artifact must be unexpired and have a GitHub SHA-256 digest. Missing values, an ineligible source run, download or digest errors, and package or signing verification failures stop the job before upload.

After approval, the job verifies the native archive against its GitHub digest, builds the Stage entry HAP in debug mode with Hvigor, and signs it with the development identity. The upload requires successful SDK verification of the HAP signature and embedded profile, the profile's certificate and bundle match, and the packaged ARM64 library to match the verified native artifact byte for byte. The job summary records the native run and artifact IDs and the digests of the native archive and library.

The `clashnext-harmonyos-debug-hap` artifact contains `ClashNext-HarmonyOS-debug.hap`, `SHA256SUMS`, and `hap-proof.json`. The proof contains four strings named `commit`, `run`, `attempt`, and `sha256`. `commit` is the checkout and native run SHA, `run` and `attempt` identify the HAP build, and `sha256` is the signed HAP's digest. The embedded development profile authorizes installation on its registered devices while valid and contains their UDIDs.

## Signed-device verification

1. Use a registered ARM64 HarmonyOS NEXT device with Developer mode enabled and `SystemCapability.Communication.NetManager.Vpn`. Verify the downloaded digest with `sha256sum -c SHA256SUMS` and install with `hdc install ClashNext-HarmonyOS-debug.hap`. For a local Studio build, supply the `target/aarch64-unknown-linux-ohos/release/libcn_ffi.a` from the documented native build and configure local development signing in DevEco Studio.
2. Import a local Clash profile containing a known rule. Verify the node/group/rule counts and the offline trace for a matching destination. Try an invalid or oversized replacement and confirm the previous profile still traces.
3. Request VPN start and exercise system consent, including cancellation. With consent, send IPv4 traffic from a different application. Check both upload and download against a known endpoint and verify that a rejected destination cannot connect. Verify the extension's bundle exclusion on the target OS.
4. Stop via the app and system VPN settings, stop during setup, and restart. Check route restoration, packet worker shutdown and a new timestamped observation. Record SDK/device versions and results with any device evidence.

Device startup, consent, forwarding and teardown require hardware verification. [API 12 VPN declaration](https://github.com/openharmony/interface_sdk-js/blob/OpenHarmony-5.0.0-Release/api/%40ohos.net.vpnExtension.d.ts) · [System descriptor ownership](https://github.com/openharmony/communication_netmanager_ext/blob/OpenHarmony-5.0.0-Release/frameworks/native/netvpnclient/src/networkvpn_client.cpp)
