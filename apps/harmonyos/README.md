# ClashNext on HarmonyOS NEXT (S5.3)

The Stage application targets API 12 on ARM64. **配置** imports a local Clash YAML profile (1 byte to 8 MiB) into the entry module's private cache. A rejected import preserves the previous profile. **策略** lists the running tunnel’s ordered groups, selected members and available protocol and latency observations. Search members or sort by probe RTT. Manual groups accept selection through the extension. **首页** requests IPv4 VPN start or stop. **连接** lists sampled connections with destinations, byte counts and recorded chains. Inspect a row to trace its connection ID against the running tunnel. The UI and extension exchange selected display fields and session-bound requests through the module’s private cache. The UI expires samples after seven seconds. **首页** retains the last timestamped traffic summary. **更多** evaluates a TCP destination offline using the Rust Contract v2 trace and saves the light, dark or system appearance preference.

The `libclashnext.so` N-API module links the repository's `cn-ffi` static archive. Both the C ABI header and Rust parser come from the workspace. Starting the VPN asks the system to start `ClashNextVpn`. The extension installs an IPv4 default route with MTU 1500 and excludes its own bundle so the Rust engine's outgoing sockets bypass the VPN. The native worker duplicates the system descriptor, passes inbound IP packets to `cn_tun_send_packet`, and writes replies from `cn_tun_recv_packet`. Teardown joins the worker, closes its duplicate and the Rust session, then calls `VpnConnection.destroy()` to release the system descriptor. IPv6 takeover and custom system DNS configuration are outside this implementation.

## Open-toolchain checks

From the repository root, `python3 -I apps/harmonyos/tools/check_project.py` checks the project configuration, Stage entry points, ArkUI navigation, native declarations and N-API registration. The SDK-aware check also reads the VPN declarations packaged with the release.

The `HarmonyOS native client` workflow downloads the OpenHarmony 5.0.0.71 Windows/Linux public SDK from the release's published URL and checks its pinned SHA-256 before extracting the Linux native tools. It resolves an MSRV-compatible dependency graph following the repository CI policy, builds `cn-ffi` with Rust 1.82.0 for `aarch64-unknown-linux-ohos` and links the adapter with the OHOS CMake toolchain. It rejects `direct_edition` in the build graph, verifies an ELF64 AArch64 shared object, checks the consumed Rust exports and N-API registration symbol, and uploads `libclashnext.so`. A green workflow run supplies evidence for those build checks. [OpenHarmony 5.0.0 release and SDK checksums](https://github.com/openharmony/docs/blob/OpenHarmony-5.0.0-Release/en/release-notes/OpenHarmony-v5.0.0-release.md)

## HarmonyOS NEXT debug HAP in GitHub Actions

Dispatch `HarmonyOS Debug HAP` with the `native_run_id` of a successful `HarmonyOS native client` push or dispatch in this repository on the same branch and commit. GitHub-hosted Ubuntu downloads the [pinned DevEco CLI ZIP from Huawei Cloud](https://repo.huaweicloud.com/harmonyos/ohpm/5.1.0/), checks its SHA-256 and the native artifact's GitHub digest, and assembles the debug HAP with Hvigor using the bundled compilation SDK. The staged build keeps the project's minimum compatible OS. No HarmonyOS device, GitHub environment, or credentials are needed for this build. The `clashnext-harmonyos-debug-unsigned` artifact contains `ClashNext-HarmonyOS-debug-unsigned.hap` and `SHA256SUMS`; the unsigned HAP is not suitable for installation on a retail phone or inclusion in the test pre-release.

To additionally sign the HAP for registered devices, dispatch on `main` with `sign_for_devices: true`. Before enabling this option, configure the `harmonyos-debug` GitHub environment: restrict deployment branches to `main`, configure required reviewers, prevent self-review and disable administrator bypass. Define these signing credentials only in that environment:

| Kind | Name | Required value |
| --- | --- | --- |
| Secret | `HARMONY_DEBUG_KEYSTORE_B64` | Base64 of the PKCS#12 keystore containing the ECDSA development private key. |
| Secret | `HARMONY_DEBUG_CERT_CHAIN_B64` | Base64 of the Huawei-issued development application certificate chain in PEM format, leaf first. |
| Secret | `HARMONY_DEBUG_PROFILE_B64` | Base64 of the Huawei-signed development `.p7b` profile for `zone.routeforge.clashnext`. It must be current, contain the signing certificate and authorize the intended device UDIDs. |
| Secret | `HARMONY_DEBUG_KEY_ALIAS` | Alias of the development key in the keystore. |
| Secret | `HARMONY_DEBUG_KEY_PASSWORD` | Password of the development key entry. |
| Secret | `HARMONY_DEBUG_KEYSTORE_PASSWORD` | Password of the PKCS#12 keystore. |

Once approved, the signing job uses the output of the Ubuntu build on the same run. It checks the package checksum and verifies the signature, development profile and packaged ARM64 library before upload. [Build with Hvigor](https://developer.huawei.com/consumer/en/doc/harmonyos-guides/ide-hvigor-commandline)

The `clashnext-harmonyos-debug-hap` artifact contains `ClashNext-HarmonyOS-debug.hap`, `SHA256SUMS`, and `hap-proof.json`. The proof contains four strings named `commit`, `run`, `attempt`, and `sha256`. `commit` is the checkout and native run SHA, `run` and `attempt` identify the HAP build, and `sha256` is the signed HAP's digest. The embedded development profile authorizes installation on its registered devices while valid and contains their UDIDs.

## Signed-device verification

1. Use a registered ARM64 HarmonyOS NEXT device with Developer mode enabled and `SystemCapability.Communication.NetManager.Vpn`. Verify the downloaded digest with `sha256sum -c SHA256SUMS` and install with `hdc install ClashNext-HarmonyOS-debug.hap`. For a local Studio build, supply the `target/aarch64-unknown-linux-ohos/release/libcn_ffi.a` from the documented native build and configure local development signing in DevEco Studio.
2. Import a local Clash profile containing a known rule. Verify the node/group/rule counts and the offline trace for a matching destination. Try an invalid or oversized replacement and confirm the previous profile still traces.
3. Request VPN start and exercise system consent, including cancellation. With consent, send IPv4 traffic from a different application. Check both upload and download against a known endpoint and verify that a rejected destination cannot connect. Verify the extension's bundle exclusion on the target OS.
4. Stop via the app and system VPN settings, stop during setup, and restart. Check route restoration, packet worker shutdown and a new timestamped observation. Record SDK/device versions and results with any device evidence.

Device startup, consent, forwarding and teardown require hardware verification. [API 12 VPN declaration](https://github.com/openharmony/interface_sdk-js/blob/OpenHarmony-5.0.0-Release/api/%40ohos.net.vpnExtension.d.ts) · [System descriptor ownership](https://github.com/openharmony/communication_netmanager_ext/blob/OpenHarmony-5.0.0-Release/frameworks/native/netvpnclient/src/networkvpn_client.cpp)
