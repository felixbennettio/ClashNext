# Android instrument

**Status** imports a document through Android’s file picker. Select a `.yaml`/`.yml` Clash profile, `.conf` Surge profile or `.json` sing-box profile up to 8 MiB. Opening another file previews the Rust profile diff. **Apply** replaces the offline profile. Imported bytes remain in process memory. After process death, import the profile again.

**Connect VPN** opens Android’s consent flow. Once authorized, the foreground service establishes a dual-stack interface and passes outbound sockets to `VpnService.protect(fd)` through `cn_tun_open_with_protect`. Disconnect from the app or its service notification. The service stops on revocation and uses `START_NOT_STICKY`. Profile-backed DNS uses the engine’s port-53 interception when enabled. The default Cargo build uses `cn-ffi`’s `store_edition`.

**Routes** predicts a destination from the offline profile without opening a tunnel. During a VPN session it also shows the runtime mode, ordered groups and active connections. Select a connection to trace its recorded ID. **Metrics** displays the runtime’s transport handshake RTT, end-to-end HTTP(S) probe RTT, EWMA and exit observation for each node. Missing measurements are explicit. The current TUN ABI exposes samples through snapshots and has no active probe command. **Logs** shares only aggregate counters, sequence numbers and recognized event types. [Client contract](../../docs/CLIENT-CONTRACT.md)

## CI artifacts and acceptance

The Android workflow builds arm64-v8a and x86_64, checks the C ABI, then installs the debug APK and instrumentation on an API 35 KVM emulator. The scenario imports two synthetic documents, declines and then grants system consent, changes mode and group, and traces a TCP connection to the runner’s loopback echo server through the emulator host alias. It checks the acknowledged payload in both directions and disconnects. Light and dark captures cover the offline profile and live metrics. [Android workflow](../../.github/workflows/android.yml)

On success the `android-inspector` artifact contains `clashnext-android-debug.apk`, `SHA256SUMS`, `profile-{light,dark}.png` and `metrics-{light,dark}.png`. CI checks byte equality when repackaging the same compiled inputs. The `.debug` application ID uses a reproducible, publicly derivable self-signed test certificate. Use this APK on a disposable test device. A release build requires separate signing credentials. Verify the artifact with `sha256sum -c SHA256SUMS` after extraction.

Acceptance still requires a successful workflow run for this revision. On an authorized arm64 device, verify system revocation, notification disconnect, suspend/resume, network handover, dual-stack forwarding and DNS behavior with the intended profile and resolvers. Use a controlled endpoint to validate populated node measurements when the runtime has samples.
