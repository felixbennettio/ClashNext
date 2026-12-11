# macOS Direct Edition signing

`ClashNext-macOS-Direct` packages `io.routeforge.clashnext.direct.tunnel.systemextension` inside `ClashNext-macOS-Direct.app/Contents/Library/SystemExtensions`. Apple requires this packaging when distributing a packet tunnel with Developer ID. [Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)

## Apple team setup

The `macos-notarized-dmg` job uses the existing `routeforge-dev` secrets `APPLE_TEAM_ID`, `APP_STORE_CONNECT_ISSUER_ID`, `APP_STORE_CONNECT_KEY_ID`, and `APP_STORE_CONNECT_PRIVATE_KEY`. The last three belong to the same App Store Connect **team API key** for that Apple Developer Program organization. The key needs Certificates, Identifiers & Profiles access to read or register the two explicit App IDs and enable their capabilities, and must be accepted by `notarytool` for this team's notarization submissions.

| Explicit macOS App ID | Capabilities |
| --- | --- |
| `io.routeforge.clashnext.direct` | Network Extensions with Packet Tunnel and System Extension install |
| `io.routeforge.clashnext.direct.tunnel` | Network Extensions with Packet Tunnel |

The workflow registers the App IDs, `NETWORK_EXTENSIONS` on both, and `SYSTEM_EXTENSION_INSTALL` on the host through the App Store Connect API. Dispatch `Apple Notarized DMG and TestFlight` with `macos_profiles_only: true` to use the same team key to list existing Developer ID Application certificates and create or reuse the two `MAC_APP_DIRECT` profiles through Apple's [Profiles API](https://developer.apple.com/documentation/appstoreconnectapi/profiles). This mode checks the matching team, bundle, certificate, expiry and `packet-tunnel-provider-systemextension` entitlement without building, signing, creating certificates or publishing artifacts.

- `macos_build_only: true` compiles and verifies the unsigned Universal Release app and its embedded system extension. It does not register a Mac or use an Apple Development certificate or profile.
- For a notarized DMG, add `MACOS_DEVELOPER_ID_P12_B64` (Base64 of the authorized Developer ID Application PKCS#12, including the private key and certificate) and `MACOS_DEVELOPER_ID_P12_PASSWORD` to the protected `routeforge-dev` Actions environment. Restrict the environment to trusted main and release-tag builds and require approval for production signing where supported. Reuse the existing identity if available. Do not send passwords or identity files in chat, logs, or source control. The ASC `.p8` key authenticates API requests; it cannot sign the executable. [Apple Developer Tools Engineering on ASC cloud signing](https://developer.apple.com/forums/thread/776036)
- The workflow matches the imported certificate to the team certificate returned by the ASC API, then creates or reuses only the two matching `MAC_APP_DIRECT` profiles. It embeds them in the unsigned app and system extension and signs inside out with Developer ID, a trusted timestamp and the hardened runtime. The final host signature also carries `com.apple.developer.system-extension.install`.
- The runner deletes the temporary keychain, `.p8`, decoded identity and profiles regardless of the build result. Neither the build-only nor profiles-only mode uploads a release artifact.

## Install and verify

CI checks both `arm64` and `x86_64` in the Rust archive, app, and extension. It checks Developer ID signatures, Team ID, hardened runtime, timestamps, and the embedded profiles and entitlements before packaging. The DMG artifact is published only after `notarytool` returns `Accepted` and the stapled ticket validates. [Apple notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)

On a Mac with a fresh install, drag the app to `/Applications`, launch it, load a profile, and start **System Tunnel** from ClashNext. Approve the network extension in System Settings if prompted, then approve the VPN configuration. If macOS requests a reboot, restart and try again. Verify `systemextensionsctl list` shows `io.routeforge.clashnext.direct.tunnel` for the expected team, then check connection, traffic, and stop/reconnect. The Direct Edition sends the selected profile in the app-initiated VPN start request because a system extension cannot read the user's data-protection Keychain. Start the tunnel from ClashNext after loading a profile. Starts from System Settings or on demand lack that profile.
