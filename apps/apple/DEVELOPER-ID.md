# macOS Direct Edition signing

`ClashNext-macOS-Direct` packages `io.routeforge.clashnext.direct.tunnel.systemextension` inside `ClashNext-macOS-Direct.app/Contents/Library/SystemExtensions`. Apple requires this packaging when distributing a packet tunnel with Developer ID. [Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)

## Apple team setup

The `macos-notarized-dmg` job uses the existing `routeforge-dev` secrets `APPLE_TEAM_ID`, `APP_STORE_CONNECT_ISSUER_ID`, `APP_STORE_CONNECT_KEY_ID`, and `APP_STORE_CONNECT_PRIVATE_KEY`. The last three belong to the same App Store Connect **team API key** for that Apple Developer Program organization. The key needs Certificates, Identifiers & Profiles access to read or register the two explicit App IDs and enable their capabilities, and must be accepted by `notarytool` for this team's notarization submissions.

| Explicit macOS App ID | Capabilities |
| --- | --- |
| `io.routeforge.clashnext.direct` | Network Extensions with Packet Tunnel and System Extension install |
| `io.routeforge.clashnext.direct.tunnel` | Network Extensions with Packet Tunnel |

The workflow registers the App IDs, `NETWORK_EXTENSIONS` on both, and `SYSTEM_EXTENSION_INSTALL` on the host through the App Store Connect API. In Certificates, Identifiers & Profiles, verify the **Developer ID** distribution capability **Network Extensions / Packet Tunnel** for each ID. An enabled `NETWORK_EXTENSIONS` API capability alone does not establish that the Developer ID entitlement is provisioned. Refresh any profiles created before enabling the capabilities.

- Automatic archive signing needs an **Apple Development** identity and a **Mac App Development** profile for each Direct App ID allowing `packet-tunnel-provider`. Xcode must be able to manage or access the matching development profiles and any Mac registration it requests.
- Developer ID export needs a **Developer ID Application** identity for this team and two **Developer ID** provisioning profiles (`MAC_APP_DIRECT`), one for each explicit App ID. Xcode must be able to use them for export. Each profile must authorize `com.apple.developer.networking.networkextension` with `packet-tunnel-provider-systemextension`. The profile must match the Team ID and App ID of its bundle. The final host signature also carries `com.apple.developer.system-extension.install`.
- The workflow uses Xcode automatic export with the existing team key. Apple separately controls access to **Cloud Managed Developer ID Application**. The Account Holder has this access and can grant the permission to Admin users in App Store Connect under **Users and Access**. The organization must verify that Apple also allows this exact team API key to use the cloud-managed identity in headless `xcodebuild`. A key that works for TestFlight, provisioning API calls, or notarization alone does not demonstrate that access. The baseline CI denial blocks this export until the team has a supported credential path. [Apple cloud-managed certificates](https://developer.apple.com/help/account/certificates/cloud-managed-certificates/) · [Developer ID profiles](https://developer.apple.com/help/account/provisioning-profiles/create-a-developer-id-provisioning-profile/)

For a cloud-signing denial, send the Xcode error to the Account Holder to verify the existing key's eligibility and the two Developer ID profiles. The workflow uses only the four existing secrets. A manual signing path would require a team Developer ID Application certificate **and its private key** plus both matching Developer ID profiles on an authorized signing machine. The ASC `.p8` key cannot serve as that identity. The workflow has no manual signing fallback with the available credentials.

## Install and verify

CI checks both `arm64` and `x86_64` in the Rust archive, app, and extension. It checks Developer ID signatures, Team ID, hardened runtime, timestamps, and the embedded profiles and entitlements before packaging. The DMG artifact is published only after `notarytool` returns `Accepted` and the stapled ticket validates. [Apple notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)

On a Mac with a fresh install, drag the app to `/Applications`, launch it, load a profile, and start **System Tunnel** from ClashNext. Approve the network extension in System Settings if prompted, then approve the VPN configuration. If macOS requests a reboot, restart and try again. Verify `systemextensionsctl list` shows `io.routeforge.clashnext.direct.tunnel` for the expected team, then check connection, traffic, and stop/reconnect. The Direct Edition sends the selected profile in the app-initiated VPN start request because a system extension cannot read the user's data-protection Keychain. Start the tunnel from ClashNext after loading a profile. Starts from System Settings or on demand lack that profile.
