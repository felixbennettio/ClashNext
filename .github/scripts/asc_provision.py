#!/usr/bin/env python3
"""App Store Connect ephemeral provisioning helper for ClashNext CI.

Security invariants:
- Reads private key material strictly from environment variables or 0600 files.
- Never logs private keys, CSR bodies, JWTs, or certificate DER payloads.
- Mints short-lived (15-minute) ES256 JWTs in memory using `cryptography`.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

ASC_BASE_URL = "https://api.appstoreconnect.apple.com/v1"
APP_GROUP_ID = "group.zone.routeforge.clashnext"

HOST_ID = "io.routeforge.clashnext"
APPLE_BUNDLES = [
    (HOST_ID, "Clash Next", "UNIVERSAL"),
    (f"{HOST_ID}.tunnel", "Clash Next Packet Tunnel", "UNIVERSAL"),
]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def normalize_p8_pem(raw_secret: str) -> bytes:
    cleaned = raw_secret.strip()
    if not cleaned:
        raise ValueError("APP_STORE_CONNECT_PRIVATE_KEY is empty")
    if "\\n" in cleaned and "BEGIN PRIVATE KEY" in cleaned:
        cleaned = cleaned.replace("\\n", "\n")
    if "-----BEGIN PRIVATE KEY-----" in cleaned:
        pem_bytes = (cleaned + "\n").encode("utf-8")
    else:
        compact = "".join(cleaned.split())
        decoded = base64.b64decode(compact, validate=False)
        if b"-----BEGIN PRIVATE KEY-----" in decoded:
            pem_bytes = decoded if decoded.endswith(b"\n") else decoded + b"\n"
        else:
            # Raw PKCS#8 DER base64 body without PEM armor
            wrapped = "\n".join(compact[i : i + 64] for i in range(0, len(compact), 64))
            pem_bytes = f"-----BEGIN PRIVATE KEY-----\n{wrapped}\n-----END PRIVATE KEY-----\n".encode("ascii")

    loaded = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(loaded, ec.EllipticCurvePrivateKey):
        raise ValueError("App Store Connect key must be an EC P-256 private key")
    return pem_bytes


def write_secret_file(path: pathlib.Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content)
    finally:
        os.close(fd)


def mint_asc_jwt(issuer_id: str, key_id: str, p8_path: pathlib.Path) -> str:
    pem_bytes = p8_path.read_bytes()
    private_key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise RuntimeError("Invalid EC private key for ASC JWT")

    now = int(time.time())
    header = {"alg": "ES256", "kid": key_id, "typ": "JWT"}
    payload = {
        "iss": issuer_id,
        "iat": now,
        "exp": now + 900,
        "aud": "appstoreconnect-v1",
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        + "."
        + _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    )
    der_sig = private_key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r_val, s_val = decode_dss_signature(der_sig)
    raw_sig = r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")
    return f"{signing_input}.{_b64url(raw_sig)}"


class AscClient:
    def __init__(self, token: str) -> None:
        self._token = token

    def request(
        self,
        method: str,
        endpoint: str,
        payload: dict[str, Any] | None = None,
        allow_statuses: tuple[int, ...] = (200, 201, 204),
    ) -> tuple[int, dict[str, Any]]:
        url = endpoint if endpoint.startswith("https://") else f"{ASC_BASE_URL}{endpoint}"
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                status = resp.getcode()
                raw = resp.read()
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
                return status, parsed
        except urllib.error.HTTPError as err:
            status = err.code
            raw = err.read()
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                parsed = {}
            if status in allow_statuses:
                return status, parsed
            errors = parsed.get("errors") or []
            codes = ",".join(str(e.get("code", "ERR")) for e in errors if isinstance(e, dict))
            raise RuntimeError(f"ASC {method} {endpoint} failed with HTTP {status} ({codes or 'no-code'})") from None


def write_github_output(key: str, value: str) -> None:
    out_file = os.environ.get("GITHUB_OUTPUT")
    if out_file:
        with open(out_file, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def ensure_bundle_ids(client: AscClient, specs: list[tuple[str, str, str]]) -> dict[str, str]:
    ids_by_identifier: dict[str, str] = {}
    for identifier, name, platform in specs:
        query = urllib.parse.urlencode({"filter[identifier]": identifier})
        _, data = client.request("GET", f"/bundleIds?{query}")
        matches = [
            item
            for item in (data.get("data") or [])
            if item.get("attributes", {}).get("identifier") == identifier
        ]
        if matches:
            bundle_resource_id = matches[0]["id"]
            print(f"Verified existing Bundle ID: {identifier}", flush=True)
        else:
            status, created = client.request(
                "POST",
                "/bundleIds",
                payload={
                    "data": {
                        "type": "bundleIds",
                        "attributes": {
                            "identifier": identifier,
                            "name": name,
                            "platform": platform,
                        },
                    }
                },
                allow_statuses=(201, 409),
            )
            if status == 409:
                _, retry_data = client.request("GET", f"/bundleIds?{query}")
                bundle_resource_id = retry_data["data"][0]["id"]
            else:
                bundle_resource_id = created["data"]["id"]
            print(f"Registered Bundle ID: {identifier}", flush=True)

        ids_by_identifier[identifier] = bundle_resource_id
        for cap_type in ("APP_GROUPS", "NETWORK_EXTENSIONS"):
            try:
                client.request(
                    "POST",
                    "/bundleIdCapabilities",
                    payload={
                        "data": {
                            "type": "bundleIdCapabilities",
                            "attributes": {"capabilityType": cap_type, "settings": []},
                            "relationships": {
                                "bundleId": {"data": {"type": "bundleIds", "id": bundle_resource_id}}
                            },
                        }
                    },
                    allow_statuses=(201, 409),
                )
            except RuntimeError as cap_err:
                print(f"::notice::Capability {cap_type} on {identifier}: {cap_err}", flush=True)

    return ids_by_identifier


def generate_key_and_csr(temp_dir: pathlib.Path, keychain_path: pathlib.Path) -> str:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_file = temp_dir / "signing_key.pem"
    write_secret_file(key_file, key_pem)

    subprocess.run(
        [
            "security",
            "import",
            str(key_file),
            "-k",
            str(keychain_path),
            "-P",
            "",
            "-T",
            "/usr/bin/codesign",
            "-T",
            "/usr/bin/security",
            "-T",
            "/usr/bin/productbuild",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COMMON_NAME, "ClashNext Ephemeral CI Signing"),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RouteForge"),
                ]
            )
        )
        .sign(private_key, hashes.SHA256())
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")
    csr_body = "".join(
        line.strip() for line in csr_pem.splitlines() if not line.startswith("-----")
    )
    return csr_body


def find_codesign_identity(keychain_path: pathlib.Path, prefix: str) -> str | None:
    proc = subprocess.run(
        ["security", "find-identity", "-v", "-p", "codesigning", str(keychain_path)],
        check=False,
        capture_output=True,
        text=True,
    )
    for line in proc.stdout.splitlines():
        if prefix in line:
            parts = line.strip().split()
            if len(parts) >= 2 and len(parts[1]) == 40:
                return parts[1]
    return None


def import_certificate_der(
    cert_b64: str,
    temp_dir: pathlib.Path,
    keychain_path: pathlib.Path,
    label: str,
) -> None:
    der_bytes = base64.b64decode(cert_b64)
    cer_path = temp_dir / f"{label}.cer"
    write_secret_file(cer_path, der_bytes)
    subprocess.run(
        [
            "security",
            "import",
            str(cer_path),
            "-k",
            str(keychain_path),
            "-T",
            "/usr/bin/codesign",
            "-T",
            "/usr/bin/security",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def cmd_write_p8(args: argparse.Namespace) -> int:
    raw_secret = os.environ.get("APP_STORE_CONNECT_PRIVATE_KEY", "")
    pem_bytes = normalize_p8_pem(raw_secret)
    out_path = pathlib.Path(args.output)
    write_secret_file(out_path, pem_bytes)
    print("Prepared ASC signing key", flush=True)
    return 0


def cmd_provision_macos(args: argparse.Namespace) -> int:
    keychain = pathlib.Path(args.keychain)
    temp_dir = pathlib.Path(args.temp_dir)
    token = mint_asc_jwt(args.issuer_id, args.key_id, pathlib.Path(args.p8_path))
    client = AscClient(token)

    ensure_bundle_ids(client, APPLE_BUNDLES)

    existing_hash = find_codesign_identity(keychain, "Developer ID Application:")
    if existing_hash:
        print("Reusing pre-imported Developer ID Application identity in ephemeral keychain", flush=True)
        write_github_output("developer_id_ready", "true")
        write_github_output("developer_id_identity", existing_hash)
        return 0

    csr_content = generate_key_and_csr(temp_dir, keychain)
    status, resp = client.request(
        "POST",
        "/certificates",
        payload={
            "data": {
                "type": "certificates",
                "attributes": {
                    "certificateType": "DEVELOPER_ID_APPLICATION",
                    "csrContent": csr_content,
                },
            }
        },
        allow_statuses=(201, 401, 403, 409, 422),
    )
    if status == 201:
        cert_b64 = resp["data"]["attributes"]["certificateContent"]
        import_certificate_der(cert_b64, temp_dir, keychain, "developer-id-app")
        identity_hash = find_codesign_identity(keychain, "Developer ID Application:")
        if identity_hash:
            print("Provisioned ephemeral Developer ID Application certificate", flush=True)
            write_github_output("developer_id_ready", "true")
            write_github_output("developer_id_identity", identity_hash)
            return 0

    raise RuntimeError(
        f"Developer ID Application identity unavailable after ASC HTTP {status}. "
        "Supply APPLE_DEVELOPER_ID_P12_BASE64 for an existing signing identity."
    )


def existing_app_id(client: AscClient) -> str:
    query = urllib.parse.urlencode({"filter[bundleId]": HOST_ID})
    _, records = client.request("GET", f"/apps?{query}")
    matches = [app for app in records["data"] if app["attributes"]["bundleId"] == HOST_ID]
    if len(matches) != 1:
        raise RuntimeError(f"Expected one accessible App Store Connect app for {HOST_ID}")
    print(f"Using existing App Store Connect app {matches[0]['id']} for {HOST_ID}", flush=True)
    return matches[0]["id"]


def cmd_verify_testflight(args: argparse.Namespace) -> int:
    app_id = None
    for _ in range(40):
        token = mint_asc_jwt(args.issuer_id, args.key_id, pathlib.Path(args.p8_path))
        client = AscClient(token)
        app_id = app_id or existing_app_id(client)
        query = urllib.parse.urlencode({"filter[app]": app_id, "filter[version]": args.build,
                                       "filter[preReleaseVersion.platform]": "IOS"})
        _, builds = client.request("GET", f"/builds?{query}")
        for build in builds["data"]:
            state = build["attributes"]["processingState"]
            if state in {"INVALID", "FAILED"}:
                raise RuntimeError(f"TestFlight build {args.build}: {state}")
            if state == "VALID":
                _, groups = client.request("GET", f"/builds/{build['id']}/betaGroups")
                print(f"TestFlight build {args.build} ({build['id']}): {state}", flush=True)
                print("Assigned beta groups:", [g["attributes"]["name"] for g in groups["data"]], flush=True)
                return 0
        time.sleep(30)
    raise RuntimeError(f"Timed out awaiting TestFlight processing for build {args.build}")


def cmd_provision_ios(args: argparse.Namespace) -> int:
    keychain = pathlib.Path(args.keychain)
    temp_dir = pathlib.Path(args.temp_dir)
    token = mint_asc_jwt(args.issuer_id, args.key_id, pathlib.Path(args.p8_path))
    client = AscClient(token)

    existing_app_id(client)

    bundle_map = ensure_bundle_ids(client, APPLE_BUNDLES)
    csr_content = generate_key_and_csr(temp_dir, keychain)

    status, resp = client.request(
        "POST",
        "/certificates",
        payload={
            "data": {
                "type": "certificates",
                "attributes": {
                    "certificateType": "IOS_DISTRIBUTION",
                    "csrContent": csr_content,
                },
            }
        },
        allow_statuses=(201, 403, 409, 422),
    )

    if status != 201:
        print(
            f"::notice::ASC returned HTTP {status} for new IOS_DISTRIBUTION cert; "
            "relying on xcodebuild -allowProvisioningUpdates cloud signing.",
            flush=True,
        )
        write_github_output("ios_manual_profiles", "false")
        return 0

    cert_id = resp["data"]["id"]
    cert_b64 = resp["data"]["attributes"]["certificateContent"]
    import_certificate_der(cert_b64, temp_dir, keychain, "ios-distribution")
    print("Imported IOS_DISTRIBUTION certificate into ephemeral keychain", flush=True)

    profiles_dir = pathlib.Path.home() / "Library" / "MobileDevice" / "Provisioning Profiles"
    profiles_dir.mkdir(parents=True, exist_ok=True)
    installed_manifest = temp_dir / "installed_profiles.txt"

    for identifier, _, _ in APPLE_BUNDLES:
        bundle_id_res = bundle_map[identifier]
        prof_name = f"ClashNext CI {identifier}"
        p_status, p_resp = client.request(
            "POST",
            "/profiles",
            payload={
                "data": {
                    "type": "profiles",
                    "attributes": {
                        "name": prof_name,
                        "profileType": "IOS_APP_STORE",
                    },
                    "relationships": {
                        "bundleId": {"data": {"type": "bundleIds", "id": bundle_id_res}},
                        "certificates": {"data": [{"type": "certificates", "id": cert_id}]},
                    },
                }
            },
            allow_statuses=(201, 409, 422),
        )
        if p_status == 201:
            attrs = p_resp["data"]["attributes"]
            uuid_str = attrs["uuid"]
            raw_profile = base64.b64decode(attrs["profileContent"])
            dest = profiles_dir / f"{uuid_str}.mobileprovision"
            write_secret_file(dest, raw_profile)
            with open(installed_manifest, "a", encoding="utf-8") as mf:
                mf.write(f"{dest}\n")
            print(f"Installed IOS_APP_STORE provisioning profile for {identifier}", flush=True)

    write_github_output("ios_manual_profiles", "true")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="App Store Connect provisioning helper")
    sub = parser.add_subparsers(dest="command", required=True)

    p_write = sub.add_parser("write-p8")
    p_write.add_argument("--output", required=True)
    p_write.set_defaults(func=cmd_write_p8)

    for name, handler in (("provision-macos", cmd_provision_macos), ("provision-ios", cmd_provision_ios)):
        p = sub.add_parser(name)
        p.add_argument("--issuer-id", required=True)
        p.add_argument("--key-id", required=True)
        p.add_argument("--p8-path", required=True)
        p.add_argument("--keychain", required=True)
        p.add_argument("--temp-dir", required=True)
        p.set_defaults(func=handler)

    verify = sub.add_parser("verify-testflight")
    verify.add_argument("--issuer-id", required=True)
    verify.add_argument("--key-id", required=True)
    verify.add_argument("--p8-path", required=True)
    verify.add_argument("--build", required=True)
    verify.set_defaults(func=cmd_verify_testflight)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
