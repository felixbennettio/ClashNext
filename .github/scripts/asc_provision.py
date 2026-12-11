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
import datetime as dt
import json
import os
import pathlib
import sys
import plistlib
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from cryptography import x509
from cryptography.x509.oid import NameOID

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ASC_BASE_URL = "https://api.appstoreconnect.apple.com/v1"
APP_GROUP_ID = "group.zone.routeforge.clashnext"

HOST_ID = "io.routeforge.clashnext"
APPLE_BUNDLES = [
    (HOST_ID, "Clash Next", "UNIVERSAL"),
    (f"{HOST_ID}.tunnel", "Clash Next Packet Tunnel", "UNIVERSAL"),
]
DIRECT_HOST_ID = f"{HOST_ID}.direct"
DIRECT_BUNDLES = [
    (DIRECT_HOST_ID, "Clash Next Direct Edition", "MAC_OS"),
    (f"{DIRECT_HOST_ID}.tunnel", "Clash Next Direct Packet Tunnel", "MAC_OS"),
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


def ensure_bundle_ids(
    client: AscClient,
    specs: list[tuple[str, str, str]],
    capabilities_by_identifier: dict[str, set[str]] | None = None,
) -> dict[str, str]:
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
                retry_matches = [
                    item for item in retry_data.get("data", [])
                    if item.get("attributes", {}).get("identifier") == identifier
                ]
                if not retry_matches:
                    raise RuntimeError(f"Bundle ID {identifier} could not be registered or accessed by this team")
                bundle_resource_id = retry_matches[0]["id"]
            else:
                bundle_resource_id = created["data"]["id"]
            print(f"Registered Bundle ID: {identifier}", flush=True)

        ids_by_identifier[identifier] = bundle_resource_id
        required = (
            capabilities_by_identifier[identifier] if capabilities_by_identifier is not None
            else {"APP_GROUPS", "NETWORK_EXTENSIONS"}
        )
        endpoint = f"/bundleIds/{bundle_resource_id}/bundleIdCapabilities"
        _, capabilities = client.request("GET", endpoint)
        enabled = {cap["attributes"]["capabilityType"] for cap in capabilities["data"]}
        for capability in sorted(required - enabled):
            client.request("POST", "/bundleIdCapabilities", payload={"data": {
                "type": "bundleIdCapabilities",
                "attributes": {"capabilityType": capability},
                "relationships": {"bundleId": {"data": {"type": "bundleIds", "id": bundle_resource_id}}},
            }}, allow_statuses=(201, 409))
        _, capabilities = client.request("GET", endpoint)
        enabled = {cap["attributes"]["capabilityType"] for cap in capabilities["data"]}
        if missing := required - enabled:
            raise RuntimeError(f"Missing capabilities on {identifier}: {', '.join(sorted(missing))}")
        print(f"Verified {', '.join(sorted(required))} on {identifier}", flush=True)

    return ids_by_identifier


def cmd_write_p8(args: argparse.Namespace) -> int:
    raw_secret = os.environ.get("APP_STORE_CONNECT_PRIVATE_KEY", "")
    pem_bytes = normalize_p8_pem(raw_secret)
    out_path = pathlib.Path(args.output)
    write_secret_file(out_path, pem_bytes)
    print("Prepared ASC signing key", flush=True)
    return 0


DIRECT_PROFILE_TYPE = "MAC_APP_DIRECT"
DIRECT_CERT_TYPES = {"DEVELOPER_ID_APPLICATION", "DEVELOPER_ID_APPLICATION_G2"}


def direct_certificates(client: AscClient, team: str) -> dict[str, bytes]:
    _, response = client.request("GET", "/certificates?limit=200")
    now = dt.datetime.now(dt.timezone.utc)
    certificates = {}
    for item in response["data"]:
        attr = item["attributes"]
        if attr.get("certificateType") not in DIRECT_CERT_TYPES or attr.get("activated") is False:
            continue
        der = base64.b64decode(attr["certificateContent"], validate=True)
        cert = x509.load_der_x509_certificate(der)
        ous = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        if any(ou.value == team for ou in ous) and cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
            certificates[item["id"]] = der
    return certificates


def valid_direct_profile(content: bytes, team: str, bundle: str, certificates: set[bytes]) -> bool:
    # Decode the CMS profile downloaded from the authenticated Apple API. Do not print it.
    decoded = subprocess.run(["security", "cms", "-D"], input=content, capture_output=True, check=False)
    if decoded.returncode:
        return False
    profile = plistlib.loads(decoded.stdout)
    entitlements = profile.get("Entitlements", {})
    expiry = profile.get("ExpirationDate")
    return (
        team in profile.get("TeamIdentifier", [])
        and profile.get("ProvisionsAllDevices") is True
        and entitlements.get("com.apple.application-identifier") == f"{team}.{bundle}"
        and "packet-tunnel-provider-systemextension" in entitlements.get("com.apple.developer.networking.networkextension", [])
        and expiry is not None and expiry.replace(tzinfo=dt.timezone.utc) > dt.datetime.now(dt.timezone.utc)
        and any(cert in certificates for cert in profile.get("DeveloperCertificates", []))
    )


def ensure_direct_profiles(client: AscClient, bundles: dict[str, str], team: str, dest: pathlib.Path,
                           signing_certificate: bytes | None = None) -> None:
    certs = direct_certificates(client, team)
    print(f"ASC listed {len(certs)} active Developer ID Application certificate(s) for this team", flush=True)
    if signing_certificate is not None:
        certs = {resource_id: der for resource_id, der in certs.items() if der == signing_certificate}
        if not certs:
            raise RuntimeError("The imported Developer ID Application identity does not match an active certificate in ASC")
    if not certs:
        raise RuntimeError("No active Developer ID Application certificate available through the Apple API")

    cert_id = next(iter(certs))
    for bundle, resource_id in bundles.items():
        _, response = client.request("GET", f"/bundleIds/{resource_id}/profiles?limit=200")
        for item in response["data"]:
            attr = item["attributes"]
            if attr.get("profileType") == DIRECT_PROFILE_TYPE and attr.get("profileState") == "ACTIVE":
                content = base64.b64decode(attr["profileContent"], validate=True)
                if valid_direct_profile(content, team, bundle, set(certs.values())):
                    print(f"Reused and verified Developer ID profile for {bundle}", flush=True)
                    break
        else:
            # Create only; never revoke certificates or replace/delete another profile.
            name = f"ClashNext Direct {bundle} {cert_id}"
            _, response = client.request("POST", "/profiles", payload={"data": {
                "type": "profiles",
                "attributes": {"name": name, "profileType": DIRECT_PROFILE_TYPE},
                "relationships": {
                    "bundleId": {"data": {"type": "bundleIds", "id": resource_id}},
                    "certificates": {"data": [{"type": "certificates", "id": cert_id}]},
                },
            }})
            content = base64.b64decode(response["data"]["attributes"]["profileContent"], validate=True)
            if not valid_direct_profile(content, team, bundle, {certs[cert_id]}):
                raise RuntimeError(f"Apple created an unusable Developer ID profile for {bundle}; "
                                   "verify the Developer ID Network Extensions capability")
            print(f"Created and verified Developer ID profile for {bundle}", flush=True)
        write_secret_file(dest / f"{bundle}.provisionprofile", content)


def cmd_provision_macos(args: argparse.Namespace) -> int:
    token = mint_asc_jwt(args.issuer_id, args.key_id, pathlib.Path(args.p8_path))
    client = AscClient(token)
    try:
        bundles = ensure_bundle_ids(client, DIRECT_BUNDLES, {
            DIRECT_HOST_ID: {"NETWORK_EXTENSIONS", "SYSTEM_EXTENSION_INSTALL"},
            f"{DIRECT_HOST_ID}.tunnel": {"NETWORK_EXTENSIONS"},
        })
        if args.developer_id_profiles_dir:
            cert = args.developer_id_certificate.read_bytes() if args.developer_id_certificate else None
            ensure_direct_profiles(client, bundles, os.environ["APPLE_TEAM_ID"], args.developer_id_profiles_dir, cert)
    except RuntimeError as error:
        print(f"::error::{error}. Check the existing team API key's Certificates, Identifiers & Profiles "
              "access and the Direct Edition App IDs in apps/apple/DEVELOPER-ID.md.", file=sys.stderr)
        return 1
    return 0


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
                query = urllib.parse.urlencode({"filter[builds]": build["id"]})
                _, groups = client.request("GET", f"/betaGroups?{query}")
                print(f"TestFlight build {args.build} ({build['id']}): {state}", flush=True)
                print("Assigned beta groups:", [g["attributes"]["name"] for g in groups["data"]], flush=True)
                return 0
        time.sleep(30)
    raise RuntimeError(f"Timed out awaiting TestFlight processing for build {args.build}")


def cmd_provision_ios(args: argparse.Namespace) -> int:
    token = mint_asc_jwt(args.issuer_id, args.key_id, pathlib.Path(args.p8_path))
    client = AscClient(token)

    existing_app_id(client)

    ensure_bundle_ids(client, APPLE_BUNDLES)
    # Automatic signing resolves the profiles for archive and export on the runner.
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
        p.set_defaults(func=handler)
        if name == "provision-macos":
            p.add_argument("--developer-id-profiles-dir", type=pathlib.Path)
            p.add_argument("--developer-id-certificate", type=pathlib.Path, help="DER leaf from the imported signing identity")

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
