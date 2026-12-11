#!/usr/bin/env python3
"""Prepare a CI-supplied Developer ID identity and exact Direct Edition entitlements."""

import argparse
import base64
import binascii
import os
from pathlib import Path
import plistlib
import re
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization.pkcs12 import load_key_and_certificates
from cryptography.x509.oid import NameOID

HOST = "io.routeforge.clashnext.direct"
PROVIDER = f"{HOST}.tunnel"
NETWORK_EXTENSION = "com.apple.developer.networking.networkextension"
SYSTEM_INSTALL = "com.apple.developer.system-extension.install"
PACKET_TUNNEL = "packet-tunnel-provider-systemextension"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def write_exclusive(path, contents):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(contents)


def prepare_identity(dest, team):
    secret = os.environ.get("MACOS_DEVELOPER_ID_P12_B64", "")
    password = os.environ.get("MACOS_DEVELOPER_ID_P12_PASSWORD", "")
    require(secret and password, "Provide the existing Developer ID Application identity as a PKCS#12 and password in the protected CI environment")
    try:
        container = base64.b64decode("".join(secret.split()), validate=True)
        key, cert, _ = load_key_and_certificates(container, password.encode("utf-8"))
    except (ValueError, TypeError, binascii.Error):
        raise SystemExit("Cannot read the Developer ID signing identity; check the PKCS#12 and its password") from None
    require(key is not None and cert is not None, "The PKCS#12 must include the certificate and matching private key")
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    units = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    require(any(n.value.startswith("Developer ID Application:") for n in names)
            and any(u.value == team for u in units), "The signing certificate is not a Developer ID Application certificate for this team")
    def public_key(value):
        return value.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    require(public_key(cert) == public_key(key), "The signing private key does not match the certificate")
    dest.mkdir(mode=0o700)
    write_exclusive(dest / "identity.p12", container)
    write_exclusive(dest / "leaf.der", cert.public_bytes(serialization.Encoding.DER))
    # Security.framework selects identities by SHA-1 fingerprint; codesign uses its normal signature algorithm.
    print(cert.fingerprint(hashes.SHA1()).hex().upper())


def emit_entitlements(source, dest, team, bundle):
    require(bundle in (HOST, PROVIDER), "Not a Direct Edition bundle")
    values = plistlib.loads(source.read_bytes())
    require(values.get(NETWORK_EXTENSION) == ["$(CN_NETWORK_EXTENSION_VALUE)"], "Unexpected Network Extension entitlement")
    require(values.get(SYSTEM_INSTALL, False) == (bundle == HOST), "Unexpected System Extensions install entitlement")
    values[NETWORK_EXTENSION] = [PACKET_TUNNEL]
    values["com.apple.application-identifier"] = f"{team}.{bundle}"
    payload = plistlib.dumps(values)
    require(b"$(" not in payload, "Unexpanded entitlement build setting")
    write_exclusive(dest, payload)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--team", required=True)
    sub = p.add_subparsers(dest="command", required=True)
    identity = sub.add_parser("prepare-identity")
    identity.add_argument("destination", type=Path)
    ent = sub.add_parser("emit-entitlements")
    ent.add_argument("source", type=Path)
    ent.add_argument("destination", type=Path)
    ent.add_argument("bundle", choices=(HOST, PROVIDER))
    args = p.parse_args()
    require(re.fullmatch(r"[A-Z0-9]{10}", args.team), "Invalid Apple Team ID")
    if args.command == "prepare-identity":
        prepare_identity(args.destination, args.team)
    else:
        emit_entitlements(args.source, args.destination, args.team, args.bundle)


if __name__ == "__main__":
    sys.exit(main())
