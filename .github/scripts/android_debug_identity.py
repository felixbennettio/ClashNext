"""Generate the publicly reproducible CI-only signing identity for the .debug app ID."""
import sys
from datetime import datetime, timezone
from pathlib import Path

from Crypto.Hash import SHAKE256
from Crypto.PublicKey import RSA
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID


def main(path):
    stream = SHAKE256.new(data=b'ClashNext Android public CI debug identity v1')
    rsa = RSA.generate(2048, randfunc=stream.read)
    key = serialization.load_der_private_key(rsa.export_key(format='DER'), password=None)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Android Debug')])
    cert = (x509.CertificateBuilder().issuer_name(name).subject_name(name)
            .public_key(key.public_key()).serial_number(43)
            .not_valid_before(datetime(2025, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2050, 1, 1, tzinfo=timezone.utc))
            .sign(key, hashes.SHA256()))
    path.write_bytes(pkcs12.serialize_key_and_certificates(
        b'androiddebugkey', key, cert, None, serialization.BestAvailableEncryption(b'android')))
    print(cert.fingerprint(hashes.SHA256()).hex())


if __name__ == '__main__':
    main(Path(sys.argv[1]))
