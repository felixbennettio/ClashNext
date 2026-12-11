"""Check HAP contents and, when signing is requested, the SDK-verified development profile."""
import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import time
from zipfile import ZipFile

BUNDLE = 'zone.routeforge.clashnext'
NATIVE = 'libs/arm64-v8a/libclashnext.so'


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def check_profile(profile_path, signer_path):
    profile = json.loads(profile_path.read_text())
    info = profile['bundle-info']
    require(profile['type'] == 'debug' and info['bundle-name'] == BUNDLE,
            f'Signing requires a Huawei development profile for {BUNDLE}')
    validity = profile['validity']
    require(validity['not-before'] <= time.time() < validity['not-after'],
            'The development profile is outside its validity period')
    devices = profile.get('debug-info', {}).get('device-ids')
    require(isinstance(devices, list) and devices and all(isinstance(d, str) and d for d in devices),
            'The development profile must authorize at least one device')
    certificate = info['development-certificate'].strip()
    try:
        if certificate.startswith('-----BEGIN CERTIFICATE-----'):
            certificate_der = ssl.PEM_cert_to_DER_cert(certificate)
        else:
            certificate_der = base64.b64decode(''.join(certificate.split()), validate=True)
    except (binascii.Error, ValueError):
        raise SystemExit('Invalid development certificate in the provisioning profile') from None
    require(certificate_der == signer_path.read_bytes(),
            'The HAP signer differs from the profile development certificate')


def check_package(hap_path, native_sha256):
    with ZipFile(hap_path) as hap:
        names = hap.namelist()
        require(len(names) == len(set(names)) and hap.testzip() is None, 'Invalid HAP archive')
        for name in ('module.json', 'ets/modules.abc', 'resources.index', NATIVE):
            require(name in names and hap.getinfo(name).file_size > 0, f'Missing HAP content: {name}')
        manifest = json.loads(hap.read('module.json'))
        app, module = manifest['app'], manifest['module']
        require(app['bundleName'] == BUNDLE and app.get('debug') is True,
                f'Expected a debug HAP for {BUNDLE}')
        require(module['name'] == 'entry' and module['type'] == 'entry'
                and module.get('deliveryWithInstall') is True and module.get('installationFree', False) is False,
                'Expected an installable entry module')
        require(all(name.startswith('libs/arm64-v8a/') for name in names
                    if name.startswith('libs/') and not name.endswith('/')), 'Unexpected native ABI in the HAP')
        require(hashlib.sha256(hap.read(NATIVE)).hexdigest() == native_sha256,
                'The packaged libclashnext.so differs from the verified same-commit ARM64 artifact')


def write_proof(hap_path):
    commit, run, attempt = (os.environ[name] for name in ('GITHUB_SHA', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT'))
    require(re.fullmatch(r'[a-f0-9]{40}', commit)
            and all(re.fullmatch(r'[1-9][0-9]*', value) for value in (run, attempt)),
            'Invalid GitHub Actions provenance')
    digest = hashlib.sha256()
    with hap_path.open('rb') as hap:
        for chunk in iter(lambda: hap.read(1024 * 1024), b''):
            digest.update(chunk)
    sha256 = digest.hexdigest()
    hap_path.with_name('SHA256SUMS').write_text(f'{sha256}  {hap_path.name}\n')
    proof = {'commit': commit, 'run': run, 'attempt': attempt, 'sha256': sha256}
    hap_path.with_name('hap-proof.json').write_text(json.dumps(proof, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('hap', type=Path)
    parser.add_argument('native_sha256')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--unsigned', action='store_true')
    mode.add_argument('--signed', type=Path, nargs=2, metavar=('PROFILE', 'SIGNER'))
    args = parser.parse_args()
    require(re.fullmatch(r'[a-f0-9]{64}', args.native_sha256), 'Invalid native SHA-256')
    check_package(args.hap, args.native_sha256)
    if args.signed:
        check_profile(*args.signed)
        write_proof(args.hap)


if __name__ == '__main__':
    main()
