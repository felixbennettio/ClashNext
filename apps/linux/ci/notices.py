"""Record the licenses of Cargo's Linux normal/build graph for the package."""
from pathlib import Path
import json
import re
import subprocess
import sys

from license_expression import Licensing


def cargo(*args):
    return subprocess.check_output(['cargo', '+stable', *args], text=True)


linked = cargo('tree', '--locked', '--prefix', 'none', '-e', 'normal,build')
versions = set(re.findall(r'^([\w-]+) v(\S+)(?: |$)', linked, re.MULTILINE))
metadata = json.loads(cargo('metadata', '--locked', '--format-version', '1',
                            '--filter-platform', 'x86_64-unknown-linux-gnu'))
licensing = Licensing()
output = Path(sys.argv[1])
with output.open('w', encoding='utf-8') as notices:
    for package in sorted(metadata['packages'], key=lambda p: p['id']):
        name, version = package['name'], package['version']
        if (name, version) not in versions:
            continue
        if name in {'aws-lc-rs', 'aws-lc-sys', 'aws-lc-fips-sys'}:
            sys.exit(f'Unexpected crypto provider: {name}')
        root = Path(package['manifest_path']).parent
        license_id = package['license'] or ''
        if 'GPL' in license_id.upper():
            # Evaluate AND/OR license choices with GNU licenses excluded.
            expr = licensing.parse(license_id.replace('/', ' OR '))
            choices = {s: licensing.FALSE if 'GPL' in str(s).upper() else licensing.TRUE
                       for s in expr.symbols}
            if expr.subs(choices, simplify=True) != licensing.TRUE:
                sys.exit(f'Incompatible license: {name} {license_id}')
        texts = {p for p in root.iterdir() if p.is_file() and
                 p.name.upper().startswith(('LICENSE', 'LICENCE', 'COPYING', 'NOTICE'))}
        if package['license_file']:
            texts.add(root / package['license_file'])
        for dirname in ('licenses', 'LICENSES'):
            if (root / dirname).is_dir():
                texts.update(p for p in (root / dirname).iterdir() if p.is_file())
        if not license_id and not texts:
            sys.exit(f'Missing license: {name}')
        print(f'{name} {version} | {license_id or "see license file"}', file=notices)
        for path in sorted(texts):
            print(path.name, path.read_text(encoding='utf-8', errors='replace'), sep='\n', file=notices)
        print(file=notices)
