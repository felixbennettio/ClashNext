"""Drive only the disposable Actions emulator using a synthetic profile."""
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

PACKAGE = 'zone.routeforge.clashnext.android'
APK = 'apps/android/app/build/outputs/apk/debug/app-debug.apk'
NAME = 'inspector-smoke.yaml'
FIXTURE = """proxies:
  - {name: edge, type: http, server: example.org, port: 443}
proxy-groups:
  - {name: A, type: select, proxies: [edge]}
  - {name: B, type: select, proxies: [A]}
rules: ['DOMAIN,example.org,A', 'DOMAIN-SUFFIX,example.net,B', 'MATCH,DIRECT']
"""


def adb(*args):
    return subprocess.check_output(['adb', '-e', *args], timeout=30, text=True)


def tree():
    adb('shell', 'uiautomator', 'dump', '/data/local/tmp/inspector.xml')
    return ET.fromstring(adb('exec-out', 'cat', '/data/local/tmp/inspector.xml'))


def labels(node):
    return ' '.join(node.get(key, '') for key in ('text', 'content-desc')).strip()


def wait_node(predicate, description, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        root = tree()
        for node in root.iter('node'):
            if predicate(node):
                return node
        time.sleep(0.4)
    raise RuntimeError(f'UI did not show {description}')


def tap(node):
    x0, y0, x1, y1 = map(int, re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', node.attrib['bounds']).groups())
    adb('shell', 'input', 'tap', str((x0+x1)//2), str((y0+y1)//2))


def main():
    if adb('shell', 'getprop', 'ro.kernel.qemu').strip() != '1':
        raise RuntimeError('expected an emulator')
    adb('install', '-r', APK)
    downloads = 'content://media/external_primary/downloads'
    adb('shell', 'content', 'insert', '--uri', downloads,
        '--bind', f'_display_name:s:{NAME}', '--bind', 'mime_type:s:application/yaml',
        '--bind', 'relative_path:s:Download/')
    rows = adb('shell', 'content', 'query', '--uri', downloads, '--projection', '_id:_display_name')
    ids = re.findall(rf'_id=(\d+), _display_name={re.escape(NAME)}$', rows, re.M)
    if len(ids) != 1:
        raise RuntimeError('Expected one test fixture in MediaStore Downloads')
    uri = f'{downloads}/{ids[0]}'
    subprocess.run(['adb', '-e', 'shell', '-T', 'content', 'write', '--uri', uri],
                   input=FIXTURE.encode(), check=True, timeout=30)
    if adb('exec-out', 'content', 'read', '--uri', uri) != FIXTURE:
        raise RuntimeError('MediaStore fixture content mismatch')
    adb('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity')
    tap(wait_node(lambda n: n.get('package') == PACKAGE and 'Open YAML…' in (n.get('text'), n.get('content-desc')), 'Open YAML button'))
    wait_node(lambda n: 'documentsui' in n.get('package', ''), 'system document picker')
    if not any(NAME in labels(n) for n in tree().iter('node')):
        tap(wait_node(lambda n: 'show roots' in labels(n).lower() or 'navigation drawer' in labels(n).lower(), 'storage locations'))
        tap(wait_node(lambda n: labels(n) == 'Downloads', 'Downloads location'))
    tap(wait_node(lambda n: NAME == labels(n), 'synthetic profile'))
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        text = ' '.join(labels(n) for n in tree().iter('node') if n.get('package') == PACKAGE)
        if all(re.search(rf'\b{key}\s*[:=]?\s*{value}\b', text, re.I) for key, value in [('nodes', 1), ('groups', 2), ('rules', 3)]):
            image = subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30)
            Path('android-inspector.png').write_bytes(image)
            print('Imported synthetic file through document picker: nodes=1 groups=2 rules=3')
            return
        time.sleep(0.4)
    raise RuntimeError('Expected profile counts were not displayed')


if __name__ == '__main__':
    main()
