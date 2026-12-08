"""Exercise the installed app, DocumentsUI and Android's VPN consent dialog on API 35."""
import base64
import io
import re
import select
import socket
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from PIL import Image

NAMESPACE = 'zone.routeforge.clashnext.android'
PACKAGE = NAMESPACE + '.debug'
APK = 'apps/android/app/build/outputs/apk/debug/app-debug.apk'
OUTPUT = Path('android-artifacts')
FIXTURE = """dns:
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
proxies:
  - {name: edge, type: http, server: 127.0.0.1, port: 9}
proxy-groups:
  - {name: A, type: select, proxies: [REJECT, DIRECT, edge]}
  - {name: B, type: select, proxies: [A]}
rules: ['IP-CIDR,10.0.2.2/32,A,no-resolve', 'DOMAIN,example.org,B', 'MATCH,REJECT']
"""


def adb(*args):
    return subprocess.check_output(['adb', '-e', *args], timeout=30, text=True)


def tree():
    result = adb('shell', 'uiautomator', 'dump', '/data/local/tmp/inspector.xml')
    if 'dumped' not in result:
        return []
    return list(ET.fromstring(adb('exec-out', 'cat', '/data/local/tmp/inspector.xml')).iter('node'))


def label(node):
    return node.get('text') or node.get('content-desc', '')


def wait(predicate, description, scroll=False):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        nodes = tree()
        for node in nodes:
            if predicate(node):
                return node
        if scroll:
            pane = next((n for n in nodes if n.get('package') == PACKAGE and n.get('scrollable') == 'true'), None)
            if pane is not None:
                left, top, right, bottom = map(int, re.findall(r'\d+', pane.get('bounds')))
                x = str((left + right) // 2)
                inset = (bottom - top) // 5
                adb('shell', 'input', 'swipe', x, str(bottom - inset), x, str(top + inset), '350')
        time.sleep(.3)
    raise RuntimeError('Missing ' + description)


def tap(node):
    x0, y0, x1, y1 = map(int, re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', node.attrib['bounds']).groups())
    adb('shell', 'input', 'tap', str((x0+x1)//2), str((y0+y1)//2))


def app(text, scroll=False):
    return wait(lambda n: n.get('package') == PACKAGE and text in label(n), text, scroll)


def click(text, scroll=False):
    tap(wait(lambda n: n.get('package') == PACKAGE and label(n) == text, text, scroll))


def publish(content, candidate):
    setup = adb('shell', 'am', 'instrument', '-w', '-r', '-e', 'fixture',
                base64.b64encode(content.encode()).decode(), '-e', 'candidate', str(candidate),
                PACKAGE + '.test/' + NAMESPACE + '.FixtureInstrumentation')
    if 'INSTRUMENTATION_RESULT: fixture=published' not in setup or 'INSTRUMENTATION_CODE: -1' not in setup:
        raise RuntimeError('Fixture instrumentation failed: ' + setup)


def choose(button, filename):
    click(button)
    wait(lambda n: 'documentsui' in n.get('package', ''), 'system document picker')
    if not any(label(n) == filename for n in tree()):
        tap(wait(lambda n: 'show roots' in label(n).lower() or 'navigation drawer' in label(n).lower(), 'storage locations'))
        tap(wait(lambda n: label(n) == 'Downloads', 'Downloads location'))
    tap(wait(lambda n: label(n) == filename, 'synthetic profile'))


def capture(theme, screen):
    dark = theme == 'dark'
    adb('shell', 'cmd', 'uimode', 'night', 'yes' if dark else 'no')
    app('OFFLINE ·' if screen == 'profile' else 'LIVE ·')
    colors = [(13, 16, 21), (21, 26, 34)] if dark else [(247, 248, 250), (255, 255, 255)]
    for _ in range(10):
        png = subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30)
        with Image.open(io.BytesIO(png)) as image:
            histogram = dict((rgb, count) for count, rgb in image.convert('RGB').getcolors(image.width * image.height))
        if all(histogram.get(rgb, 0) > 10000 for rgb in colors):
            (OUTPUT / f'{screen}-{theme}.png').write_bytes(png)
            return
        time.sleep(.5)
    raise RuntimeError(f'Missing {theme} instrument surfaces')


def consent_button(text):
    return wait(lambda n: 'vpndialogs' in n.get('package', '') and label(n).lower() == text, 'VPN system ' + text)


def roundtrip(observe=True):
    with socket.socket() as server:
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        server.settimeout(25)
        port = str(server.getsockname()[1])
        # An unprotected socket under the debug app UID follows the active VPN.
        with subprocess.Popen(['adb', '-e', 'shell', '-T', 'run-as', PACKAGE, 'toybox', 'nc', '10.0.2.2', port],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as client:
            try:
                client.stdin.write(b'cn-tun\n')
                client.stdin.flush()
                try:
                    peer, _ = server.accept()
                except TimeoutError:
                    print('VPN trace expected:', observe, 'probe exit:', client.poll(), flush=True)
                    if client.poll() is not None:
                        print('Probe output:', client.stdout.read(4096), flush=True)
                    for args in [('ip', '-s', 'link', 'show'), ('ss', '-nt')]:
                        subprocess.run(['adb', '-e', 'shell', *args], timeout=10)
                    raise
                with peer, peer.makefile('rb') as reader:
                    peer.settimeout(20)
                    if reader.readline(128) != b'cn-tun\n':
                        raise RuntimeError('Missing outbound packet payload')
                    peer.sendall(b'cn-tun\n')
                    if not select.select([client.stdout], [], [], 20)[0] or client.stdout.readline(128) != b'cn-tun\n':
                        raise RuntimeError('Device did not receive the echoed payload')
                    client.stdin.write(b'received\n')
                    client.stdin.flush()
                    if reader.readline(128) != b'received\n':
                        raise RuntimeError('Missing device acknowledgement')
                    if observe:
                        tap(app('10.0.2.2:' + port, scroll=True))
                        app('Observed trace', scroll=True)
                        app('Action · direct')
                    peer.sendall(b'done\n')
                out, _ = client.communicate(timeout=15)
                if client.returncode or out != b'done\n':
                    raise RuntimeError(f'Traffic probe failed: {client.returncode}, {out!r}')
            finally:
                if client.poll() is None:
                    client.kill()


def main():
    if adb('shell', 'getprop', 'ro.kernel.qemu').strip() != '1' or adb('shell', 'getprop', 'ro.build.version.sdk').strip() != '35':
        raise RuntimeError('Expected disposable API 35 emulator')
    adb('shell', 'wm', 'size', '1080x2400')
    adb('shell', 'wm', 'density', '360')
    adb('install', '-r', APK)
    adb('install', '-r', '-t', 'apps/android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk')
    publish(FIXTURE, 0)
    publish('mode: global\n' + FIXTURE, 1)
    adb('shell', 'am', 'start', '-W', '-n', PACKAGE + '/' + NAMESPACE + '.MainActivity')
    choose('Open profile…', 'inspector-smoke.yaml')
    wait(lambda n: re.search(r'Nodes\s+1\s+Groups\s+2\s+Rules\s+3', label(n)), 'import counts')
    capture('light', 'profile')
    capture('dark', 'profile')
    choose('Compare profile…', 'instrument-next.yaml')
    app('Mode rule → global')
    click('Keep current')
    click('Connect VPN')
    tap(consent_button('cancel'))
    app('VPN permission declined')
    app('OFFLINE ·')
    click('Connect VPN')
    tap(consent_button('ok'))
    app('LIVE · Authorized VPN')
    click('Routes')
    click('Direct')
    app('Routing mode · direct')
    click('Rule')
    app('Routing mode · rule')
    click('Select member of A', scroll=True)
    click('DIRECT')
    app('selected DIRECT')
    # Reopen at the top of the connection list.
    click('Status')
    click('Routes')
    roundtrip()
    click('Metrics')
    app('HTTP(S) probe · Not sampled')
    app('Exit IP / ASN · Not observed')
    capture('light', 'metrics')
    capture('dark', 'metrics')
    click('Logs')
    app('group_selected')
    click('Status')
    click('Disconnect')
    app('OFFLINE ·')
    click('Routes')
    app('Connect the VPN to inspect')


if __name__ == '__main__':
    main()
