"""Run from the repository root with the debug APKs and a disposable API 35 emulator."""
import io
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / '.github/scripts'))
import android_inspect as fixture


def capture(name, dark):
    colors = [(25, 25, 25), (34, 34, 34)] if dark else [(244, 244, 242), (255, 255, 255)]
    for _ in range(10):
        png = subprocess.check_output(['adb', '-e', 'exec-out', 'screencap', '-p'], timeout=30)
        with Image.open(io.BytesIO(png)) as image:
            histogram = {rgb: count for count, rgb in image.convert('RGB').getcolors(image.width * image.height)}
        if all(histogram.get(rgb, 0) > 10000 for rgb in colors):
            fixture.OUTPUT.mkdir(exist_ok=True)
            (fixture.OUTPUT / f'{name}.png').write_bytes(png)
            return
        time.sleep(.5)
    raise RuntimeError(f'Missing v2 surfaces for {name}')


def main():
    adb, click, app = fixture.adb, fixture.click, fixture.app
    if adb('shell', 'getprop', 'ro.kernel.qemu').strip() != '1' or adb('shell', 'getprop', 'ro.build.version.sdk').strip() != '35':
        raise RuntimeError('Expected disposable API 35 emulator')
    adb('shell', 'wm', 'size', '1080x2400')
    adb('shell', 'wm', 'density', '360')
    adb('install', '-r', fixture.APK)
    adb('install', '-r', '-t', 'apps/android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk')
    fixture.publish(fixture.FIXTURE, 0)
    fixture.publish('mode: global\n' + fixture.FIXTURE, 1)
    adb('shell', 'am', 'start', '-W', '-n', fixture.PACKAGE + '/' + fixture.NAMESPACE + '.MainActivity')
    click('更多')
    click('跟随系统')
    click('配置')
    fixture.choose('导入文件', 'inspector-smoke.yaml')
    app('节点 1 · 策略组 2 · 规则 3')
    for dark in (False, True):
        adb('shell', 'cmd', 'uimode', 'night', 'yes' if dark else 'no')
        app('本地配置')
        capture('profile-' + ('dark' if dark else 'light'), dark)
    fixture.choose('比较新配置', 'instrument-next.yaml')
    app('模式 rule → global')
    click('保留当前配置')
    click('首页')
    fixture.roundtrip(observe=False)
    click('连接 VPN')
    fixture.tap(fixture.consent_button('cancel'))
    app('VPN permission declined')
    click('连接 VPN')
    fixture.tap(fixture.consent_button('ok'))
    app('VPN 已连接')
    click('策略')
    click('直连')
    app('路由模式 · direct')
    click('规则')
    app('路由模式 · rule')
    click('切换 A 的成员', scroll=True)
    click('DIRECT')
    app('当前成员 DIRECT')
    for name, dark in [('浅色', False), ('深色', True)]:
        click('更多')
        click(name)
        click('策略')
        app('HTTP(S) 探测 未采样', scroll=True)
        app('出口 IP / ASN · 未观测', scroll=True)
        capture('metrics-' + ('dark' if dark else 'light'), dark)
    click('更多')
    app('group_selected', scroll=True)
    click('连接')
    fixture.roundtrip()
    click('首页')
    click('断开 VPN')
    app('VPN 已停止')
    click('连接')
    app('连接 VPN 后可查看实时连接')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # This disposable emulator contains only the published synthetic fixtures.
        print([(node.get('bounds'), node.get('scrollable'), fixture.label(node)) for node in fixture.tree()
               if fixture.label(node) or node.get('scrollable') == 'true'], file=sys.stderr)
        print(fixture.adb('logcat', '-d', '-s', 'ClashNextVPN'), file=sys.stderr)
        print(fixture.adb('logcat', '-d', '-b', 'crash', '-t', '80'), file=sys.stderr)
        raise
