"""Check the Stage project references and native binding contract without a device."""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / 'entry/src/main'
CPP = MAIN / 'cpp'


def load(path):
    return json.loads(path.read_text())


def check_project():
    for pattern in ('*.json', '*.json5'):
        for path in ROOT.rglob(pattern):
            if not {'oh_modules', '.hvigor', 'build'}.intersection(path.parts):
                load(path)
    app = load(ROOT / 'AppScope/app.json5')['app']
    project = load(ROOT / 'build-profile.json5')
    module = load(MAIN / 'module.json5')['module']
    assert project['app']['products'][0]['compatibleSdkVersion'] == '5.0.0(12)'
    assert project['modules'][0]['name'] == module['name'] == 'entry'
    assert module['type'] == 'entry' and module['mainElement'] == 'EntryAbility'
    ability, = module['abilities']
    extension, = module['extensionAbilities']
    entry = (MAIN / ability['srcEntry']).read_text()
    service = (MAIN / extension['srcEntry']).read_text()
    assert ability['name'] == module['mainElement'] and ability['exported']
    assert extension['type'] == 'vpn' and not extension['exported']
    assert f"class {extension['name']} extends VpnExtensionAbility" in service
    shared = (MAIN / 'ets/Profile.ets').read_text()
    assert f"BUNDLE: string = '{app['bundleName']}'" in shared
    assert f"abilityName: '{extension['name']}'" in shared
    assert 'blockedApplications: [BUNDLE]' in service
    assert module['requestPermissions'] == [{'name': 'ohos.permission.INTERNET'}]
    profile = module['pages'].removeprefix('$profile:')
    page, = load(MAIN / f'resources/base/profile/{profile}.json')['src']
    ui = (MAIN / f'ets/{page}.ets').read_text()
    assert f"loadContent('{page}')" in entry and '@Entry' in ui and '@Component' in ui
    tabs = re.findall(r"\.tabBar\(this\.tab\((\d), '([^']+)', '[^']+'\)\)", ui)
    assert tabs == list(zip('01234', ['首页', '策略', '连接', '配置', '更多']))
    assert 'barPosition: BarPosition.End' in ui
    assert re.findall(r"this\.themeOption\('[^']+', '([^']+)'\)", ui) == ['light', 'dark', 'system']
    colors = set(re.findall(r"\$r\('app\.color\.(\w+)'\)", ui))
    for variant in ('base', 'dark'):
        palette = load(MAIN / f'resources/{variant}/element/color.json')['color']
        assert colors <= {item['name'] for item in palette}

    native = load(ROOT / 'entry/build-profile.json5')['buildOption']['externalNativeOptions']
    assert native['abiFilters'] == ['arm64-v8a']
    assert (ROOT / 'entry' / native['path']).is_file()
    dep = load(ROOT / 'entry/oh-package.json5')['dependencies']['libclashnext.so']
    package_path = ROOT / 'entry' / dep.removeprefix('file:')
    package = load(package_path / 'oh-package.json5')
    assert package['name'] == 'libclashnext.so'
    for source in (ui, service):
        assert "import core from 'libclashnext.so'" in source
    calls = set(re.findall(r'\bcore\.(\w+)\(', ui + service))
    decls = set(re.findall(r'export const (\w+):', (package_path / package['types']).read_text()))
    registered = set(re.findall(r'\.utf8name = "(\w+)"', (CPP / 'binding.c').read_text()))
    assert calls == decls == registered == {'inspect', 'trace', 'start', 'stop', 'snapshot', 'selectGroup', 'traceConnection'}
    print('Stage entry, ArkUI tabs, VPN scope and N-API registration agree')


def check_sdk(api):
    vpn = (api / '@ohos.net.vpnExtension.d.ts').read_text()
    for function in ('startVpnExtensionAbility', 'stopVpnExtensionAbility', 'createVpnConnection'):
        assert re.search(r'function\s+' + function + r'\s*\(', vpn), function
    for pattern in (r'create\(config:\s*VpnConfig\):\s*Promise<number>',
                    r'destroy\(\):\s*Promise<void>', r'blockedApplications\?\s*:'):
        assert re.search(pattern, vpn), pattern
    ability = (api / '@ohos.app.ability.VpnExtensionAbility.d.ts').read_text()
    for member in ('onCreate', 'onDestroy'):
        assert re.search(r'\b' + member + r'\s*\(', ability), member
    print('VPN lifecycle, connection and exclusion APIs found in the supplied SDK declarations')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api', type=Path)
    args = parser.parse_args()
    check_project()
    if args.api:
        check_sdk(args.api)
