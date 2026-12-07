import common from '@ohos.app.ability.common';
import picker from '@ohos.file.picker';
import fs from '@ohos.file.fs';
import vpnExtension from '@ohos.net.vpnExtension';
import core from 'libclashnext.so';
import { OBSERVATION, PROFILE, readProfile, replaceFile, VPN_WANT } from '../Profile';

interface Counts {
  rules: number;
  groups: number;
  nodes: number;
}
interface Inspection {
  status: string;
  counts: Counts;
}

@Entry
@Component
struct Index {
  @State summary: string = 'Choose a local Clash YAML profile (up to 8 MiB).';
  @State imported: boolean = false;
  @State busy: boolean = false;
  @State host: string = '';
  @State decision: string = '';
  @State observation: string = '';
  @State request: string = '';
  private profile?: ArrayBuffer;
  private context: common.UIAbilityContext = getContext(this) as common.UIAbilityContext;

  aboutToAppear(): void {
    const path = this.context.cacheDir + PROFILE;
    try {
      if (fs.accessSync(path)) {
        this.accept(readProfile(path), false);
      }
    } catch (_) {
      this.summary = 'Saved profile unavailable. Choose a profile to import.';
    }
    this.refresh();
  }

  private accept(data: ArrayBuffer, save: boolean): void {
    const result = JSON.parse(core.inspect(data)) as Inspection;
    if (result.status !== 'ok') {
      throw new Error('Profile rejected');
    }
    if (save) {
      replaceFile(this.context.cacheDir + PROFILE, data);
    }
    this.profile = data;
    this.imported = true;
    this.decision = '';
    this.summary = `${result.counts.rules} rules · ${result.counts.groups} groups · ${result.counts.nodes} nodes`;
  }

  private async choose(): Promise<void> {
    this.busy = true;
    try {
      const selected = await new picker.DocumentViewPicker(this.context).select({ maxSelectNumber: 1 });
      if (selected.length > 0) {
        this.accept(readProfile(selected[0]), true);
      }
    } catch (_) {
      this.summary = this.imported ? 'Import unsuccessful. Previous profile retained.' : 'Import unsuccessful. Choose a readable Clash YAML profile.';
    } finally {
      this.busy = false;
    }
  }

  private refresh(): void {
    try {
      this.observation = fs.readTextSync(this.context.cacheDir + OBSERVATION);
    } catch (_) {
      this.observation = 'No extension observation available.';
    }
  }

  private async changeVpn(start: boolean): Promise<void> {
    this.busy = true;
    try {
      if (start) {
        await vpnExtension.startVpnExtensionAbility(VPN_WANT);
        this.request = 'Start requested.';
      } else {
        await vpnExtension.stopVpnExtensionAbility(VPN_WANT);
        this.request = 'Stop requested.';
      }
    } catch (_) {
      this.request = 'System VPN request failed or was declined.';
    } finally {
      this.busy = false;
      this.refresh();
    }
  }

  private trace(): void {
    if (!this.profile) {
      return;
    }
    try {
      this.decision = JSON.stringify(JSON.parse(core.trace(this.profile, this.host.trim())), null, 2);
    } catch (_) {
      this.decision = 'Trace unavailable. Check the destination (1–255 UTF-8 bytes).';
    }
  }

  build() {
    Column() {
      Text('ClashNext').fontSize(28).fontWeight(FontWeight.Bold).padding(16)
      Tabs({ barPosition: BarPosition.End }) {
        TabContent() {
          Column({ space: 16 }) {
            Text('Offline profile').fontSize(22)
            Text(this.summary)
            Button('Import Clash YAML').enabled(!this.busy).onClick(() => { this.choose(); })
          }.width('100%').padding(20)
        }.tabBar('Import')
        TabContent() {
          Scroll() {
            Column({ space: 16 }) {
              Text('Last VPN observation').fontSize(22)
              Text(this.observation)
              Button('Refresh').onClick(() => this.refresh())
              Button('Start IPv4 VPN').enabled(this.imported && !this.busy).onClick(() => { this.changeVpn(true); })
              Button('Stop VPN').enabled(!this.busy).onClick(() => { this.changeVpn(false); })
              Text(this.request)
            }.width('100%').padding(20)
          }
        }.tabBar('Status')
        TabContent() {
          Scroll() {
            Column({ space: 16 }) {
              Text('Offline TCP route trace').fontSize(22)
              TextInput({ placeholder: 'Domain or IP address', text: this.host }).onChange((value: string) => {
                this.host = value;
                this.decision = '';
              })
              Button('Trace destination').enabled(this.imported && this.host.trim().length > 0).onClick(() => this.trace())
              Text(this.decision).fontFamily('monospace').width('100%')
            }.width('100%').padding(20)
          }
        }.tabBar('Trace')
      }.layoutWeight(1).onChange((index: number) => { if (index === 1) { this.refresh(); } })
    }.width('100%').height('100%')
  }
}
