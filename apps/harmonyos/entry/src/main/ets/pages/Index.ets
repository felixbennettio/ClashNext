import common from '@ohos.app.ability.common';
import ConfigurationConstant from '@ohos.app.ability.ConfigurationConstant';
import picker from '@ohos.file.picker';
import util from '@ohos.util';
import { COMMAND, Command, ConnectionRow, fresh, Group, LIVE, MAX_AGE, Member, View } from '../Live';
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

PersistentStorage.persistProp('appearance', 'system');

@Entry
@Component
struct Index {
  @StorageLink('appearance') appearance: string = 'system';
  @State active: number = 0;
  @State summary: string = '';
  @State feedback: string = '';
  private titles: string[] = ['ClashNext', '策略', '连接', '配置', '更多'];
  @State imported: boolean = false;
  @State busy: boolean = false;
  @State host: string = '';
  @State decision: string = '';
  @State observation: string = '';
  @State request: string = '';
  @State view: View | null = null;
  @State query: string = '';
  @State sortRtt: boolean = false;
  @State pending: string = '';
  @State reply: string = '';
  @State inspecting: number = 0;
  private issued: number = 0;
  private timer: number = -1;
  private profile?: ArrayBuffer;
  private context: common.UIAbilityContext = getContext(this) as common.UIAbilityContext;

  aboutToAppear(): void {
    this.applyTheme(this.appearance);
    const path = this.context.cacheDir + PROFILE;
    try {
      if (fs.accessSync(path)) {
        this.accept(readProfile(path), false);
      }
    } catch (_) {
      this.feedback = '无法读取上次保存的配置，请重新导入。';
    }
    this.refresh();
  }

  onPageShow(): void {
    this.refresh();
    clearInterval(this.timer);
    this.timer = setInterval(() => this.refresh(), 1500);
  }

  onPageHide(): void {
    clearInterval(this.timer);
  }

  aboutToDisappear(): void {
    clearInterval(this.timer);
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
    this.feedback = '';
    this.summary = `${result.counts.rules} 条规则 · ${result.counts.groups} 个策略组 · ${result.counts.nodes} 个节点`;
  }

  private async choose(): Promise<void> {
    this.busy = true;
    try {
      const selected = await new picker.DocumentViewPicker(this.context).select({ maxSelectNumber: 1 });
      if (selected.length > 0) {
        this.accept(readProfile(selected[0]), true);
      }
    } catch (_) {
      this.feedback = this.imported ? '导入失败，已保留原配置。' : '导入失败，请选择可读取的 Clash YAML 文件。';
    } finally {
      this.busy = false;
    }
  }

  private refresh(): void {
    try {
      const view = JSON.parse(fs.readTextSync(this.context.cacheDir + LIVE)) as View;
      if (!fresh(view.sampled, Date.now())) throw new Error('Expired snapshot');
      if (this.view?.session !== view.session) {
        this.pending = '';
        this.reply = '';
        this.inspecting = 0;
      }
      if (this.pending && view.replyId === this.pending) {
        this.pending = '';
        this.reply = view.reply;
      } else if (this.pending && Date.now() - this.issued > MAX_AGE) {
        this.pending = '';
        this.reply = '请求超时，请重试。';
      }
      this.view = view;
    } catch (_) {
      this.view = null;
      this.pending = '';
      this.reply = '';
      this.inspecting = 0;
    }
    try {
      this.observation = fs.readTextSync(this.context.cacheDir + OBSERVATION);
    } catch (_) {
      this.observation = '尚无可读取的扩展观测记录。';
    }
  }

  private send(op: string, group: string, member: string, connection: number): void {
    const session = this.view?.session;
    this.refresh();
    if (!session || this.view?.session !== session || this.pending) return;
    const cmd: Command = { session: session, id: util.generateRandomUUID(), issued: Date.now(),
      op: op, group: group, member: member, connection: connection };
    this.inspecting = connection;
    try {
      replaceFile(this.context.cacheDir + COMMAND, JSON.stringify(cmd));
      this.pending = cmd.id;
      this.issued = cmd.issued;
      this.reply = '等待扩展响应…';
    } catch (_) {
      this.reply = '无法提交请求。';
    }
  }

  private members(group: Group): Member[] {
    const q = this.query.trim().toLowerCase();
    const rows = group.members.filter((m: Member) => m.name.toLowerCase().includes(q) || group.name.toLowerCase().includes(q));
    if (this.sortRtt) rows.sort((a: Member, b: Member) => (a.probe ?? Number.MAX_VALUE) - (b.probe ?? Number.MAX_VALUE));
    return rows;
  }

  private latency(value: number | null): string {
    return value === null ? '—' : `${value} ms`;
  }

  private async changeVpn(start: boolean): Promise<void> {
    this.busy = true;
    try {
      if (start) {
        await vpnExtension.startVpnExtensionAbility(VPN_WANT);
        this.request = '已提交启动请求。';
      } else {
        await vpnExtension.stopVpnExtensionAbility(VPN_WANT);
        this.request = '已提交停止请求。';
      }
    } catch (_) {
      this.request = '系统 VPN 请求失败或授权被拒绝。';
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
      this.decision = '无法模拟路由，请检查目标地址（1–255 个 UTF-8 字节）。';
    }
  }

  private applyTheme(mode: string): void {
    let colorMode = ConfigurationConstant.ColorMode.COLOR_MODE_NOT_SET;
    if (mode === 'light') {
      colorMode = ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT;
    } else if (mode === 'dark') {
      colorMode = ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
    }
    this.context.getApplicationContext().setColorMode(colorMode);
    this.appearance = mode;
  }

  @Styles
  card() {
    .width('100%').padding(16).backgroundColor($r('app.color.surface'))
    .borderRadius(18).border({ width: 1, color: $r('app.color.edge') })
  }

  @Builder
  heading(title: string) {
    Text(title).fontSize(19).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
  }

  @Builder
  detail(value: string) {
    Text(value).fontSize(14).lineHeight(21).fontColor($r('app.color.secondary'))
  }

  @Builder
  sampleCard() {
    Column({ space: 10 }) {
      this.heading('最近一次扩展观测')
      Text(this.observation).fontSize(14).fontFamily('monospace').fontColor($r('app.color.ink'))
      this.detail('记录可能早于本次启动。流量为采样时的累计字节数。')
      Button('刷新记录').onClick(() => this.refresh())
    }.alignItems(HorizontalAlign.Start).card()
  }

  @Builder
  strategy() {
    Column({ space: 12 }) {
      if (this.view) {
        Row({ space: 8 }) {
          TextInput({ placeholder: '搜索策略组或节点', text: this.query }).layoutWeight(1)
            .onChange((value: string) => { this.query = value; })
          Button(this.sortRtt ? '延迟顺序' : '配置顺序').onClick(() => { this.sortRtt = !this.sortRtt; })
        }
        this.detail(`当前模式 · ${this.view.mode}`)
        if (!this.inspecting && this.reply) { this.detail(this.reply) }
        if (this.view.groups.length === 0) { this.detail('运行时没有策略组。') }
        ForEach(this.view.groups, (g: Group) => {
          if (this.members(g).length > 0) {
            Column({ space: 8 }) {
              this.heading(g.name)
              this.detail(`${g.kind} · 当前 ${g.now}`)
              ForEach(this.members(g), (m: Member) => {
                Row({ space: 8 }) {
                  Column({ space: 4 }) {
                    Text(m.name).fontWeight(FontWeight.Medium).fontColor($r('app.color.ink'))
                    this.detail(`${m.protocol || '策略成员'} · RTT ${this.latency(m.probe)}`)
                    this.detail(`握手 ${this.latency(m.handshake)} · EWMA ${this.latency(m.ewma)}`)
                  }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                  if (m.name === g.now) {
                    Text('已选').fontColor($r('app.color.accent'))
                  } else if (g.kind === 'select') {
                    Button('选择').enabled(!this.pending).onClick(() => this.send('select', g.name, m.name, 0))
                  }
                }.width('100%').padding(10).backgroundColor($r('app.color.tint')).borderRadius(12)
              })
            }.alignItems(HorizontalAlign.Start).card()
          }
        })
      } else {
        this.heading('暂无实时策略')
        this.detail(this.imported ? this.summary : '请先导入本地配置。')
        this.detail('连接 VPN 后可查看并切换运行时策略。')
      }
    }.width('100%').padding(16).alignItems(HorizontalAlign.Start)
  }

  @Builder
  connections() {
    Column({ space: 12 }) {
      if (this.view) {
        this.heading(`活动连接 · ${this.view.connections.length}`)
        this.detail('已有连接沿用建立时出口。')
        if (this.view.connections.length === 0) { this.detail('当前没有活动连接。') }
        if (this.inspecting && this.reply) {
          Column({ space: 8 }) {
            this.heading(`路由详情 · #${this.inspecting}`)
            this.detail(this.reply)
          }.alignItems(HorizontalAlign.Start).card()
        }
        ForEach(this.view.connections, (c: ConnectionRow) => {
          Column({ space: 8 }) {
            this.heading(`${c.host || c.destination_ip || '未知目标'}:${c.destination_port}`)
            this.detail(`#${c.id} · ${c.network} · ${c.rule || '规则未知'}`)
            this.detail(`连接链 · ${c.chains.join(' ← ') || '—'}`)
            this.detail(`节点出口观测 · ${c.exit}`)
            this.detail(`↑ ${c.upload} B   ↓ ${c.download} B`)
            Button('查看建立时路由').enabled(!this.pending).onClick(() => this.send('trace', '', '', c.id))
          }.alignItems(HorizontalAlign.Start).card()
        })
      } else {
        this.heading('暂无实时连接数据')
        this.detail('尚未收到有效的 VPN 扩展采样。')
      }
    }.width('100%').padding(16).alignItems(HorizontalAlign.Start)
  }

  @Builder
  themeOption(label: string, mode: string) {
    Button(label).layoutWeight(1).fontSize(14)
      .backgroundColor(this.appearance === mode ? $r('app.color.accent') : $r('app.color.tint'))
      .fontColor(this.appearance === mode ? Color.White : $r('app.color.ink'))
      .accessibilityText(label + (this.appearance === mode ? '，已选中' : ''))
      .onClick(() => this.applyTheme(mode))
  }

  build() {
    Column() {
      Text(this.titles[this.active]).fontSize(30).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
        .width('100%').padding({ left: 20, top: 18, bottom: 8 })
      Tabs({ barPosition: BarPosition.End, index: this.active }) {
        TabContent() {
          Scroll() {
            Column({ space: 12 }) {
              Column({ space: 12 }) {
                this.heading('IPv4 VPN')
                this.detail(this.imported ? '本地配置已就绪' : '请先在「配置」导入 Clash YAML。')
                Row({ space: 8 }) {
                  Button('启动 VPN').layoutWeight(1).backgroundColor($r('app.color.accent'))
                    .enabled(this.imported && !this.busy).onClick(() => { this.changeVpn(true); })
                  Button('停止').layoutWeight(1).backgroundColor($r('app.color.tint')).fontColor($r('app.color.ink'))
                    .enabled(!this.busy).onClick(() => { this.changeVpn(false); })
                }.width('100%')
                if (this.request.length > 0) {
                  this.detail(this.request)
                }
              }.alignItems(HorizontalAlign.Start).card()
              this.sampleCard()
            }.width('100%').padding(16)
          }.align(Alignment.Top)
        }.tabBar('首页')
        TabContent() {
          Scroll() { this.strategy() }.align(Alignment.Top)
        }.tabBar('策略')
        TabContent() {
          Scroll() { this.connections() }.align(Alignment.Top)
        }.tabBar('连接')
        TabContent() {
          Scroll() {
            Column({ space: 12 }) {
              this.heading('本地 Clash YAML')
              this.detail(this.imported ? this.summary : '尚未导入配置')
              this.detail('从设备选择文件，上限为 8 MiB。通过检查后将替换当前配置。')
              Button('导入配置').enabled(!this.busy).backgroundColor($r('app.color.accent'))
                .onClick(() => { this.choose(); })
              if (this.feedback.length > 0) {
                this.detail(this.feedback)
              }
            }.alignItems(HorizontalAlign.Start).card().margin({ top: 16, bottom: 16 })
          }.align(Alignment.Top).padding({ left: 16, right: 16 })
        }.tabBar('配置')
        TabContent() {
          Scroll() {
            Column({ space: 12 }) {
              Column({ space: 12 }) {
                this.heading('外观主题')
                Row({ space: 6 }) {
                  this.themeOption('浅色', 'light')
                  this.themeOption('深色', 'dark')
                  this.themeOption('跟随系统', 'system')
                }.width('100%')
              }.alignItems(HorizontalAlign.Start).card()
              Column({ space: 12 }) {
                this.heading('离线 TCP 路由模拟')
                this.detail(this.imported ? '使用当前本地配置评估目标地址。' : '请先在「配置」导入文件。')
                TextInput({ placeholder: '域名或 IP 地址', text: this.host }).onChange((value: string) => {
                  this.host = value;
                  this.decision = '';
                })
                Button('模拟路由').enabled(this.imported && this.host.trim().length > 0).onClick(() => this.trace())
                if (this.decision.length > 0) {
                  Text(this.decision).fontFamily('monospace').fontSize(14).fontColor($r('app.color.ink')).width('100%')
                }
              }.alignItems(HorizontalAlign.Start).card()
            }.width('100%').padding(16)
          }.align(Alignment.Top)
        }.tabBar('更多')
      }.layoutWeight(1).barBackgroundColor($r('app.color.surface')).onChange((index: number) => {
        this.active = index;
        if (index <= 2) {
          this.refresh();
        }
      })
    }.width('100%').height('100%').backgroundColor($r('app.color.launch_bg'))
  }
}
