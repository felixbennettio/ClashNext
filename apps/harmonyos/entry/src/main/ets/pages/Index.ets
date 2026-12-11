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

@Extend(TextInput) function fieldStyle() {
  .width('100%').constraintSize({ minHeight: 48 }).borderRadius(0)
  .backgroundColor($r('app.color.surface')).fontColor($r('app.color.ink'))
  .placeholderColor($r('app.color.secondary')).caretColor($r('app.color.ink'))
  .border({ width: 1, color: $r('app.color.outline') })
}

@Builder function eyebrow(label: string) {
  Text(`// ${label}`).fontFamily('Saira').fontWeight(FontWeight.Bold).fontSize(11)
    .letterSpacing(1.54).fontColor($r('app.color.secondary')).accessibilityLevel('no')
}

@Builder function cutCorner() {
  Path({ width: 6, height: 6, commands: 'M6 0 L6 6 L0 6 Z' }).fill($r('app.color.surface'))
    .hitTestBehavior(HitTestMode.None).accessibilityLevel('no')
}

@Component
struct SectionTitle {
  @Prop title: string = '';
  @Prop label: string = '';
  @Prop large: boolean = false;

  build() {
    Column({ space: 2 }) {
      if (this.label) {
        Text(`// ${this.label}`).fontFamily('Saira').fontWeight(FontWeight.Bold).fontSize(11)
          .letterSpacing(1.54).fontColor($r('app.color.secondary')).accessibilityLevel('no')
      }
      Text(this.title).fontSize(this.large ? 30 : 19).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
    }.alignItems(HorizontalAlign.Start).width('100%')
  }
}

@Component
struct Detail {
  @Prop value: string = '';

  build() {
    Text(this.value).fontSize(14).fontColor($r('app.color.secondary'))
  }
}

@Component
struct EfCounter {
  @Prop label: string = '';
  @Prop value: string = '';

  build() {
    Column({ space: 2 }) {
      Detail({ value: this.label })
      Text(this.value).fontFamily('Saira').fontSize(28).fontWeight(FontWeight.Bold).fontColor($r('app.color.ink'))
    }.alignItems(HorizontalAlign.Start)
  }
}

@Component
struct EfAction {
  @Prop label: string = '';
  @Prop actionEnabled: boolean = true;
  @Prop primary: boolean = false;
  @Prop selected: boolean = false;
  onPress: () => void = () => {};

  build() {
    Stack({ alignContent: Alignment.BottomEnd }) {
      Button(this.label, { type: ButtonType.Normal })
        .width('100%').constraintSize({ minHeight: 48 }).padding({ left: 12, right: 12, top: 8, bottom: 8 })
        .borderRadius(0).fontSize(14).fontWeight(this.primary || this.selected ? FontWeight.Bold : FontWeight.Medium)
        .backgroundColor(this.actionEnabled && (this.primary || this.selected) ? $r('app.color.accent') : $r('app.color.tint'))
        .fontColor(this.actionEnabled && (this.primary || this.selected) ? $r('app.color.command') : $r('app.color.ink'))
        .accessibilityText(this.label + (this.selected ? '，已选中' : ''))
        .enabled(this.actionEnabled).onClick(() => this.onPress())
      cutCorner()
    }
  }
}

@Entry
@Component
struct Index {
  @StorageLink('appearance') appearance: string = 'system';
  @State active: number = 0;
  @State summary: string = '';
  @State feedback: string = '';
  private titles: string[] = ['运行总览', '路由策略', '实时连接', '配置管理', '工具与设置'];
  private sections: string[] = ['OVERVIEW', 'ROUTING POLICY', 'LIVE CONNECTIONS', 'PROFILE MANAGEMENT', 'TOOLS & SETTINGS'];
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
    this.getUIContext().getFont().registerFont({ familyName: 'Saira', familySrc: $rawfile('Saira.ttf') });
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
    this.summary = `${result.counts.rules} 条规则 / ${result.counts.groups} 个策略组 / ${result.counts.nodes} 个节点`;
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
  panel() {
    .width('100%').padding({ left: 14, right: 14, top: 12, bottom: 12 })
    .backgroundColor($r('app.color.surface'))
    .border({ width: { top: 1 }, color: $r('app.color.edge') })
  }

  @Styles
  record() {
    .width('100%').padding({ top: 12, bottom: 12 })
    .border({ width: { top: 1 }, color: $r('app.color.edge') })
  }
  @Builder
  emptyState(value: string) {
    Row({ space: 10 }) {
      Path({ width: 16, height: 32, commands: 'M0 8 L8 0 M0 16 L16 0 M0 24 L16 8 M0 32 L16 16 M8 32 L16 24' })
        .fill(Color.Transparent).stroke($r('app.color.secondary')).strokeWidth(1).opacity(0.42)
        .accessibilityLevel('no')
      Text(value).fontSize(14).fontColor($r('app.color.ink')).layoutWeight(1)
    }.width('100%').constraintSize({ minHeight: 48 }).padding({ left: 6, right: 10, top: 8, bottom: 8 })
      .backgroundColor($r('app.color.tint'))
  }

  @Builder
  tab(index: number, title: string, label: string) {
    Stack({ alignContent: Alignment.BottomEnd }) {
      Column({ space: 2 }) {
        Text(label).fontSize(9).fontFamily('Saira').letterSpacing(0.7).fontWeight(FontWeight.Bold)
          .fontColor(this.active === index ? $r('app.color.command') : $r('app.color.secondary'))
          .accessibilityLevel('no').textAlign(TextAlign.Center)
        Text(title).fontSize(14).fontWeight(this.active === index ? FontWeight.Bold : FontWeight.Regular)
          .fontColor(this.active === index ? $r('app.color.command') : $r('app.color.ink')).textAlign(TextAlign.Center)
      }.justifyContent(FlexAlign.Center).width('100%').height('100%').padding({ left: 2, right: 2 })
        .backgroundColor(this.active === index ? $r('app.color.accent') : $r('app.color.surface'))
      cutCorner()
    }.width('100%').height('100%').padding(3)
      .accessibilityText(title + (this.active === index ? '，当前标签' : ''))
  }

  @Builder
  commandBar() {
    Row({ space: 12 }) {
      Text('ClashNext').layoutWeight(1).fontSize(18).fontWeight(FontWeight.Bold).fontFamily('Saira')
        .letterSpacing(1).fontColor($r('app.color.command_text'))
      Text(this.view ? '已连接' : '无实时采样').fontSize(12).fontColor($r('app.color.command_text'))
        .padding({ left: 8, right: 8, top: 4, bottom: 4 })
        .border({ width: 1, color: $r('app.color.command_muted') })
    }.width('100%').padding({ left: 16, right: 16, top: 10, bottom: 10 })
      .backgroundColor($r('app.color.command'))
  }

  private count(value: number | undefined, unit: string = ''): string {
    return value === undefined ? '—' : `${value}${unit}`;
  }

  @Builder
  console() {
    Column({ space: 16 }) {
      Column({ space: 12 }) {
        eyebrow('SYSTEM TUNNEL')
        Text(this.view ? 'VPN 已连接' : '暂无实时 VPN 采样').fontSize(28).fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.ink'))
        Divider().strokeWidth(1).color($r('app.color.edge'))
        Detail({ value: `路由模式 / ${this.view?.mode ?? '未采样'}` })
        Row({ space: 14 }) {
          EfCounter({ label: '活跃连接', value: this.count(this.view?.active) }).layoutWeight(1)
          EfCounter({ label: '生效规则', value: this.count(this.view?.rules) }).layoutWeight(1)
        }.width('100%').alignItems(VerticalAlign.Top)
        Row({ space: 8 }) {
          EfAction({ label: '启动 VPN', actionEnabled: this.imported && !this.busy, primary: !this.view,
            onPress: () => { this.changeVpn(true); } }).layoutWeight(1)
          EfAction({ label: '停止', actionEnabled: !this.busy, onPress: () => { this.changeVpn(false); } }).layoutWeight(1)
        }.width('100%')
        Detail({ value: this.imported ? '本地配置已就绪。' : '请先在「配置」导入 Clash YAML。' })
        if (this.request) { Detail({ value: this.request }) }
      }.alignItems(HorizontalAlign.Start).panel()
      Column({ space: 10 }) {
        SectionTitle({ title: '实时流量', label: 'LIVE TRAFFIC' })
        if (this.view) {
          Row({ space: 14 }) {
            EfCounter({ label: '累计上传', value: this.count(this.view.uploaded, ' B') }).layoutWeight(1)
            EfCounter({ label: '累计下载', value: this.count(this.view.downloaded, ' B') }).layoutWeight(1)
          }.width('100%').alignItems(VerticalAlign.Top)
        } else {
          this.emptyState('连接 VPN 后，这里会显示隧道流量。')
        }
      }.alignItems(HorizontalAlign.Start).panel()
      Column({ space: 10 }) {
        SectionTitle({ title: '最近一次扩展观测', label: 'LATEST EXTENSION SAMPLE' })
        Text(this.observation).fontSize(14).fontFamily('monospace').fontColor($r('app.color.ink'))
        Detail({ value: '记录可能早于本次启动。流量为采样时的累计字节数。' })
        EfAction({ label: '刷新记录', onPress: () => this.refresh() })
      }.alignItems(HorizontalAlign.Start).panel()
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  strategy() {
    Column({ space: 16 }) {
      if (this.view) {
        Column({ space: 10 }) {
          SectionTitle({ title: '策略组', label: 'POLICY GROUPS' })
          Detail({ value: `当前模式 / ${this.view.mode}` })
          TextInput({ placeholder: '搜索策略组或节点', text: this.query }).fieldStyle()
            .accessibilityText('搜索策略组或节点').onChange((value: string) => { this.query = value; })
          EfAction({ label: this.sortRtt ? '延迟顺序' : '配置顺序', selected: this.sortRtt,
            onPress: () => { this.sortRtt = !this.sortRtt; } })
          if (!this.inspecting && this.reply) { Detail({ value: this.reply }) }
          if (this.view.groups.length === 0) {
            this.emptyState('当前运行配置没有策略组。')
          } else if (!this.view.groups.some((g: Group) => this.members(g).length > 0)) {
            this.emptyState('没有匹配的策略组成员，请换一个搜索词。')
          }
        }.alignItems(HorizontalAlign.Start).panel()
        ForEach(this.view.groups, (g: Group) => {
          if (this.members(g).length > 0) {
            Column({ space: 8 }) {
              SectionTitle({ title: g.name })
              Detail({ value: `${g.kind} / 当前 ${g.now}` })
              ForEach(this.members(g), (m: Member) => {
                Column({ space: 6 }) {
                  Row({ space: 8 }) {
                    Text(m.name).layoutWeight(1).fontWeight(m.name === g.now ? FontWeight.Bold : FontWeight.Medium)
                      .fontColor($r('app.color.ink'))
                    if (m.name === g.now) {
                      Text('已选').fontSize(12).fontWeight(FontWeight.Bold).padding({ left: 8, right: 8, top: 4, bottom: 4 })
                        .fontColor($r('app.color.command')).backgroundColor($r('app.color.accent'))
                    }
                  }.width('100%')
                  Detail({ value: `${m.protocol || '策略成员'} / RTT ${this.latency(m.probe)}` })
                  Detail({ value: `握手 ${this.latency(m.handshake)} / EWMA ${this.latency(m.ewma)}` })
                  if (m.name !== g.now && g.kind === 'select') {
                    EfAction({ label: '选择', actionEnabled: !this.pending, onPress: () => this.send('select', g.name, m.name, 0) })
                  }
                }.alignItems(HorizontalAlign.Start).record()
              })
            }.alignItems(HorizontalAlign.Start).panel()
          }
        })
      } else {
        Column({ space: 8 }) {
          SectionTitle({ title: '暂无实时策略', label: 'LIVE POLICY' })
          Detail({ value: this.imported ? this.summary : '请先导入本地配置。' })
          this.emptyState('连接 VPN 后可查看并切换运行时策略。')
        }.alignItems(HorizontalAlign.Start).panel()
      }
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  connections() {
    Column({ space: 16 }) {
      if (this.view) {
        if (this.inspecting && this.reply) {
          Column({ space: 8 }) {
            SectionTitle({ title: `路由详情 / #${this.inspecting}`, label: 'ROUTE DETAILS' })
            Detail({ value: this.reply })
          }.alignItems(HorizontalAlign.Start).panel()
        }
        Column({ space: 8 }) {
          SectionTitle({ title: `活跃连接 / ${this.view.active ?? this.view.connections.length}`, label: 'ACTIVE CONNECTIONS' })
          Detail({ value: '已有连接沿用建立时出口。' })
          if (this.view.connections.length === 0) {
            this.emptyState('观测到的连接将显示在这里。')
          }
          ForEach(this.view.connections, (c: ConnectionRow) => {
            Column({ space: 6 }) {
              SectionTitle({ title: `${c.host || c.destination_ip || '未知目标'}:${c.destination_port}` })
              Detail({ value: `#${c.id} / ${c.network} / ${c.rule || '规则未知'}` })
              Detail({ value: `连接链 / ${c.chains.join(' ← ') || '—'}` })
              Detail({ value: `节点出口观测 / ${c.exit}` })
              Detail({ value: `↑ ${c.upload} B / ↓ ${c.download} B` })
              EfAction({ label: '查看建立时路由', actionEnabled: !this.pending, onPress: () => this.send('trace', '', '', c.id) })
            }.alignItems(HorizontalAlign.Start).record()
          })
        }.alignItems(HorizontalAlign.Start).panel()
      } else {
        Column({ space: 8 }) {
          SectionTitle({ title: '暂无实时连接数据', label: 'LIVE CONNECTIONS' })
          this.emptyState('收到 VPN 扩展采样后，这里会显示活跃连接。')
        }.alignItems(HorizontalAlign.Start).panel()
      }
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  profilePage() {
    Column() {
      Column({ space: 12 }) {
        SectionTitle({ title: '本地 Clash YAML', label: 'LOCAL CLASH YAML' })
        if (this.imported) {
          Detail({ value: this.summary })
        } else {
          this.emptyState('通过检查的本地配置会显示在这里。')
        }
        Detail({ value: '从设备选择文件，上限为 8 MiB。通过检查后将替换当前配置。' })
        EfAction({ label: '导入配置', actionEnabled: !this.busy, primary: true, onPress: () => { this.choose(); } })
        if (this.feedback) { Detail({ value: this.feedback }) }
      }.alignItems(HorizontalAlign.Start).panel()
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  @Builder
  themeOption(label: string, mode: string) {
    EfAction({ label: label, selected: this.appearance === mode, onPress: () => this.applyTheme(mode) }).layoutWeight(1)
  }

  @Builder
  tools() {
    Column({ space: 16 }) {
      Column({ space: 12 }) {
        SectionTitle({ title: '外观主题', label: 'APPEARANCE' })
        Row({ space: 6 }) {
          this.themeOption('浅色', 'light')
          this.themeOption('深色', 'dark')
          this.themeOption('跟随系统', 'system')
        }.width('100%')
      }.alignItems(HorizontalAlign.Start).panel()
      Column({ space: 12 }) {
        SectionTitle({ title: '离线 TCP 路由模拟', label: 'OFFLINE TCP ROUTE SIMULATION' })
        Detail({ value: this.imported ? '使用当前本地配置评估目标地址。' : '请先在「配置」导入文件。' })
        TextInput({ placeholder: '域名或 IP 地址', text: this.host }).fieldStyle()
          .accessibilityText('域名或 IP 地址').onChange((value: string) => {
            this.host = value;
            this.decision = '';
          })
        EfAction({ label: '模拟路由', actionEnabled: this.imported && this.host.trim().length > 0,
          primary: true, onPress: () => this.trace() })
        if (this.decision) {
          Text(this.decision).fontFamily('monospace').fontSize(14).fontColor($r('app.color.ink')).width('100%')
        }
      }.alignItems(HorizontalAlign.Start).panel()
    }.width('100%').constraintSize({ maxWidth: 720 }).padding(16)
  }

  build() {
    Column() {
      this.commandBar()
      Column() {
        SectionTitle({ title: this.titles[this.active], label: this.sections[this.active], large: true })
      }.width('100%').constraintSize({ maxWidth: 720 }).padding({ left: 16, right: 16, top: 16, bottom: 2 })
      Tabs({ barPosition: BarPosition.End, index: this.active }) {
        TabContent() {
          Scroll() { this.console() }.align(Alignment.Top)
        }.tabBar(this.tab(0, '首页', 'HOME'))
        TabContent() {
          Scroll() { this.strategy() }.align(Alignment.Top)
        }.tabBar(this.tab(1, '策略', 'POLICY'))
        TabContent() {
          Scroll() { this.connections() }.align(Alignment.Top)
        }.tabBar(this.tab(2, '连接', 'LINKS'))
        TabContent() {
          Scroll() { this.profilePage() }.align(Alignment.Top)
        }.tabBar(this.tab(3, '配置', 'PROFILE'))
        TabContent() {
          Scroll() { this.tools() }.align(Alignment.Top)
        }.tabBar(this.tab(4, '更多', 'MORE'))
      }.layoutWeight(1).barMode(BarMode.Fixed).barHeight(60).animationDuration(0)
        .barBackgroundColor($r('app.color.surface')).divider({ strokeWidth: 1, color: $r('app.color.edge') })
        .onChange((index: number) => {
          this.active = index;
          if (index <= 2) { this.refresh(); }
        })
    }.width('100%').height('100%').backgroundColor($r('app.color.launch_bg'))
  }
}
