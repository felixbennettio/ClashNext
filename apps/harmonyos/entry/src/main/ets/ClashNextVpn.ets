import VpnExtensionAbility from '@ohos.app.ability.VpnExtensionAbility';
import Want from '@ohos.app.ability.Want';
import vpnExtension from '@ohos.net.vpnExtension';
import core from 'libclashnext.so';
import { BUNDLE, OBSERVATION, PROFILE, readProfile, replaceFile, VPN_WANT } from './Profile';

import fs from '@ohos.file.fs';
import util from '@ohos.util';
import { COMMAND, Command, LIVE, fresh, Snapshot, describeRoute, project } from './Live';

export default class ClashNextVpn extends VpnExtensionAbility {
  private session: string = util.generateRandomUUID();
  private replyId: string = '';
  private reply: string = '';
  private connection?: vpnExtension.VpnConnection;
  private closing: boolean = false;
  private timer: number = -1;
  private started: boolean = false;
  private setup?: Promise<void>;

  onCreate(_want: Want): void {
    this.setup = this.connect();
  }

  private record(message: string): void {
    replaceFile(this.context.cacheDir + OBSERVATION, new Date().toISOString() + '\n' + message);
  }

  private async connect(): Promise<void> {
    try {
      const profile = readProfile(this.context.cacheDir + PROFILE);
      this.connection = vpnExtension.createVpnConnection(this.context);
      const config: vpnExtension.VpnConfig = {
        addresses: [{ address: { address: '10.77.0.1', family: 1 }, prefixLength: 30 }],
        routes: [{ interface: 'tun0', destination: { address: { address: '0.0.0.0', family: 1 }, prefixLength: 0 },
          gateway: { address: '0.0.0.0', family: 1 }, hasGateway: false, isDefaultRoute: true }],
        mtu: 1500, isBlocking: false, isIPv4Accepted: true, isIPv6Accepted: false,
        blockedApplications: [BUNDLE]
      };
      const fd = await this.connection.create(config);
      if (this.closing) {
        return; // onDestroy waits for create before releasing the connection.
      }
      core.start(fd, profile);
      this.started = true;
      this.sample();
      this.timer = setInterval(() => {
        try {
          this.sample();
        } catch (_) {
          this.fail();
        }
      }, 3000);
    } catch (_) {
      if (!this.closing) {
        this.fail();
      }
    }
  }

  private consume(): void {
    const path = this.context.cacheDir + COMMAND;
    try {
      if (!fs.accessSync(path)) return;
      const cmd = JSON.parse(fs.readTextSync(path)) as Command;
      fs.unlinkSync(path);
      if (cmd.session !== this.session || cmd.id === this.replyId || !fresh(cmd.issued, Date.now())) return;
      this.replyId = cmd.id;
      if (cmd.op === 'select') {
        this.reply = core.selectGroup(cmd.group, cmd.member) ? '已切换。' : '运行时拒绝了本次选择。';
      } else if (cmd.op === 'trace') {
        this.reply = describeRoute(core.traceConnection(cmd.connection), cmd.connection);
      }
    } catch (_) {
      this.reply = '操作不可用，请刷新后重试。';
    }
  }

  private sample(): void {
    this.consume();
    const result = JSON.parse(core.snapshot()) as Snapshot;
    if (result.schema_version !== 2 || result.status !== 'ok' || result.origin !== 'live_runtime' || !result.takeover.tun_active) {
      throw new Error('TUN snapshot unavailable');
    }
    replaceFile(this.context.cacheDir + LIVE, JSON.stringify(project(result, this.session, this.replyId, this.reply)));
    this.record(`TUN sampled | ${result.rule_count} rules | ${result.traffic.bytes_uploaded} B up | ${result.traffic.bytes_downloaded} B down`);
  }

  private fail(): void {
    this.closing = true;
    this.release('Setup or packet processing failed.').finally(() => {
      vpnExtension.stopVpnExtensionAbility(VPN_WANT).catch(() => {});
    });
  }

  private async release(message: string): Promise<void> {
    clearInterval(this.timer);
    try {
      const path = this.context.cacheDir + LIVE;
      if (fs.accessSync(path)) fs.unlinkSync(path);
    } catch (_) {
      // The UI also expires samples after a missed heartbeat.
    }
    if (this.started) {
      core.stop();
      this.started = false;
    }
    try {
      if (this.connection) {
        await this.connection.destroy();
      }
    } catch (_) {
      message += ' System teardown failed.';
    }
    this.connection = undefined;
    try {
      this.record(message);
    } catch (_) {
      // The sandbox cache can disappear during shutdown.
    }
  }

  onDestroy(): void {
    if (this.closing) {
      return;
    }
    this.closing = true;
    clearInterval(this.timer);
    if (this.started) {
      this.release('VPN extension stopped.');
    } else {
      this.setup?.finally(() => this.release('VPN extension stopped.'));
    }
  }
}
