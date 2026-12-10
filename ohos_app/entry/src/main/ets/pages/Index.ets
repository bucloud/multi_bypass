import { vpnExtension } from '@kit.NetworkKit';
import { common } from '@kit.AbilityKit';
import { http } from '@kit.NetworkKit';
import vpncore from 'libvpncore_napi.so';

@Entry
@Component
struct Index {
  @State tabIndex: number = 0;
  @State status: string = 'DISCONNECTED';
  @State cfUrl: string = 'https://nodes.example.com';
  @State apiToken: string = 'demo-secret';
  @State statsText: string = '{}';
  @State netInfoText: string = '{}';
  @State coreLogs: string = '';
  @State nodes: Array<Record<string, Object>> = [];
  private timerId: number = -1;

  aboutToAppear(): void {
    this.refreshNetInfo();
    this.timerId = setInterval(() => {
      this.statsText = vpncore.getStats();
      if (this.tabIndex === 2) {
        this.coreLogs = vpncore.getLogs();
      }
    }, 1000);
  }

  aboutToDisappear(): void {
    if (this.timerId >= 0) clearInterval(this.timerId);
  }

  refreshNetInfo(): void {
    this.netInfoText = vpncore.getNetworkInfo();
  }

  async loadNodes(): Promise<void> {
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.cfUrl}/api/v1/nodes`, {
        method: http.RequestMethod.GET,
        header: { 'Authorization': `Bearer ${this.apiToken}` }
      });
      const data = JSON.parse(resp.result as string) as Record<string, Object>;
      const ranked = vpncore.rankNodes(JSON.stringify(data['nodes'] ?? []));
      this.nodes = JSON.parse(ranked) as Array<Record<string, Object>>;
    } finally {
      req.destroy();
    }
  }

  async toggleVpn(): Promise<void> {
    const ctx = getContext(this) as common.UIAbilityContext;
    if (this.status === 'CONNECTED') {
      await vpnExtension.stopVpnExtensionAbility({
        bundleName: 'com.example.multivpn',
        abilityName: 'MultiVpnExtAbility'
      }, ctx);
      this.status = 'DISCONNECTED';
      return;
    }
    const node = this.nodes.length > 0 ? this.nodes[0] : {};
    await vpnExtension.startVpnExtensionAbility({
      bundleName: 'com.example.multivpn',
      abilityName: 'MultiVpnExtAbility',
      parameters: {
        'node_json': JSON.stringify(node),
        'whitelist_json': JSON.stringify({ cidrs: ['10.0.0.0/8', '192.168.0.0/16'], domains: ['local'] }),
        'client_ip': '10.172.96.2',
        'force_mode': 0
      }
    }, ctx);
    this.status = 'CONNECTED';
  }

  build() {
    Tabs({ barPosition: BarPosition.End, index: this.tabIndex }) {
      TabContent() {
        Column({ space: 12 }) {
          Text(`状态: ${this.status}`).fontSize(20).fontWeight(FontWeight.Bold)
          Text(`实时统计: ${this.statsText}`).fontSize(12)
          Text(`设备网络与路由: ${this.netInfoText}`).fontSize(12)
          Row({ space: 12 }) {
            Button(this.status === 'CONNECTED' ? '断开连接' : '一键连接').onClick(() => this.toggleVpn())
            Button('刷新网络').onClick(() => this.refreshNetInfo())
          }
        }.padding(16).width('100%').height('100%')
      }.tabBar('状态')

      TabContent() {
        Column({ space: 12 }) {
          TextInput({ text: this.cfUrl, placeholder: 'Cloudflare API 地址' }).onChange((v) => this.cfUrl = v)
          TextInput({ text: this.apiToken, placeholder: 'API Token' }).onChange((v) => this.apiToken = v)
          Button('拉取节点并按优先级/权重排序').onClick(() => this.loadNodes())
          Button('清零节点惩罚值').onClick(() => vpncore.resetPenalties())
        }.padding(16).width('100%').height('100%')
      }.tabBar('配置')

      TabContent() {
        Column({ space: 8 }) {
          Button('清空日志').onClick(() => { vpncore.clearLogs(); this.coreLogs = ''; })
          Scroll() {
            Text(this.coreLogs).fontSize(11).fontFamily('monospace')
          }.layoutWeight(1)
        }.padding(16).width('100%').height('100%')
      }.tabBar('Debug')
    }.onChange((i: number) => this.tabIndex = i)
  }
}
