import { VpnExtensionAbility, vpnExtension } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';
import vpncore from 'libvpncore_napi.so';

export default class MultiVpnExtAbility extends VpnExtensionAbility {
  private vpnConn: vpnExtension.VpnConnection | undefined = undefined;

  onCreate(want: Want): void {
    const nodeJson = (want.parameters?.['node_json'] as string) ?? '{}';
    const whitelistJson = (want.parameters?.['whitelist_json'] as string) ?? '{}';
    const clientIp = (want.parameters?.['client_ip'] as string) ?? '10.172.96.2';
    const forceMode = (want.parameters?.['force_mode'] as number) ?? 0;

    this.vpnConn = vpnExtension.createVpnConnection(this.context);
    const config: vpnExtension.VpnConfig = {
      addresses: [{
        address: { address: clientIp, family: 1 },
        prefixLength: 24
      }],
      mtu: 1380,
      dnsAddresses: ['1.1.1.1'],
      blockedApplications: ['com.example.multivpn']
    };

    this.vpnConn.create(config).then((tunFd: number) => {
      const errMsg = vpncore.startVpn(tunFd, nodeJson, whitelistJson, forceMode);
      if (errMsg && errMsg.length > 0) {
        console.error('StartOhosVPN failed: ' + errMsg);
        this.vpnConn?.destroy();
      }
    }).catch((err: Error) => {
      console.error('Create VpnConnection failed: ' + err.message);
    });
  }

  onDestroy(): void {
    vpncore.stopVpn();
    this.vpnConn?.destroy();
    this.vpnConn = undefined;
  }
}
