import NetworkExtension
import VpnCore

class PacketTunnelProvider: NEPacketTunnelProvider, MobilePlatformBridgeProtocol {
    private let appGroup = "group.com.example.multivpn"

    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let defaults = UserDefaults(suiteName: appGroup)
        let nodeJson = defaults?.string(forKey: "node_json") ?? "{}"
        let whitelistJson = defaults?.string(forKey: "whitelist_json") ?? "{}"
        let clientIp = defaults?.string(forKey: "client_ip") ?? "10.172.96.2"
        let excludedCIDRs = defaults?.stringArray(forKey: "excluded_cidrs") ?? []
        let forceMode = Int32(defaults?.integer(forKey: "force_mode") ?? 0)

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: [clientIp], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        ipv4.excludedRoutes = excludedCIDRs.compactMap { parseCIDR($0) }

        var tunMtu = 1380
        if let tuningJson = defaults?.string(forKey: "tuning_json"), !tuningJson.isEmpty {
            _ = MobileSetTuningConfig(tuningJson)
            if let tData = tuningJson.data(using: .utf8),
               let tObj = try? JSONSerialization.jsonObject(with: tData) as? [String: Any],
               let mVal = (tObj["mtu"] as? NSNumber)?.intValue, mVal >= 1200, mVal <= 1500 {
                tunMtu = mVal
            }
        }
        settings.ipv4Settings = ipv4
        var clientIpv6 = ""
        var prefixV6 = 64
        if let data = nodeJson.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let rawV6 = obj["client_ipv6"] as? String, !rawV6.isEmpty {
            let parts = rawV6.split(separator: "/")
            clientIpv6 = String(parts[0])
            if parts.count == 2, let p = Int(parts[1]) { prefixV6 = p }
        }
        var customDns = "8.8.8.8"
        if let tuningJson = defaults?.string(forKey: "tuning_json"),
           let tData = tuningJson.data(using: .utf8),
           let tObj = try? JSONSerialization.jsonObject(with: tData) as? [String: Any],
           let dVal = (tObj["custom_dns"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !dVal.isEmpty {
            customDns = dVal
        } else if let data = nodeJson.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let dVal = (obj["custom_dns"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !dVal.isEmpty {
            customDns = dVal
        }
        if !clientIpv6.isEmpty {
            let ipv6 = NEIPv6Settings(addresses: [clientIpv6], networkPrefixLengths: [NSNumber(value: prefixV6)])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            ipv6.excludedRoutes = excludedCIDRs.compactMap { parseCIDRv6($0) }
            settings.ipv6Settings = ipv6
            settings.dnsSettings = NEDNSSettings(servers: [customDns, "2001:4860:4860::8888"])
        } else {
            settings.dnsSettings = NEDNSSettings(servers: [customDns])
        }
        settings.mtu = NSNumber(value: tunMtu)

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error { completionHandler(error); return }
            guard let self = self else { return }
            var goErr: NSError?
            MobileStartIOSVPN(nodeJson, whitelistJson, forceMode, self, &goErr)
            if let goErr = goErr { completionHandler(goErr); return }
            self.readPacketsFromTUN()
            completionHandler(nil)
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let msg = String(data: messageData, encoding: .utf8) ?? ""
        if msg == "stats" {
            completionHandler?(MobileGetStatsJSON().data(using: .utf8))
            return
        }
        if msg == "logs" {
            completionHandler?(MobileGetLogs().data(using: .utf8))
            return
        }
        if msg == "clear_logs" {
            MobileClearLogs()
            completionHandler?("ok".data(using: .utf8))
            return
        }
        completionHandler?(nil)
    }

    private func readPacketsFromTUN() {
        packetFlow.readPackets { [weak self] packets, _ in
            for pkt in packets { MobilePushPacketFromTUN(pkt) }
            self?.readPacketsFromTUN()
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        MobileStopVPN()
        completionHandler()
    }

    func protectSocket(_ fd: Int32) -> Bool { return true }
    func onStateChanged(_ state: String?, detail: String?) {}
    func writePacket(toTUN pkt: Data?) {
        guard let pkt = pkt else { return }
        let proto = ((pkt.first ?? 0) >> 4) == 6 ? AF_INET6 : AF_INET
        packetFlow.writePackets([pkt], withProtocols: [NSNumber(value: proto)])
    }

    private func parseCIDRv6(_ cidr: String) -> NEIPv6Route? {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2, String(parts[0]).contains(":"), let prefix = Int(parts[1]), prefix >= 0, prefix <= 128 else { return nil }
        return NEIPv6Route(destinationAddress: String(parts[0]), networkPrefixLength: NSNumber(value: prefix))
    }

    private func parseCIDR(_ cidr: String) -> NEIPv4Route? {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2, let prefix = Int(parts[1]), prefix >= 0, prefix <= 32 else { return nil }
        let maskVal: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << (32 - prefix))
        let mask = "\(maskVal >> 24 & 0xff).\(maskVal >> 16 & 0xff).\(maskVal >> 8 & 0xff).\(maskVal & 0xff)"
        return NEIPv4Route(destinationAddress: String(parts[0]), subnetMask: mask)
    }
}
