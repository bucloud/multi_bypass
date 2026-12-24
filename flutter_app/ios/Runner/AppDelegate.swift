import UIKit
import Flutter
import NetworkExtension
import VpnCore

@main
@objc class AppDelegate: FlutterAppDelegate {
    private let appGroup = "group.com.example.multivpn"

    override func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        let controller = window?.rootViewController as! FlutterViewController
        let channel = FlutterMethodChannel(name: "multivpn/methods", binaryMessenger: controller.binaryMessenger)

        channel.setMethodCallHandler { [weak self] call, result in
            guard let self = self else { return }
            switch call.method {
            case "start":
                if let args = call.arguments as? [String: Any] {
                    let defaults = UserDefaults(suiteName: self.appGroup)
                    defaults?.set(args["node_json"], forKey: "node_json")
                    defaults?.set(args["whitelist_json"], forKey: "whitelist_json")
                    defaults?.set(args["client_ip"] ?? "10.172.96.2", forKey: "client_ip")
                    defaults?.set(args["excluded_cidrs"], forKey: "excluded_cidrs")
                    defaults?.set(args["force_mode"] ?? 0, forKey: "force_mode")
                    self.startNETunnel(result: result)
                }
            case "stop":
                NETunnelProviderManager.loadAllFromPreferences { managers, _ in
                    managers?.first?.connection.stopVPNTunnel()
                    result(true)
                }
            case "testNode":
                let nodeJson = (call.arguments as? String) ?? "{}"
                DispatchQueue.global().async {
                    let res = MobileTestNode(nodeJson)
                    DispatchQueue.main.async { result(res) }
                }
            case "startLocalProxy":
                let args = call.arguments as? [String: Any]
                let port = Int32((args?["port"] as? Int) ?? 10809)
                let allowLan = (args?["allow_lan"] as? Bool) ?? true
                result(MobileStartLocalProxy(port, allowLan))
            case "stopLocalProxy":
                MobileStopLocalProxy()
                result(true)
            case "startLocalProxyWithConfig":
                let cfgJson = (call.arguments as? String) ?? "{}"
                result(MobileStartLocalProxyWithConfig(cfgJson))
            case "getLocalProxyStatus":
                result(MobileGetLocalProxyStatusJSON())
            case "getLocalLanIPs":
                result([String]())
            case "getLocalProxyInterfaces":
                result(MobileGetLocalProxyInterfacesJSON())
            case "getLocalProxyConns":
                result(MobileGetLocalProxyConnsJSON())
            case "getLocalProxyHistory":
                result(MobileGetLocalProxyHistoryJSON())
            case "updateLocalProxyRules":
                let rulesJson = (call.arguments as? String) ?? "[]"
                result(MobileUpdateLocalProxyRules(rulesJson))
            case "checkNetworkQuality":
                let nodeJson = (call.arguments as? String) ?? "{}"
                DispatchQueue.global().async {
                    let res = MobileCheckNetworkQuality(nodeJson)
                    DispatchQueue.main.async { result(res) }
                }
            case "getNetworkInfo":
                DispatchQueue.global().async {
                    let info = MobileGetDeviceNetworkInfoJSON()
                    DispatchQueue.main.async { result(info) }
                }
            case "rankNodes":
                let nodesJson = (call.arguments as? String) ?? "[]"
                result(MobileRankNodesJSON(nodesJson))
            case "resetPenalties":
                MobileResetPenalties()
                result(true)
            case "setTuningConfig":
                let cfgJson = (call.arguments as? String) ?? "{}"
                UserDefaults(suiteName: self.appGroup)?.set(cfgJson, forKey: "tuning_json")
                result(MobileSetTuningConfig(cfgJson))
            case "encryptShareConfig":
                let args = call.arguments as? [String: Any] ?? [:]
                let apiUrl = args["api_url"] as? String ?? ""
                let token = args["token"] as? String ?? ""
                let ttl = (args["ttl_seconds"] as? NSNumber)?.int64Value ?? 0
                result(MobileEncryptShareConfig(apiUrl, token, ttl))
            case "decryptShareConfig":
                let cipher = (call.arguments as? String) ?? ""
                result(MobileDecryptShareConfig(cipher))
            case "getAppVersion":
                let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0.0"
                let build = Int(Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1") ?? 1
                result(["version": ver, "build": build])
            case "getStats", "getLogs", "clearLogs":
                NETunnelProviderManager.loadAllFromPreferences { managers, _ in
                    guard let session = managers?.first?.connection as? NETunnelProviderSession else {
                        result(call.method == "getStats" ? "{}" : "")
                        return
                    }
                    let cmd = call.method == "getStats" ? "stats" : (call.method == "getLogs" ? "logs" : "clear_logs")
                    try? session.sendProviderMessage(cmd.data(using: .utf8)!) { data in
                        result(data.flatMap { String(data: $0, encoding: .utf8) } ?? "")
                    }
                }
            default:
                result(FlutterMethodNotImplemented)
            }
        }

        GeneratedPluginRegistrant.register(with: self)
        return super.application(application, didFinishLaunchingWithOptions: launchOptions)
    }

    private func startNETunnel(result: @escaping FlutterResult) {
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let manager = managers?.first ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = "com.example.multivpn.PacketTunnel"
            proto.serverAddress = "MultiChannelVPN"
            manager.protocolConfiguration = proto
            manager.localizedDescription = "MultiChannel VPN"
            manager.isEnabled = true

            manager.saveToPreferences { err in
                if let err = err { result(FlutterError(code: "SAVE_ERR", message: err.localizedDescription, details: nil)); return }
                manager.loadFromPreferences { _ in
                    do {
                        try manager.connection.startVPNTunnel()
                        result(true)
                    } catch {
                        result(FlutterError(code: "START_ERR", message: error.localizedDescription, details: nil))
                    }
                }
            }
        }
    }
}
