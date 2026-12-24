import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

class VpnEngine {
  static const _method = MethodChannel('multivpn/methods');
  static const _events = EventChannel('multivpn/events');
  static const _desktopBase = 'http://127.0.0.1:17890';
  static const _envAppVersion = String.fromEnvironment('APP_VERSION', defaultValue: '');

  static bool get isDesktop => Platform.isMacOS || Platform.isWindows;

  Stream<Map<String, dynamic>>? _desktopStatusStream;

  Stream<Map<String, dynamic>> get statusStream {
    if (!isDesktop) {
      return _events.receiveBroadcastStream().map((e) => Map<String, dynamic>.from(e));
    }
    _desktopStatusStream ??= Stream<Map<String, dynamic>>.multi((controller) {
      String lastState = '';
      String lastDetail = '';
      final timer = Timer.periodic(const Duration(seconds: 1), (_) async {
        try {
          final resp = await http
              .get(Uri.parse('$_desktopBase/status'))
              .timeout(const Duration(seconds: 2));
          if (resp.statusCode == 200) {
            final data = jsonDecode(resp.body) as Map<String, dynamic>;
            final st = (data['state'] ?? 'DISCONNECTED').toString();
            final dt = (data['detail'] ?? '').toString();
            if (st != lastState || dt != lastDetail) {
              lastState = st;
              lastDetail = dt;
              controller.add({'state': st, 'detail': dt});
            }
          }
        } catch (_) {}
      });
      controller.onCancel = () => timer.cancel();
    });
    return _desktopStatusStream!;
  }

  String _desktopCorePath() {
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    if (Platform.isMacOS) {
      final resPath = '${File(Platform.resolvedExecutable).parent.parent.path}/Resources/multivpn-core';
      if (File(resPath).existsSync()) return resPath;
      return '$exeDir/multivpn-core';
    }
    return '$exeDir\\multivpn-core.exe';
  }

  Future<Map<String, dynamic>?> _desktopHealth() async {
    try {
      final resp = await http
          .get(Uri.parse('$_desktopBase/health'))
          .timeout(const Duration(milliseconds: 900));
      if (resp.statusCode == 200) {
        return jsonDecode(resp.body) as Map<String, dynamic>;
      }
    } catch (_) {}
    return null;
  }

  Future<void> _ensureDesktopDaemon({bool requireElevated = false}) async {
    final h = await _desktopHealth();
    if (h != null && (!requireElevated || h['elevated'] == true)) {
      return;
    }

    final corePath = _desktopCorePath();
    if (!File(corePath).existsSync()) {
      throw Exception('未找到桌面内核程序: $corePath');
    }

    if (requireElevated) {
      if (Platform.isMacOS) {
        String shQuote(String s) => "'${s.replaceAll("'", "'\\''")}'";
        String asEscape(String s) => s.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
        final qPath = shQuote(corePath);
        final shellCmd =
            'killall multivpn-core 2>/dev/null || true; '
            'sleep 0.2; '
            'chmod +x $qPath 2>/dev/null || true; '
            'xattr -d com.apple.quarantine $qPath 2>/dev/null || true; '
            'rm -f /tmp/multivpn-core.log 2>/dev/null || true; '
            'nohup $qPath -listen 127.0.0.1:17890 </dev/null >/tmp/multivpn-core.log 2>&1 &';
        final res = await Process.run('osascript', [
          '-e',
          'do shell script "${asEscape(shellCmd)}" with administrator privileges',
        ]);
        if (res.exitCode != 0) {
          final errMsg = '${res.stderr}'.trim();
          throw Exception('管理员授权取消或失败: ${errMsg.isEmpty ? "exit ${res.exitCode}" : errMsg}');
        }
      } else if (Platform.isWindows) {
        final escaped = corePath.replaceAll("'", "''");
        final res = await Process.run('powershell', [
          '-NoProfile',
          '-Command',
          "Stop-Process -Name 'multivpn-core' -Force -ErrorAction SilentlyContinue; Start-Process -FilePath '$escaped' -ArgumentList '-listen','127.0.0.1:17890' -Verb RunAs -WindowStyle Hidden",
        ]);
        if (res.exitCode != 0) {
          throw Exception('管理员授权失败: ${res.stderr}');
        }
      }
    } else {
      await Process.start(
        corePath,
        ['-listen', '127.0.0.1:17890'],
        mode: ProcessStartMode.detached,
      );
    }

    for (var i = 0; i < 20; i++) {
      await Future.delayed(const Duration(milliseconds: 250));
      final ready = await _desktopHealth();
      if (ready != null && (!requireElevated || ready['elevated'] == true)) {
        return;
      }
    }
    String logTail = '';
    if (Platform.isMacOS) {
      try {
        final lf = File('/tmp/multivpn-core.log');
        if (lf.existsSync()) {
          final txt = lf.readAsStringSync().trim();
          if (txt.isNotEmpty) {
            logTail = '\n内核日志: ${txt.length > 300 ? txt.substring(txt.length - 300) : txt}';
          }
        }
      } catch (_) {}
    }
    throw Exception('桌面内核启动超时，请检查权限或端口 17890$logTail');
  }

  Future<String> _desktopPost(String path, Map<String, dynamic> body, {bool requireElevated = false}) async {
    await _ensureDesktopDaemon(requireElevated: requireElevated);
    final resp = await http.post(
      Uri.parse('$_desktopBase$path'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(body),
    );
    if (resp.statusCode >= 400) {
      throw Exception(resp.body);
    }
    return resp.body;
  }

  Future<String> _desktopGet(String path) async {
    await _ensureDesktopDaemon();
    final resp = await http.get(Uri.parse('$_desktopBase$path'));
    return resp.body;
  }

  Future<Map<String, dynamic>> fetchCuratedRoutes(String cfApiUrl, String token) async {
    final baseUrl = cfApiUrl.trim().replaceAll(RegExp(r'/+$'), '');
    final resp = await http.get(
      Uri.parse('$baseUrl/api/v1/routes'),
      headers: {'Authorization': 'Bearer $token'},
    ).timeout(const Duration(seconds: 10));
    if (resp.statusCode != 200) {
      final bodySnip = resp.body.length > 200 ? resp.body.substring(0, 200) : resp.body;
      throw Exception('GET $baseUrl/api/v1/routes 失败: HTTP ${resp.statusCode} $bodySnip');
    }
    return jsonDecode(resp.body) as Map<String, dynamic>;
  }

  Future<List<Map<String, dynamic>>> fetchNodes(String cfApiUrl, String token) async {
    final resp = await http.get(
      Uri.parse('$cfApiUrl/api/v1/nodes'),
      headers: {'Authorization': 'Bearer $token'},
    );
    if (resp.statusCode != 200) {
      final bodySnip = resp.body.length > 200 ? resp.body.substring(0, 200) : resp.body;
      throw Exception('GET $cfApiUrl/api/v1/nodes 失败: HTTP ${resp.statusCode} $bodySnip');
    }
    final decoded = jsonDecode(resp.body);
    if (decoded is List) {
      return decoded.map((e) => Map<String, dynamic>.from(e as Map)).toList();
    }
    final data = decoded as Map<String, dynamic>;
    return List<Map<String, dynamic>>.from(data['nodes'] ?? const []);
  }

  Future<Map<String, dynamic>?> leasePeer(String cfApiUrl, String token, String nodeId, String deviceId) async {
    final url = '$cfApiUrl/api/v1/lease';
    try {
      final resp = await http.post(
        Uri.parse(url),
        headers: {
          'Authorization': 'Bearer $token',
          'Content-Type': 'application/json',
        },
        body: jsonEncode({'node_id': nodeId, 'device_id': deviceId}),
      ).timeout(const Duration(seconds: 8));
      if (resp.statusCode == 200) {
        return jsonDecode(resp.body) as Map<String, dynamic>;
      }
      final bodySnip = resp.body.length > 200 ? resp.body.substring(0, 200) : resp.body;
      return {'_error': 'POST /api/v1/lease (node=$nodeId) HTTP ${resp.statusCode}: $bodySnip'};
    } catch (e) {
      return {'_error': 'POST /api/v1/lease (node=$nodeId) 异常: $e'};
    }
  }

  Future<Map<String, dynamic>> testNode(Map<String, dynamic> node) async {
    if (isDesktop) {
      final raw = await _desktopPost('/test_node', {'node_json': jsonEncode(node)});
      return jsonDecode(raw) as Map<String, dynamic>;
    }
    final raw = await _method.invokeMethod<String>('testNode', jsonEncode(node));
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<String> startLocalProxy({int port = 10809, bool allowLan = true}) async {
    if (isDesktop) {
      try {
        await _desktopPost('/local_proxy/start', {'port': port, 'allow_lan': allowLan});
        return '';
      } catch (e) {
        return e.toString();
      }
    }
    final res = await _method.invokeMethod<String>('startLocalProxy', {'port': port, 'allow_lan': allowLan});
    return res ?? '';
  }

  Future<void> stopLocalProxy() async {
    if (isDesktop) {
      try {
        await _desktopPost('/local_proxy/stop', {});
      } catch (_) {}
      return;
    }
    await _method.invokeMethod('stopLocalProxy');
  }

  Future<String> startLocalProxyWithConfig(Map<String, dynamic> config) async {
    if (isDesktop) {
      try {
        await _desktopPost('/local_proxy/start', config);
        return '';
      } catch (e) {
        return e.toString();
      }
    }
    final res = await _method.invokeMethod<String>('startLocalProxyWithConfig', jsonEncode(config));
    return res ?? '';
  }

  Future<List<Map<String, String>>> getLocalLanIps() async {
    final result = <Map<String, String>>[];
    final seen = <String>{};
    void addEntry(String name, String ip) {
      if (ip.isEmpty || ip.startsWith('127.') || ip.startsWith('169.254.') || seen.contains(ip)) return;
      seen.add(ip);
      result.add({'name': name, 'ip': ip});
    }
    if (!isDesktop) {
      try {
        final raw = await _method.invokeMethod<List<dynamic>>('getLocalLanIPs') ?? const [];
        for (final item in raw) {
          final s = item.toString();
          final idx = s.indexOf(':');
          if (idx > 0) {
            addEntry(s.substring(0, idx), s.substring(idx + 1));
          } else {
            addEntry('lan', s);
          }
        }
      } catch (_) {}
    }
    try {
      final ifaces = await NetworkInterface.list(type: InternetAddressType.IPv4, includeLoopback: false);
      for (final iface in ifaces) {
        final n = iface.name.toLowerCase();
        if (n.startsWith('tun') || n.startsWith('ppp') || n.startsWith('utun') || n.startsWith('rmnet')) continue;
        for (final addr in iface.addresses) {
          addEntry(iface.name, addr.address);
        }
      }
    } catch (_) {}
    return result;
  }

    Future<Map<String, dynamic>> getLocalProxyStatus() async {
    if (isDesktop) {
      try {
        final raw = await _desktopGet('/local_proxy/status');
        return jsonDecode(raw) as Map<String, dynamic>;
      } catch (_) {
        return {};
      }
    }
    final raw = await _method.invokeMethod<String>('getLocalProxyStatus');
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<List<Map<String, dynamic>>> getLocalProxyInterfaces() async {
    try {
      final raw = isDesktop
          ? await _desktopGet('/local_proxy/interfaces')
          : (await _method.invokeMethod<String>('getLocalProxyInterfaces') ?? '[]');
      final list = jsonDecode(raw) as List<dynamic>;
      return list.whereType<Map<String, dynamic>>().toList();
    } catch (_) {
      return [];
    }
  }

  Future<List<Map<String, dynamic>>> getLocalProxyConns() async {
    try {
      final raw = isDesktop
          ? await _desktopGet('/local_proxy/conns')
          : (await _method.invokeMethod<String>('getLocalProxyConns') ?? '[]');
      final list = jsonDecode(raw) as List<dynamic>;
      return list.whereType<Map<String, dynamic>>().toList();
    } catch (_) {
      return [];
    }
  }

  Future<List<Map<String, dynamic>>> getLocalProxyHistory() async {
    try {
      final raw = isDesktop
          ? await _desktopGet('/local_proxy/history')
          : (await _method.invokeMethod<String>('getLocalProxyHistory') ?? '[]');
      final list = jsonDecode(raw) as List<dynamic>;
      return list.whereType<Map<String, dynamic>>().toList();
    } catch (_) {
      return [];
    }
  }

  Future<String> getLocalProxyHistoryRaw() async {
    try {
      return isDesktop
          ? await _desktopGet('/local_proxy/history')
          : (await _method.invokeMethod<String>('getLocalProxyHistory') ?? '[]');
    } catch (_) {
      return '[]';
    }
  }

  Future<String> updateLocalProxyRules(List<Map<String, dynamic>> rules) async {
    try {
      if (isDesktop) {
        await _desktopPost('/local_proxy/rules', rules);
        return '';
      }
      final res = await _method.invokeMethod<String>('updateLocalProxyRules', jsonEncode(rules));
      return res ?? '';
    } catch (e) {
      return e.toString();
    }
  }

  Future<Map<String, dynamic>> checkNetworkQuality(Map<String, dynamic> node) async {
    if (isDesktop) {
      final raw = await _desktopPost('/check_network_quality', {'node_json': jsonEncode(node)});
      return jsonDecode(raw) as Map<String, dynamic>;
    }
    final raw = await _method.invokeMethod<String>('checkNetworkQuality', jsonEncode(node));
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> getStats() async {
    if (isDesktop) {
      try {
        final raw = await _desktopGet('/stats');
        return jsonDecode(raw) as Map<String, dynamic>;
      } catch (_) {
        return {};
      }
    }
    final raw = await _method.invokeMethod<String>('getStats');
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<String> getCoreLogs() async {
    if (isDesktop) {
      try {
        return await _desktopGet('/logs');
      } catch (_) {
        return '';
      }
    }
    return (await _method.invokeMethod<String>('getLogs')) ?? '';
  }

  Future<void> clearCoreLogs() async {
    if (isDesktop) {
      await _desktopPost('/clear_logs', {});
      return;
    }
    await _method.invokeMethod('clearLogs');
  }

  Future<Map<String, dynamic>> getNetworkInfo() async {
    if (isDesktop) {
      try {
        final raw = await _desktopGet('/network_info');
        return jsonDecode(raw) as Map<String, dynamic>;
      } catch (_) {
        return {};
      }
    }
    final raw = await _method.invokeMethod<String>('getNetworkInfo');
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<List<Map<String, dynamic>>> rankNodes(List<Map<String, dynamic>> nodes) async {
    if (isDesktop) {
      final raw = await _desktopPost('/rank_nodes', {'nodes_json': jsonEncode(nodes)});
      final list = jsonDecode(raw) as List;
      return list.map((e) => Map<String, dynamic>.from(e as Map)).toList();
    }
    final raw = await _method.invokeMethod<String>('rankNodes', jsonEncode(nodes));
    final list = jsonDecode(raw ?? '[]') as List;
    return list.map((e) => Map<String, dynamic>.from(e as Map)).toList();
  }

  Future<Map<String, dynamic>> getAutoRouteStatus() async {
    try {
      if (isDesktop) {
        final raw = await _desktopGet('/auto_routes');
        return jsonDecode(raw) as Map<String, dynamic>;
      }
      final raw = await _method.invokeMethod<String>('getAutoRouteStatus');
      return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
    } catch (_) {
      return {};
    }
  }

  Future<void> resetAutoRoutes() async {
    try {
      if (isDesktop) {
        await _desktopPost('/reset_auto_routes', {});
        return;
      }
      await _method.invokeMethod('resetAutoRoutes');
    } catch (_) {}
  }

  Future<void> resetPenalties() async {
    if (isDesktop) {
      await _desktopPost('/reset_penalties', {});
      return;
    }
    await _method.invokeMethod('resetPenalties');
  }

  Future<String> setTuningConfig(Map<String, dynamic> cfg) async {
    try {
      if (isDesktop) {
        await _desktopPost('/tuning', {'cfg_json': jsonEncode(cfg)});
        return '';
      }
      return await _method.invokeMethod<String>('setTuningConfig', jsonEncode(cfg)) ?? '';
    } catch (_) {
      return '';
    }
  }

  Future<Map<String, dynamic>> encryptShareConfig(String apiUrl, String token, int ttlSeconds) async {
    if (isDesktop) {
      final raw = await _desktopPost('/share/encrypt', {
        'api_url': apiUrl,
        'token': token,
        'ttl_seconds': ttlSeconds,
      });
      return jsonDecode(raw) as Map<String, dynamic>;
    }
    final raw = await _method.invokeMethod<String>('encryptShareConfig', {
      'api_url': apiUrl,
      'token': token,
      'ttl_seconds': ttlSeconds,
    });
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> decryptShareConfig(String cipher) async {
    if (isDesktop) {
      final raw = await _desktopPost('/share/decrypt', {'cipher': cipher});
      return jsonDecode(raw) as Map<String, dynamic>;
    }
    final raw = await _method.invokeMethod<String>('decryptShareConfig', cipher);
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<void> connect({
    required Map<String, dynamic> node,
    String routeMode = 'bypass_whitelist',
    required List<String> whitelistCidrs,
    required List<String> whitelistDomains,
    List<String> tunnelCidrs = const [],
    List<String> tunnelDomains = const [],
    int autoRttThresholdMs = 200,
    int autoTimeoutCount = 2,
    int autoPromoteTtlSec = 600,
    Map<String, String> dnsRewrites = const {},
    int forceMode = 0,
    int mtu = 1380,
    bool enableTunnelIpv6 = false,
    List<String> androidPkgWhitelist = const [],
  }) async {
    final effectiveNode = Map<String, dynamic>.from(node);
    if (!enableTunnelIpv6) {
      effectiveNode.remove('client_ipv6');
    }
    final clientIp = (effectiveNode['client_ip'] as String?) ?? '10.172.96.2/24';
    final ipOnly = clientIp.split('/').first;
    final whitelistJson = jsonEncode({
      'route_mode': routeMode,
      'cidrs': whitelistCidrs,
      'domains': whitelistDomains,
      'tunnel_cidrs': tunnelCidrs,
      'tunnel_domains': tunnelDomains,
      'auto_rtt_threshold_ms': autoRttThresholdMs,
      'auto_timeout_count': autoTimeoutCount,
      'auto_promote_ttl_sec': autoPromoteTtlSec,
      'dns_rewrites': dnsRewrites,
      'enable_tunnel_ipv6': enableTunnelIpv6,
    });

    if (isDesktop) {
      await _desktopPost(
        '/start',
        {
          'node_json': jsonEncode(effectiveNode),
          'whitelist_json': whitelistJson,
          'client_ip': ipOnly,
          'excluded_cidrs': whitelistCidrs,
          'force_mode': forceMode,
          'mtu': mtu,
        },
        requireElevated: true,
      );
      return;
    }

    await _method.invokeMethod('start', {
      'node_json': jsonEncode(effectiveNode),
      'whitelist_json': whitelistJson,
      'client_ip': ipOnly,
      'excluded_cidrs': whitelistCidrs,
      'force_mode': forceMode,
      'mtu': mtu,
      'pkg_whitelist': androidPkgWhitelist,
    });
  }

  Future<void> disconnect() async {
    if (isDesktop) {
      await _desktopPost('/stop', {});
      return;
    }
    await _method.invokeMethod('stop');
  }

  Future<void> setAutoNetworkConfig({
    required bool enabled,
    required bool onCellular,
    required String wifiPolicy,
    required String trustedSsids,
  }) async {
    if (isDesktop) return;
    try {
      await _method.invokeMethod('setAutoNetworkConfig', {
        'enabled': enabled,
        'on_cellular': onCellular,
        'wifi_policy': wifiPolicy,
        'trusted_ssids': trustedSsids,
      });
    } catch (_) {}
  }

  Future<Map<String, dynamic>> getAutoNetworkConfig() async {
    if (isDesktop) return {};
    try {
      final res = await _method.invokeMethod<Map>('getAutoNetworkConfig');
      return Map<String, dynamic>.from(res ?? {});
    } catch (_) {
      return {};
    }
  }

  Future<Map<String, dynamic>> getCurrentWifiSsid() async {
    if (isDesktop) return {'has_perm': false, 'ssid': ''};
    try {
      final res = await _method.invokeMethod<Map>('getCurrentWifiSsid');
      return Map<String, dynamic>.from(res ?? {});
    } catch (_) {
      return {'has_perm': false, 'ssid': ''};
    }
  }

  Future<void> requestLocationPermission() async {
    if (isDesktop) return;
    try {
      await _method.invokeMethod('requestLocationPermission');
    } catch (_) {}
  }

  Future<Map<String, dynamic>> getAppVersion() async {
    if (isDesktop) {
      return {
        'version': _envAppVersion.isNotEmpty ? _envAppVersion : '0.0.12',
        'build': 1,
      };
    }
    try {
      final res = await _method.invokeMethod<Map>('getAppVersion');
      return Map<String, dynamic>.from(res ?? {'version': '0.0.8', 'build': 1});
    } catch (_) {
      return {'version': '0.0.8', 'build': 1};
    }
  }

  static String _extractBranchTail(String version) {
    final v = version.trim().replaceFirst(RegExp(r'^v'), '');
    final idx = v.indexOf('-');
    if (idx < 0 || idx + 1 >= v.length) return '';
    final tail = v.substring(idx + 1);
    return tail.split('.').first.toLowerCase();
  }

  static bool _matchesPlatformAsset(String assetName) {
    final n = assetName.toLowerCase();
    if (Platform.isAndroid) return n.endsWith('.apk');
    if (Platform.isIOS) return n.endsWith('.ipa');
    if (Platform.isMacOS) return n.endsWith('-macos.zip') || n.endsWith('.dmg');
    if (Platform.isWindows) return n.endsWith('-windows-x64.zip') || n.endsWith('.exe');
    return false;
  }

  Future<Map<String, dynamic>?> checkGithubUpdate({
    String repo = 'bucloud/multi_bypass',
    String? githubToken,
    String currentVersion = '',
  }) async {
    final headers = <String, String>{
      'Accept': 'application/vnd.github+json',
      'User-Agent': 'MultiChannelVPN-Updater',
    };
    if (githubToken != null && githubToken.trim().isNotEmpty) {
      headers['Authorization'] = 'Bearer ${githubToken.trim()}';
    }
    final currentTail = _extractBranchTail(currentVersion);
    final listResp = await http.get(
      Uri.parse('https://api.github.com/repos/$repo/releases?per_page=30'),
      headers: headers,
    );
    if (listResp.statusCode == 404) {
      throw Exception('仓库或 Token 无权访问 (404)，请确认 Token 已授权 $repo 的 Contents:Read-only');
    }
    if (listResp.statusCode != 200) {
      throw Exception('检查更新失败: HTTP ${listResp.statusCode}');
    }
    final arr = jsonDecode(listResp.body) as List;
    if (arr.isEmpty) {
      throw Exception('仓库暂无已发布的 Release');
    }

    Map<String, dynamic>? matched;
    String matchedVer = '';
    for (final item in arr) {
      final rel = Map<String, dynamic>.from(item as Map);
      if (rel['draft'] == true) continue;
      final isPre = rel['prerelease'] == true;
      final tag = (rel['tag_name'] ?? '').toString();
      final relName = (rel['name'] ?? '').toString();
      final rawVer = RegExp(r'^v?[0-9]+\.[0-9]+').hasMatch(relName)
          ? relName.replaceFirst(RegExp(r'^v'), '')
          : tag.replaceFirst(RegExp(r'^v'), '');
      final remoteTail = _extractBranchTail(rawVer);

      if (currentTail.isEmpty) {
        if (isPre || remoteTail.isNotEmpty) continue;
      } else {
        if (remoteTail != currentTail) continue;
      }

      final assets = (rel['assets'] as List?) ?? [];
      final hasAsset = assets.any((a) => _matchesPlatformAsset(((a as Map)['name'] ?? '').toString()));
      if (!hasAsset) continue;
      matched = rel;
      matchedVer = rawVer;
      break;
    }

    if (matched == null) {
      return null;
    }

    final tag = (matched['tag_name'] ?? '').toString();
    final assets = (matched['assets'] as List?) ?? [];
    String? assetUrl;
    final hasToken = githubToken != null && githubToken.trim().isNotEmpty;
    for (final a in assets) {
      final m = a as Map;
      final name = (m['name'] ?? '').toString();
      if (_matchesPlatformAsset(name) && (matchedVer.isEmpty || name.contains(matchedVer))) {
        assetUrl = hasToken ? m['url']?.toString() : m['browser_download_url']?.toString();
        break;
      }
    }
    if (assetUrl == null) {
      for (final a in assets) {
        final m = a as Map;
        final name = (m['name'] ?? '').toString();
        if (_matchesPlatformAsset(name)) {
          assetUrl = hasToken ? m['url']?.toString() : m['browser_download_url']?.toString();
          break;
        }
      }
    }
    return {
      'tag': 'v$matchedVer',
      'raw_tag': tag,
      'version': matchedVer,
      'notes': (matched['body'] ?? '').toString(),
      'apk_url': assetUrl ?? '',
      'asset_url': assetUrl ?? '',
      'html_url': (matched['html_url'] ?? '').toString(),
    };
  }

  Future<void> downloadAndInstallApk(
    String url,
    void Function(double progress) onProgress, {
    String? githubToken,
  }) async {
    final client = HttpClient();
    try {
      final req = await client.getUrl(Uri.parse(url));
      req.followRedirects = false;
      req.headers.set('User-Agent', 'MultiChannelVPN-Updater');
      if (githubToken != null && githubToken.trim().isNotEmpty) {
        req.headers.set('Authorization', 'Bearer ${githubToken.trim()}');
        req.headers.set('Accept', 'application/octet-stream');
      }
      var resp = await req.close();
      for (var hops = 0;
          hops < 5 && (resp.statusCode == 301 || resp.statusCode == 302 || resp.statusCode == 307 || resp.statusCode == 308);
          hops++) {
        final loc = resp.headers.value(HttpHeaders.locationHeader);
        await resp.drain<void>();
        if (loc == null || loc.isEmpty) break;
        final nextReq = await client.getUrl(Uri.parse(loc));
        nextReq.followRedirects = false;
        nextReq.headers.set('User-Agent', 'MultiChannelVPN-Updater');
        resp = await nextReq.close();
      }
      if (resp.statusCode != 200) {
        throw Exception('下载失败: HTTP ${resp.statusCode}');
      }
      final total = resp.contentLength;
      final ext = Platform.isAndroid
          ? 'apk'
          : (Platform.isMacOS ? 'zip' : (Platform.isWindows ? 'zip' : 'ipa'));
      final file = File('${Directory.systemTemp.path}/multivpn_update.$ext');
      final sink = file.openWrite();
      int received = 0;
      await for (final chunk in resp) {
        sink.add(chunk);
        received += chunk.length;
        if (total > 0) {
          onProgress(received / total);
        }
      }
      await sink.flush();
      await sink.close();
      if (Platform.isAndroid) {
        await _method.invokeMethod('installApk', file.path);
      } else if (Platform.isMacOS) {
        await Process.run('open', ['-R', file.path]);
      } else if (Platform.isWindows) {
        await Process.run('explorer.exe', ['/select,', file.path]);
      }
    } finally {
      client.close();
    }
  }
}
