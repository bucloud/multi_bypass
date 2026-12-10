import 'dart:convert';
import 'dart:io';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

class VpnEngine {
  static const _method = MethodChannel('multivpn/methods');
  static const _events = EventChannel('multivpn/events');

  Stream<Map<String, dynamic>> get statusStream =>
      _events.receiveBroadcastStream().map((e) => Map<String, dynamic>.from(e));

  Future<List<Map<String, dynamic>>> fetchNodes(String cfApiUrl, String token) async {
    final resp = await http.get(
      Uri.parse('$cfApiUrl/api/v1/nodes'),
      headers: {'Authorization': 'Bearer $token'},
    );
    if (resp.statusCode != 200) {
      throw Exception('节点列表拉取失败: ${resp.statusCode}');
    }
    final data = jsonDecode(resp.body) as Map<String, dynamic>;
    return List<Map<String, dynamic>>.from(data['nodes']);
  }

  Future<Map<String, dynamic>?> leasePeer(String cfApiUrl, String token, String nodeId, String deviceId) async {
    try {
      final resp = await http.post(
        Uri.parse('$cfApiUrl/api/v1/lease'),
        headers: {
          'Authorization': 'Bearer $token',
          'Content-Type': 'application/json',
        },
        body: jsonEncode({'node_id': nodeId, 'device_id': deviceId}),
      );
      if (resp.statusCode == 200) {
        return jsonDecode(resp.body) as Map<String, dynamic>;
      }
    } catch (_) {}
    return null;
  }

  Future<Map<String, dynamic>> testNode(Map<String, dynamic> node) async {
    final raw = await _method.invokeMethod<String>('testNode', jsonEncode(node));
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> getStats() async {
    final raw = await _method.invokeMethod<String>('getStats');
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<String> getCoreLogs() async {
    return (await _method.invokeMethod<String>('getLogs')) ?? '';
  }

  Future<void> clearCoreLogs() async {
    await _method.invokeMethod('clearLogs');
  }

  Future<Map<String, dynamic>> getNetworkInfo() async {
    final raw = await _method.invokeMethod<String>('getNetworkInfo');
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<List<Map<String, dynamic>>> rankNodes(List<Map<String, dynamic>> nodes) async {
    final raw = await _method.invokeMethod<String>('rankNodes', jsonEncode(nodes));
    final list = jsonDecode(raw ?? '[]') as List;
    return list.map((e) => Map<String, dynamic>.from(e as Map)).toList();
  }

  Future<void> resetPenalties() async {
    await _method.invokeMethod('resetPenalties');
  }

  Future<Map<String, dynamic>> encryptShareConfig(String apiUrl, String token, int ttlSeconds) async {
    final raw = await _method.invokeMethod<String>('encryptShareConfig', {
      'api_url': apiUrl,
      'token': token,
      'ttl_seconds': ttlSeconds,
    });
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> decryptShareConfig(String cipher) async {
    final raw = await _method.invokeMethod<String>('decryptShareConfig', cipher);
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  Future<void> connect({
    required Map<String, dynamic> node,
    required List<String> whitelistCidrs,
    required List<String> whitelistDomains,
    Map<String, String> dnsRewrites = const {},
    int forceMode = 0,
    List<String> androidPkgWhitelist = const [],
  }) async {
    final clientIp = (node['client_ip'] as String?) ?? '10.172.96.2/24';
    final ipOnly = clientIp.split('/').first;
    await _method.invokeMethod('start', {
      'node_json': jsonEncode(node),
      'whitelist_json': jsonEncode({
        'cidrs': whitelistCidrs,
        'domains': whitelistDomains,
        'dns_rewrites': dnsRewrites,
      }),
      'client_ip': ipOnly,
      'excluded_cidrs': whitelistCidrs,
      'force_mode': forceMode,
      'pkg_whitelist': androidPkgWhitelist,
    });
  }

  Future<void> disconnect() async {
    await _method.invokeMethod('stop');
  }

  Future<void> setAutoNetworkConfig({
    required bool enabled,
    required bool onCellular,
    required String wifiPolicy,
    required String trustedSsids,
  }) async {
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
    try {
      final res = await _method.invokeMethod<Map>('getAutoNetworkConfig');
      return Map<String, dynamic>.from(res ?? {});
    } catch (_) {
      return {};
    }
  }

  Future<Map<String, dynamic>> getCurrentWifiSsid() async {
    try {
      final res = await _method.invokeMethod<Map>('getCurrentWifiSsid');
      return Map<String, dynamic>.from(res ?? {});
    } catch (_) {
      return {'has_perm': false, 'ssid': ''};
    }
  }

  Future<void> requestLocationPermission() async {
    try {
      await _method.invokeMethod('requestLocationPermission');
    } catch (_) {}
  }

  Future<Map<String, dynamic>> getAppVersion() async {
    try {
      final res = await _method.invokeMethod<Map>('getAppVersion');
      return Map<String, dynamic>.from(res ?? {'version': '1.0.0', 'build': 1});
    } catch (_) {
      return {'version': '1.0.0', 'build': 1};
    }
  }

  Future<Map<String, dynamic>?> checkGithubUpdate({
    String repo = 'bucloud/multi_bypass',
    String? githubToken,
  }) async {
    final headers = <String, String>{
      'Accept': 'application/vnd.github+json',
      'User-Agent': 'MultiChannelVPN-Updater',
    };
    if (githubToken != null && githubToken.trim().isNotEmpty) {
      headers['Authorization'] = 'Bearer ${githubToken.trim()}';
    }
    var resp = await http.get(
      Uri.parse('https://api.github.com/repos/$repo/releases/latest'),
      headers: headers,
    );
    Map<String, dynamic> data;
    if (resp.statusCode == 404) {
      final listResp = await http.get(
        Uri.parse('https://api.github.com/repos/$repo/releases?per_page=1'),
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
        throw Exception('仓库暂无已发布的 Release（请先推送 v* Tag 触发 release.yml）');
      }
      data = Map<String, dynamic>.from(arr.first as Map);
    } else if (resp.statusCode != 200) {
      throw Exception('检查更新失败: HTTP ${resp.statusCode}');
    } else {
      data = jsonDecode(resp.body) as Map<String, dynamic>;
    }
    final tag = (data['tag_name'] ?? '').toString();
    final assets = (data['assets'] as List?) ?? [];
    String? apkUrl;
    final hasToken = githubToken != null && githubToken.trim().isNotEmpty;
    for (final a in assets) {
      final m = a as Map;
      final name = (m['name'] ?? '').toString().toLowerCase();
      if (name.endsWith('.apk')) {
        // 私有仓库必须走 API asset url + Accept: application/octet-stream
        apkUrl = hasToken
            ? m['url']?.toString()
            : m['browser_download_url']?.toString();
        break;
      }
    }
    return {
      'tag': tag,
      'version': tag.replaceFirst(RegExp(r'^v'), ''),
      'notes': (data['body'] ?? '').toString(),
      'apk_url': apkUrl ?? '',
      'html_url': (data['html_url'] ?? '').toString(),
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
      req.headers.set('User-Agent', 'MultiChannelVPN-Updater');
      if (githubToken != null && githubToken.trim().isNotEmpty) {
        req.headers.set('Authorization', 'Bearer ${githubToken.trim()}');
        req.headers.set('Accept', 'application/octet-stream');
      }
      final resp = await req.close();
      if (resp.statusCode != 200) {
        throw Exception('下载失败: HTTP ${resp.statusCode}');
      }
      final total = resp.contentLength;
      final file = File('${Directory.systemTemp.path}/multivpn_update.apk');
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
      await _method.invokeMethod('installApk', file.path);
    } finally {
      client.close();
    }
  }
}
