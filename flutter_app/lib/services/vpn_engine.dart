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

  Future<String> setTuningConfig(Map<String, dynamic> cfg) async {
    try {
      return await _method.invokeMethod<String>('setTuningConfig', jsonEncode(cfg)) ?? '';
    } catch (_) {
      return '';
    }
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

      // 通道隔离：不带尾巴的正式版只升正式版；带尾巴的分支包只升同尾巴分支包
      if (currentTail.isEmpty) {
        if (isPre || remoteTail.isNotEmpty) continue;
      } else {
        if (remoteTail != currentTail) continue;
      }

      final assets = (rel['assets'] as List?) ?? [];
      final hasApk = assets.any(
        (a) => ((a as Map)['name'] ?? '').toString().toLowerCase().endsWith('.apk'),
      );
      if (!hasApk) continue;
      matched = rel;
      matchedVer = rawVer;
      break;
    }

    if (matched == null) {
      return null;
    }

    final tag = (matched['tag_name'] ?? '').toString();
    final assets = (matched['assets'] as List?) ?? [];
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
      'tag': 'v$matchedVer',
      'raw_tag': tag,
      'version': matchedVer,
      'notes': (matched['body'] ?? '').toString(),
      'apk_url': apkUrl ?? '',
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
