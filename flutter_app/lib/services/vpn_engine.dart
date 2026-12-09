import 'dart:convert';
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
}
