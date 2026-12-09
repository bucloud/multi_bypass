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

  /// 节点连通性与延迟测试（返回 wg_ok, wg_rtt_ms, h2_ok, h2_rtt_ms）
  Future<Map<String, dynamic>> testNode(Map<String, dynamic> node) async {
    final raw = await _method.invokeMethod<String>('testNode', jsonEncode(node));
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  /// 获取实时流量与通道统计
  Future<Map<String, dynamic>> getStats() async {
    final raw = await _method.invokeMethod<String>('getStats');
    return jsonDecode(raw ?? '{}') as Map<String, dynamic>;
  }

  /// 启动隧道（forceMode: 0=自动, 1=仅WG, 2=强制HTTP2兜底）
  Future<void> connect({
    required Map<String, dynamic> node,
    required List<String> whitelistCidrs,
    required List<String> whitelistDomains,
    Map<String, String> dnsRewrites = const {},
    int forceMode = 0,
    List<String> androidPkgWhitelist = const [],
  }) async {
    await _method.invokeMethod('start', {
      'node_json': jsonEncode(node),
      'whitelist_json': jsonEncode({
        'cidrs': whitelistCidrs,
        'domains': whitelistDomains,
        'dns_rewrites': dnsRewrites,
      }),
      'excluded_cidrs': whitelistCidrs,
      'force_mode': forceMode,
      'pkg_whitelist': androidPkgWhitelist,
    });
  }

  Future<void> disconnect() async {
    await _method.invokeMethod('stop');
  }
}
