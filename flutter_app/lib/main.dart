import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'services/vpn_engine.dart';

void main() => runApp(const MultiVpnApp());

class MultiVpnApp extends StatelessWidget {
  const MultiVpnApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'MultiChannel VPN',
      theme: ThemeData(colorSchemeSeed: Colors.blue, useMaterial3: true),
      home: const HomePage(),
    );
  }
}

class HomePage extends StatefulWidget {
  const HomePage({super.key});

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  static const String _hardcodedRepo = 'buweb/multi_bypass';
  static const String _envGhToken = String.fromEnvironment('GH_UPDATE_TOKEN', defaultValue: '');
  static String get _hardcodedGhToken => _envGhToken.isNotEmpty
      ? _envGhToken
      : utf8.decode(base64Decode('Z2l0aHViX3BhdF8xMUFLU1dSS0kwS1d0bGMzVTB1Tzg2X2o2V0ZUMmhtRTJUZX' 'lCSEdWRVVRSDVQWWRPOHBSaUxWaXcxRXpmRDZUTVo3VFFXTVVYWnRZWFI5eE9Z'));
  final _engine = VpnEngine();

  final _cfUrlCtrl = TextEditingController(text: 'https://nodes.example.com');
  final _apiTokenCtrl = TextEditingController(text: 'demo-secret');
  final _ghTokenCtrl = TextEditingController();
  final _h2OverrideCtrl = TextEditingController();
  final _h2TokenOverrideCtrl = TextEditingController();

  final _manualWgEndpointCtrl = TextEditingController(text: '1.2.3.4:10808');
  final _manualWgPubkeyCtrl = TextEditingController();
  final _manualClientPrivCtrl = TextEditingController();

  final _cidrCtrl = TextEditingController(text: '10.0.0.0/8,192.168.0.0/16');
  final _domainCtrl = TextEditingController(text: 'local,lan');
  final _dnsRewriteCtrl = TextEditingController(text: 'ads.example.com=0.0.0.0');

  int _tabIndex = 0;
  bool _useManualNode = false;
  String _deviceId = '';
  String _status = 'DISCONNECTED';
  String _detail = '';
  int _forceMode = 0;
  List _nodes = [];
  Map? _selectedNode;
  Map? _testResult;
  Map _stats = {};
  Map<String, dynamic> _netInfo = {};
  String _appVersion = '1.0.0';
  int _appBuild = 1;
  Map<String, dynamic>? _pendingUpdate;
  final _nodePriorityCtrl = TextEditingController(text: '100');
  final _nodeWeightCtrl = TextEditingController(text: '100');
  Map<String, Map<String, int>> _nodePrefs = {};
  final List<String> _appLogs = [];
  String _coreLogs = '';
  Timer? _pollTimer;
  Timer? _leaseTimer;

  @override
  void initState() {
    super.initState();
    _refreshNetworkInfo();
    _initVersionAndCheckUpdate();
    _loadSavedConfig().then((_) {
      if (!_useManualNode && _cfUrlCtrl.text.startsWith('http')) {
        _loadNodes();
      }
    });
    _engine.statusStream.listen((event) {
      if (!mounted) return;
      final st = event['state'] ?? 'UNKNOWN';
      final dt = event['detail'] ?? '';
      _addAppLog('状态变更: $st ($dt)');
      setState(() {
        _status = st;
        _detail = dt;
      });
    });
    _pollTimer = Timer.periodic(const Duration(seconds: 1), (_) async {
      if (_status.startsWith('CONNECTED')) {
        final s = await _engine.getStats();
        if (mounted) setState(() => _stats = s);
      }
      if (_tabIndex == 2) {
        final logs = await _engine.getCoreLogs();
        if (mounted) setState(() => _coreLogs = logs);
      }
    });
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    _leaseTimer?.cancel();
    super.dispose();
  }

  void _addAppLog(String msg) {
    final ts = TimeOfDay.now().format(context);
    _appLogs.add('[$ts] $msg');
    if (_appLogs.length > 100) _appLogs.removeAt(0);
  }

  Future<void> _loadSavedConfig() async {
    final prefs = await SharedPreferences.getInstance();
    var devId = prefs.getString('device_id');
    if (devId == null || devId.isEmpty) {
      devId = 'dev_${Random().nextInt(99999999)}';
      await prefs.setString('device_id', devId);
    }
    setState(() {
      _deviceId = devId!;
      _cfUrlCtrl.text = prefs.getString('cf_url') ?? _cfUrlCtrl.text;
      _apiTokenCtrl.text = prefs.getString('api_token') ?? _apiTokenCtrl.text;
      _ghTokenCtrl.text = prefs.getString('gh_token') ?? '';
      _h2OverrideCtrl.text = prefs.getString('h2_override') ?? '';
      _h2TokenOverrideCtrl.text = prefs.getString('h2_token_override') ?? '';
      _manualWgEndpointCtrl.text = prefs.getString('manual_wg_ep') ?? _manualWgEndpointCtrl.text;
      _manualWgPubkeyCtrl.text = prefs.getString('manual_wg_pub') ?? '';
      _manualClientPrivCtrl.text = prefs.getString('manual_cli_priv') ?? '';
      _cidrCtrl.text = prefs.getString('cidrs') ?? _cidrCtrl.text;
      _domainCtrl.text = prefs.getString('domains') ?? _domainCtrl.text;
      _dnsRewriteCtrl.text = prefs.getString('dns_rewrites') ?? _dnsRewriteCtrl.text;
      _useManualNode = prefs.getBool('use_manual') ?? false;
      final rawPrefs = prefs.getString('node_prefs_json');
      if (rawPrefs != null && rawPrefs.isNotEmpty) {
        try {
          final decoded = jsonDecode(rawPrefs) as Map<String, dynamic>;
          _nodePrefs = decoded.map((k, v) => MapEntry(k, Map<String, int>.from(v as Map)));
        } catch (_) {}
      }
    });
  }

  Future<void> _saveConfig() async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString('cf_url', _cfUrlCtrl.text.trim());
    await prefs.setString('api_token', _apiTokenCtrl.text.trim());
    await prefs.setString('gh_token', _ghTokenCtrl.text.trim());
    await prefs.setString('h2_override', _h2OverrideCtrl.text.trim());
    await prefs.setString('h2_token_override', _h2TokenOverrideCtrl.text.trim());
    await prefs.setString('manual_wg_ep', _manualWgEndpointCtrl.text.trim());
    await prefs.setString('manual_wg_pub', _manualWgPubkeyCtrl.text.trim());
    await prefs.setString('manual_cli_priv', _manualClientPrivCtrl.text.trim());
    await prefs.setString('cidrs', _cidrCtrl.text.trim());
    await prefs.setString('domains', _domainCtrl.text.trim());
    await prefs.setString('dns_rewrites', _dnsRewriteCtrl.text.trim());
    await prefs.setBool('use_manual', _useManualNode);
    if (_selectedNode != null) {
      final id = (_selectedNode!['id'] ?? 'sg_01').toString();
      _nodePrefs[id] = {
        'priority': int.tryParse(_nodePriorityCtrl.text.trim()) ?? 100,
        'weight': int.tryParse(_nodeWeightCtrl.text.trim()) ?? 100,
      };
    }
    await prefs.setString('node_prefs_json', jsonEncode(_nodePrefs));
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('配置已保存到本地')));
    }
  }

  Map<String, dynamic>? _buildEffectiveNode() {
    final Map<String, dynamic> node;
    if (_useManualNode) {
      node = <String, dynamic>{
        'id': 'manual-node',
        'name': 'Manual Node',
        'wg_endpoints': _manualWgEndpointCtrl.text.split(',').map((s) => s.trim()).where((s) => s.isNotEmpty).toList(),
        'wg_pubkey': _manualWgPubkeyCtrl.text.trim(),
        'client_privkey': _manualClientPrivCtrl.text.trim(),
        'client_ip': '10.172.96.2/24',
        'h2_fallback': '',
        'auth_token': '',
      };
    } else {
      if (_selectedNode == null) return null;
      node = Map<String, dynamic>.from(_selectedNode!);
    }

    if (_h2OverrideCtrl.text.trim().isNotEmpty) {
      node['h2_fallback'] = _h2OverrideCtrl.text.trim();
    }
    if (_h2TokenOverrideCtrl.text.trim().isNotEmpty) {
      node['auth_token'] = _h2TokenOverrideCtrl.text.trim();
    }
    final nid = (node['id'] ?? '').toString();
    final ov = _nodePrefs[nid];
    node['priority'] = ov?['priority'] ?? node['priority'] ?? 100;
    node['weight'] = ov?['weight'] ?? node['weight'] ?? 100;
    node['penalty'] = node['penalty'] ?? 0;
    return node;
  }

  Future<void> _loadNodes() async {
    _addAppLog('正在拉取节点: ${_cfUrlCtrl.text.trim()}');
    try {
      var list = await _engine.fetchNodes(_cfUrlCtrl.text.trim(), _apiTokenCtrl.text.trim());
      for (final n in list) {
        final ov = _nodePrefs[(n['id'] ?? '').toString()];
        if (ov != null) {
          n['priority'] = ov['priority'] ?? 100;
          n['weight'] = ov['weight'] ?? 100;
        }
      }
      list = await _engine.rankNodes(list);
      _addAppLog('拉取成功，共 ${list.length} 个节点（已按优先级/权重/惩罚值排序）');
      setState(() {
        _nodes = list;
        if (list.isNotEmpty) {
          _selectedNode = list.first;
          _nodePriorityCtrl.text = '${list.first['priority'] ?? 100}';
          _nodeWeightCtrl.text = '${list.first['weight'] ?? 100}';
          if (_h2OverrideCtrl.text.isEmpty) {
            _h2OverrideCtrl.text = list.first['h2_fallback'] ?? '';
          }
        }
      });
    } catch (e) {
      _addAppLog('拉取节点失败: $e');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$e')));
      }
    }
  }

  int _compareSemver(String a, String b) {
    final pa = a.split('.').map((e) => int.tryParse(e.replaceAll(RegExp(r'[^0-9]'), '')) ?? 0).toList();
    final pb = b.split('.').map((e) => int.tryParse(e.replaceAll(RegExp(r'[^0-9]'), '')) ?? 0).toList();
    for (var i = 0; i < 3; i++) {
      final va = i < pa.length ? pa[i] : 0;
      final vb = i < pb.length ? pb[i] : 0;
      if (va != vb) return va.compareTo(vb);
    }
    return 0;
  }

  Future<void> _initVersionAndCheckUpdate() async {
    final info = await _engine.getAppVersion();
    if (mounted) {
      setState(() {
        _appVersion = (info['version'] ?? '1.0.0').toString();
        _appBuild = (info['build'] as num?)?.toInt() ?? 1;
      });
    }
    await _checkUpdate(silent: true);
  }

  Future<void> _checkUpdate({bool silent = false}) async {
    try {
      final token = _ghTokenCtrl.text.trim().isNotEmpty ? _ghTokenCtrl.text.trim() : _hardcodedGhToken;
      final rel = await _engine.checkGithubUpdate(
        repo: _hardcodedRepo,
        githubToken: token,
      );
      if (rel == null) return;
      final remoteVer = (rel['version'] ?? '').toString();
      final hasNew = remoteVer.isNotEmpty && _compareSemver(remoteVer, _appVersion) > 0;
      if (hasNew && mounted) {
        setState(() => _pendingUpdate = rel);
        _addAppLog('发现新版本: v$remoteVer (当前 v$_appVersion)');
        if (!silent) _showUpdateDialog(rel);
      } else if (!silent && mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('当前已是最新版本 (v$_appVersion)')));
      }
    } catch (e) {
      _addAppLog('检查更新失败: $e');
      if (!silent && mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$e')));
      }
    }
  }

  void _showUpdateDialog(Map<String, dynamic> rel) {
    double progress = 0;
    bool downloading = false;
    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlgState) => AlertDialog(
          title: Text('发现新版本 ${rel['tag']}'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('仓库: buweb/multi_bypass'),
              Text('当前版本: v$_appVersion (Build $_appBuild)'),
              const SizedBox(height: 8),
              if ((rel['notes'] ?? '').toString().isNotEmpty)
                Text(rel['notes'].toString(), maxLines: 6, overflow: TextOverflow.ellipsis),
              if (downloading) ...[
                const SizedBox(height: 12),
                LinearProgressIndicator(value: progress > 0 ? progress : null),
                const SizedBox(height: 4),
                Text('正在下载: ${(progress * 100).toStringAsFixed(1)}%'),
              ],
            ],
          ),
          actions: [
            if (!downloading)
              TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('稍后')),
            if (!downloading && (rel['apk_url'] ?? '').toString().isNotEmpty)
              FilledButton(
                onPressed: () async {
                  setDlgState(() => downloading = true);
                  try {
                    final token = _ghTokenCtrl.text.trim().isNotEmpty ? _ghTokenCtrl.text.trim() : _hardcodedGhToken;
                    await _engine.downloadAndInstallApk(
                      rel['apk_url'],
                      (p) => setDlgState(() => progress = p),
                      githubToken: token,
                    );
                    if (ctx.mounted) Navigator.pop(ctx);
                  } catch (e) {
                    setDlgState(() => downloading = false);
                    if (mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$e')));
                    }
                  }
                },
                child: const Text('下载并安装'),
              ),
          ],
        ),
      ),
    );
  }

  Future<void> _refreshNetworkInfo() async {
    try {
      final info = await _engine.getNetworkInfo();
      if (mounted) setState(() => _netInfo = info);
    } catch (_) {}
  }

  Future<void> _runNodeTest() async {
    final node = _buildEffectiveNode();
    if (node == null) return;
    if (!_useManualNode && (node['client_privkey'] ?? '').toString().isEmpty) {
      final lease = await _engine.leasePeer(
        _cfUrlCtrl.text.trim(),
        _apiTokenCtrl.text.trim(),
        node['id'] ?? 'sg_01',
        _deviceId,
      );
      if (lease != null) {
        node['client_ip'] = lease['client_ip'];
        node['client_privkey'] = lease['client_privkey'];
      }
    }
    _addAppLog('开始真实握手测速: ${node['id']}');
    final res = await _engine.testNode(node);
    _addAppLog('测速完成: $res');
    setState(() => _testResult = res);
  }

  Map<String, String> _parseDnsRewrites() {
    final map = <String, String>{};
    for (final item in _dnsRewriteCtrl.text.split(',')) {
      final parts = item.split('=');
      if (parts.length == 2) map[parts[0].trim()] = parts[1].trim();
    }
    return map;
  }

  Future<void> _toggleConnect() async {
    if (_status.startsWith('CONNECTED') || _status == 'CONNECTING') {
      _leaseTimer?.cancel();
      await _engine.disconnect();
      return;
    }
    await _saveConfig();
    final node = _buildEffectiveNode();
    if (node == null) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('请先在配置页拉取节点或开启手动配置')));
      return;
    }

    if (!_useManualNode) {
      final lease = await _engine.leasePeer(
        _cfUrlCtrl.text.trim(),
        _apiTokenCtrl.text.trim(),
        node['id'] ?? 'sg01',
        _deviceId,
      );
      if (lease != null) {
        _addAppLog('成功领取 Peer 槽位 #${lease['slot']}: ${lease['client_ip']}');
        node['client_ip'] = lease['client_ip'];
        node['client_privkey'] = lease['client_privkey'];
      } else {
        _addAppLog('未获取到租约(/api/v1/lease)，将使用节点默认密钥/IP');
      }
      _leaseTimer?.cancel();
      _leaseTimer = Timer.periodic(const Duration(minutes: 3), (_) {
        _engine.leasePeer(_cfUrlCtrl.text.trim(), _apiTokenCtrl.text.trim(), node['id'] ?? 'sg01', _deviceId);
      });
    }

    _addAppLog('发起连接: node=${node['id']} hasPriv=${(node['client_privkey'] ?? '').toString().isNotEmpty}');
    await _engine.connect(
      node: node,
      whitelistCidrs: _cidrCtrl.text.split(',').map((s) => s.trim()).where((s) => s.isNotEmpty).toList(),
      whitelistDomains: _domainCtrl.text.split(',').map((s) => s.trim()).where((s) => s.isNotEmpty).toList(),
      dnsRewrites: _parseDnsRewrites(),
      forceMode: _forceMode,
    );
  }

  String _fmtBytes(dynamic b) {
    final v = (b is num) ? b.toDouble() : 0.0;
    if (v > 1024 * 1024) return '${(v / (1024 * 1024)).toStringAsFixed(2)} MB';
    if (v > 1024) return '${(v / 1024).toStringAsFixed(1)} KB';
    return '${v.toInt()} B';
  }

  Color _statusColor() {
    if (_status.startsWith('CONNECTED')) return Colors.green;
    if (_status == 'CONNECTING') return Colors.orange;
    if (_status == 'ERROR') return Colors.red;
    return Colors.grey;
  }

  // 1. 状态页
  Widget _buildStatusPage() {
    final isConnected = _status.startsWith('CONNECTED');
    final node = _buildEffectiveNode();
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        if (_pendingUpdate != null)
          Card(
            color: Theme.of(context).colorScheme.primaryContainer,
            child: ListTile(
              leading: const Icon(Icons.system_update),
              title: Text('发现新版本 ${_pendingUpdate!['tag']}'),
              subtitle: Text('当前 v$_appVersion (buweb/multi_bypass)'),
              trailing: FilledButton(
                onPressed: () => _showUpdateDialog(_pendingUpdate!),
                child: const Text('升级'),
              ),
            ),
          ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(Icons.circle, color: _statusColor(), size: 16),
                    const SizedBox(width: 8),
                    Text('状态: $_status', style: Theme.of(context).textTheme.titleMedium),
                  ],
                ),
                const SizedBox(height: 8),
                Text('目标节点: ${_stats['node_name'] ?? node?['name'] ?? '未选择'} (${_stats['node_id'] ?? node?['id'] ?? '-'})'),
                Text('当前通道: ${_stats['active_mode'] ?? '-'}'),
                Text('活跃端点: ${_stats['active_endpoint'] ?? (_detail.isNotEmpty ? _detail : '-')}'),
                Text('当前内网 IP: ${_stats['client_ip'] ?? node?['client_ip'] ?? '-'}'),
                Text('延迟 RTT: ${_stats['rtt_ms'] != null && _stats['rtt_ms'] >= 0 ? '${_stats['rtt_ms']} ms' : (_testResult != null ? 'WG:${_testResult!['wg_rtt_ms']}ms / WSS:${_testResult!['h2_rtt_ms']}ms' : '-')}'),
                if (node != null)
                  Text('节点调度: 优先级 ${node['priority'] ?? 100} | 权重 ${node['weight'] ?? 100} | 惩罚 ${node['penalty'] ?? 0}'),
                const SizedBox(height: 16),
                Row(
                  children: [
                    Expanded(
                      child: FilledButton.icon(
                        onPressed: _toggleConnect,
                        icon: Icon(isConnected ? Icons.stop : Icons.play_arrow),
                        label: Text(isConnected ? '断开连接' : '一键连接'),
                      ),
                    ),
                    const SizedBox(width: 12),
                    OutlinedButton.icon(
                      onPressed: _runNodeTest,
                      icon: const Icon(Icons.speed),
                      label: const Text('测速'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('实时流量与包统计', style: Theme.of(context).textTheme.titleMedium),
                const Divider(),
                Text('上行速率: ${_fmtBytes(_stats['tx_bps'])}/s    累计上行: ${_fmtBytes(_stats['tx_bytes'])}'),
                const SizedBox(height: 6),
                Text('下行速率: ${_fmtBytes(_stats['rx_bps'])}/s    累计下行: ${_fmtBytes(_stats['rx_bytes'])}'),
                const SizedBox(height: 6),
                Text('在线时长: ${_stats['uptime_sec'] ?? 0} 秒'),
                const SizedBox(height: 6),
                Text('WG 发包: ${_stats['wg_packets'] ?? 0} | WSS/H2 发包: ${_stats['h2_packets'] ?? 0}'),
                Text('白名单绕过: ${_stats['bypass_packets'] ?? 0} | DNS 改写命中: ${_stats['dns_rewrites'] ?? 0}'),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Text('当前设备网络与路由', style: Theme.of(context).textTheme.titleMedium),
                    IconButton(
                      icon: const Icon(Icons.refresh, size: 20),
                      onPressed: _refreshNetworkInfo,
                      tooltip: '刷新网络信息',
                    ),
                  ],
                ),
                const Divider(),
                Text('默认 IPv4 出口源: ${_netInfo['outbound_ipv4']?.toString().isNotEmpty == true ? _netInfo['outbound_ipv4'] : '不可达'}'),
                Text('默认 IPv6 出口源: ${_netInfo['outbound_ipv6']?.toString().isNotEmpty == true ? _netInfo['outbound_ipv6'] : '不可达'} (${_netInfo['ipv6_ready'] == true ? 'IPv6 优先就绪' : '仅 IPv4'})'),
                const SizedBox(height: 6),
                if (_netInfo['interfaces'] is List)
                  ...(_netInfo['interfaces'] as List).map((iface) {
                    final m = iface as Map;
                    final v4 = (m['ipv4'] as List?)?.join(', ') ?? '-';
                    final v6 = (m['ipv6'] as List?)?.join(', ') ?? '-';
                    return Padding(
                      padding: const EdgeInsets.only(top: 4),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('网卡 ${m['name']} (MTU ${m['mtu']}):', style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold)),
                          Text('  v4: $v4', style: const TextStyle(fontSize: 12)),
                          Text('  v6: $v6', style: const TextStyle(fontSize: 12)),
                        ],
                      ),
                    );
                  }),
              ],
            ),
          ),
        ),
      ],
    );
  }

  // 2. 配置页
  Widget _buildConfigPage() {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        SwitchListTile(
          title: const Text('手动配置节点（跳过 API 下发）'),
          value: _useManualNode,
          onChanged: (v) => setState(() => _useManualNode = v),
        ),
        if (!_useManualNode) ...[
          TextField(
            controller: _cfUrlCtrl,
            decoration: InputDecoration(
              labelText: 'Cloudflare API 地址',
              suffixIcon: IconButton(icon: const Icon(Icons.refresh), onPressed: _loadNodes),
            ),
          ),
          const SizedBox(height: 8),
          TextField(controller: _apiTokenCtrl, decoration: const InputDecoration(labelText: 'API 访问 Token')),
          const SizedBox(height: 12),
          DropdownButtonFormField(
            value: _selectedNode,
            decoration: const InputDecoration(labelText: '选择下发节点（按综合得分排序）'),
            items: _nodes.map((n) => DropdownMenuItem(
              value: n,
              child: Text('${n['name'] ?? n['id']} [P:${n['priority'] ?? 100} W:${n['weight'] ?? 100} 罚:${n['penalty'] ?? 0}]'),
            )).toList(),
            onChanged: (v) => setState(() {
              _selectedNode = v as Map?;
              if (v != null) {
                _nodePriorityCtrl.text = '${v['priority'] ?? 100}';
                _nodeWeightCtrl.text = '${v['weight'] ?? 100}';
                if (_h2OverrideCtrl.text.isEmpty) {
                  _h2OverrideCtrl.text = v['h2_fallback'] ?? '';
                }
              }
            }),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(child: TextField(controller: _nodePriorityCtrl, keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: '节点优先级(越大越高)'))),
              const SizedBox(width: 8),
              Expanded(child: TextField(controller: _nodeWeightCtrl, keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: '节点权重(越大越高)'))),
              const SizedBox(width: 8),
              TextButton(
                onPressed: () async {
                  await _engine.resetPenalties();
                  await _loadNodes();
                },
                child: const Text('清零惩罚'),
              ),
            ],
          ),
        ] else ...[
          TextField(controller: _manualWgEndpointCtrl, decoration: const InputDecoration(labelText: '手动 WireGuard 端点（逗号分隔）')),
          const SizedBox(height: 8),
          TextField(controller: _manualWgPubkeyCtrl, decoration: const InputDecoration(labelText: '手动服务端 WG 公钥')),
          const SizedBox(height: 8),
          TextField(controller: _manualClientPrivCtrl, decoration: const InputDecoration(labelText: '手动客户端 WG 私钥')),
        ],
        const SizedBox(height: 12),
        TextField(controller: _h2OverrideCtrl, decoration: const InputDecoration(labelText: 'WSS / HTTP2 兜底 Server 地址（留空用节点默认）')),
        const SizedBox(height: 8),
        TextField(controller: _h2TokenOverrideCtrl, decoration: const InputDecoration(labelText: '兜底 Server Auth Token（留空用节点默认）')),
        const SizedBox(height: 12),
        DropdownButtonFormField<int>(
          value: _forceMode,
          decoration: const InputDecoration(labelText: '通道测试模式'),
          items: const [
            DropdownMenuItem(value: 0, child: Text('自动（WireGuard 优先，不通自动 WSS 兜底）')),
            DropdownMenuItem(value: 1, child: Text('仅测试 WireGuard')),
            DropdownMenuItem(value: 2, child: Text('强制走 WSS / HTTP2 代理兜底')),
          ],
          onChanged: (v) => setState(() => _forceMode = v ?? 0),
        ),
        const SizedBox(height: 12),
        TextField(controller: _cidrCtrl, decoration: const InputDecoration(labelText: '路由白名单 CIDR（逗号分隔）')),
        const SizedBox(height: 12),
        TextField(controller: _domainCtrl, decoration: const InputDecoration(labelText: '域名白名单（逗号分隔）')),
        const SizedBox(height: 12),
        TextField(controller: _dnsRewriteCtrl, decoration: const InputDecoration(labelText: 'DNS 改写规则（域名=IP，逗号分隔）')),
        const SizedBox(height: 16),
        FilledButton.icon(onPressed: _saveConfig, icon: const Icon(Icons.save), label: const Text('保存配置到本地')),
        const SizedBox(height: 12),
        TextField(
          controller: _ghTokenCtrl,
          obscureText: true,
          decoration: const InputDecoration(labelText: 'GitHub 只读更新 Token（私有仓库必填，留空按公开）'),
        ),
        const SizedBox(height: 8),
        OutlinedButton.icon(
          onPressed: () => _checkUpdate(silent: false),
          icon: const Icon(Icons.system_update_alt),
          label: Text('检查更新 (当前 v$_appVersion / Build $_appBuild)'),
        ),
      ],
    );
  }

  // 3. Debug 页
  Widget _buildDebugPage() {
    final fullLog = '=== Flutter 应用日志 ===\n${_appLogs.join('\n')}\n\n=== Go 内核与 WireGuard 日志 ===\n$_coreLogs';
    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.all(8),
          child: Row(
            children: [
              OutlinedButton.icon(
                onPressed: () {
                  Clipboard.setData(ClipboardData(text: fullLog));
                  ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('已复制全部日志')));
                },
                icon: const Icon(Icons.copy),
                label: const Text('复制日志'),
              ),
              const SizedBox(width: 8),
              OutlinedButton.icon(
                onPressed: () async {
                  await _engine.clearCoreLogs();
                  setState(() {
                    _appLogs.clear();
                    _coreLogs = '';
                  });
                },
                icon: const Icon(Icons.delete_outline),
                label: const Text('清空'),
              ),
            ],
          ),
        ),
        Expanded(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(12),
            child: SelectableText(
              fullLog,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Multi-Channel VPN')),
      body: IndexedStack(
        index: _tabIndex,
        children: [_buildStatusPage(), _buildConfigPage(), _buildDebugPage()],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tabIndex,
        onDestinationSelected: (i) => setState(() => _tabIndex = i),
        destinations: const [
          NavigationDestination(icon: Icon(Icons.dashboard), label: '状态'),
          NavigationDestination(icon: Icon(Icons.settings), label: '配置'),
          NavigationDestination(icon: Icon(Icons.bug_report), label: 'Debug'),
        ],
      ),
    );
  }
}
