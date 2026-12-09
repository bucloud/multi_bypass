import 'dart:async';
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
  final _engine = VpnEngine();

  final _cfUrlCtrl = TextEditingController(text: 'https://nodes.example.com');
  final _apiTokenCtrl = TextEditingController(text: 'demo-secret');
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
  final List<String> _appLogs = [];
  String _coreLogs = '';
  Timer? _pollTimer;
  Timer? _leaseTimer;

  @override
  void initState() {
    super.initState();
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
      _h2OverrideCtrl.text = prefs.getString('h2_override') ?? '';
      _h2TokenOverrideCtrl.text = prefs.getString('h2_token_override') ?? '';
      _manualWgEndpointCtrl.text = prefs.getString('manual_wg_ep') ?? _manualWgEndpointCtrl.text;
      _manualWgPubkeyCtrl.text = prefs.getString('manual_wg_pub') ?? '';
      _manualClientPrivCtrl.text = prefs.getString('manual_cli_priv') ?? '';
      _cidrCtrl.text = prefs.getString('cidrs') ?? _cidrCtrl.text;
      _domainCtrl.text = prefs.getString('domains') ?? _domainCtrl.text;
      _dnsRewriteCtrl.text = prefs.getString('dns_rewrites') ?? _dnsRewriteCtrl.text;
      _useManualNode = prefs.getBool('use_manual') ?? false;
    });
  }

  Future<void> _saveConfig() async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString('cf_url', _cfUrlCtrl.text.trim());
    await prefs.setString('api_token', _apiTokenCtrl.text.trim());
    await prefs.setString('h2_override', _h2OverrideCtrl.text.trim());
    await prefs.setString('h2_token_override', _h2TokenOverrideCtrl.text.trim());
    await prefs.setString('manual_wg_ep', _manualWgEndpointCtrl.text.trim());
    await prefs.setString('manual_wg_pub', _manualWgPubkeyCtrl.text.trim());
    await prefs.setString('manual_cli_priv', _manualClientPrivCtrl.text.trim());
    await prefs.setString('cidrs', _cidrCtrl.text.trim());
    await prefs.setString('domains', _domainCtrl.text.trim());
    await prefs.setString('dns_rewrites', _dnsRewriteCtrl.text.trim());
    await prefs.setBool('use_manual', _useManualNode);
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
    return node;
  }

  Future<void> _loadNodes() async {
    _addAppLog('正在拉取节点: ${_cfUrlCtrl.text.trim()}');
    try {
      final list = await _engine.fetchNodes(_cfUrlCtrl.text.trim(), _apiTokenCtrl.text.trim());
      _addAppLog('拉取成功，共 ${list.length} 个节点');
      setState(() {
        _nodes = list;
        if (list.isNotEmpty) {
          _selectedNode = list.first;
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

  Future<void> _runNodeTest() async {
    final node = _buildEffectiveNode();
    if (node == null) return;
    _addAppLog('开始测速: ${node['id']}');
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
            decoration: const InputDecoration(labelText: '选择下发节点'),
            items: _nodes.map((n) => DropdownMenuItem(value: n, child: Text(n['name'] ?? n['id']))).toList(),
            onChanged: (v) => setState(() {
              _selectedNode = v as Map?;
              if (v != null && _h2OverrideCtrl.text.isEmpty) {
                _h2OverrideCtrl.text = v['h2_fallback'] ?? '';
              }
            }),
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
