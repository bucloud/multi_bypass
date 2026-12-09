import 'dart:async';
import 'package:flutter/material.dart';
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

  final _cidrCtrl = TextEditingController(text: '10.0.0.0/8,192.168.0.0/16');
  final _domainCtrl = TextEditingController(text: 'local,lan');
  final _dnsRewriteCtrl = TextEditingController(text: 'ads.example.com=0.0.0.0');

  bool _useManualNode = false;
  String _status = 'DISCONNECTED';
  String _detail = '';
  int _forceMode = 0;
  List _nodes = [];
  Map? _selectedNode;
  Map? _testResult;
  Map _stats = {};
  Timer? _statsTimer;

  @override
  void initState() {
    super.initState();
    _loadSavedConfig().then((_) {
  if (!_useManualNode && _cfUrlCtrl.text.startsWith('http')) {
    _loadNodes();
  }
});;
    _engine.statusStream.listen((event) {
      if (!mounted) return;
      setState(() {
        _status = event['state'] ?? 'UNKNOWN';
        _detail = event['detail'] ?? '';
      });
    });
    _statsTimer = Timer.periodic(const Duration(seconds: 1), (_) async {
      if (_status.startsWith('CONNECTED')) {
        final s = await _engine.getStats();
        if (mounted) setState(() => _stats = s);
      }
    });
  }

  @override
  void dispose() {
    _statsTimer?.cancel();
    super.dispose();
  }

  Future<void> _loadSavedConfig() async {
    final prefs = await SharedPreferences.getInstance();
    setState(() {
      _cfUrlCtrl.text = prefs.getString('cf_url') ?? _cfUrlCtrl.text;
      _apiTokenCtrl.text = prefs.getString('api_token') ?? _apiTokenCtrl.text;
      _h2OverrideCtrl.text = prefs.getString('h2_override') ?? '';
      _h2TokenOverrideCtrl.text = prefs.getString('h2_token_override') ?? '';
      _manualWgEndpointCtrl.text = prefs.getString('manual_wg_ep') ?? _manualWgEndpointCtrl.text;
      _manualWgPubkeyCtrl.text = prefs.getString('manual_wg_pub') ?? '';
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
        'wg_endpoints': _manualWgEndpointCtrl.text
            .split(',')
            .map((s) => s.trim())
            .where((s) => s.isNotEmpty)
            .toList(),
        'wg_pubkey': _manualWgPubkeyCtrl.text.trim(),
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
    await _saveConfig();
    try {
      final list = await _engine.fetchNodes(_cfUrlCtrl.text.trim(), _apiTokenCtrl.text.trim());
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
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$e')));
      }
    }
  }

  Future<void> _runNodeTest() async {
    final node = _buildEffectiveNode();
    if (node == null) return;
    final res = await _engine.testNode(node);
    setState(() => _testResult = res);
  }

  Map<String, String> _parseDnsRewrites() {
    final map = <String, String>{};
    for (final item in _dnsRewriteCtrl.text.split(',')) {
      final parts = item.split('=');
      if (parts.length == 2) {
        map[parts[0].trim()] = parts[1].trim();
      }
    }
    return map;
  }

  Future<void> _toggleConnect() async {
    if (_status.startsWith('CONNECTED') || _status == 'CONNECTING') {
      await _engine.disconnect();
      return;
    }
    await _saveConfig();
    final node = _buildEffectiveNode();
    if (node == null) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('请先拉取节点或开启手动配置')));
      return;
    }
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

  @override
  Widget build(BuildContext context) {
    final isConnected = _status.startsWith('CONNECTED');
    return Scaffold(
      appBar: AppBar(
        title: const Text('Multi-Channel VPN'),
        actions: [
          IconButton(icon: const Icon(Icons.save), tooltip: '保存配置', onPressed: _saveConfig),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Card(
            child: ListTile(
              title: Text('当前状态: $_status'),
              subtitle: _detail.isNotEmpty ? Text(_detail) : null,
              trailing: FilledButton(
                onPressed: _toggleConnect,
                child: Text(isConnected ? '断开' : '连接'),
              ),
            ),
          ),
          if (isConnected)
            Card(
              child: Padding(
                padding: const EdgeInsets.all(12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text('实时统计 (${_stats['active_mode'] ?? ''})', style: Theme.of(context).textTheme.titleSmall),
                    const SizedBox(height: 4),
                    Text('上行: ${_fmtBytes(_stats['tx_bps'])}/s (总计 ${_fmtBytes(_stats['tx_bytes'])})'),
                    Text('下行: ${_fmtBytes(_stats['rx_bps'])}/s (总计 ${_fmtBytes(_stats['rx_bytes'])})'),
                    Text('WG包: ${_stats['wg_packets'] ?? 0} | H2包: ${_stats['h2_packets'] ?? 0} | 绕过: ${_stats['bypass_packets'] ?? 0} | DNS改写: ${_stats['dns_rewrites'] ?? 0}'),
                  ],
                ),
              ),
            ),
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
            TextField(
              controller: _apiTokenCtrl,
              decoration: const InputDecoration(labelText: 'API 访问 Token'),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: DropdownButtonFormField(
                    value: _selectedNode,
                    decoration: const InputDecoration(labelText: '选择下发节点'),
                    items: _nodes
                        .map((n) => DropdownMenuItem(value: n, child: Text(n['name'] ?? n['id'])))
                        .toList(),
                    onChanged: (v) => setState(() {
                      _selectedNode = v as Map?;
                      if (v != null && _h2OverrideCtrl.text.isEmpty) {
                        _h2OverrideCtrl.text = v['h2_fallback'] ?? '';
                      }
                    }),
                  ),
                ),
                const SizedBox(width: 8),
                OutlinedButton(onPressed: _runNodeTest, child: const Text('测速')),
              ],
            ),
          ] else ...[
            TextField(
              controller: _manualWgEndpointCtrl,
              decoration: const InputDecoration(labelText: '手动 WireGuard 端点（逗号分隔）'),
            ),
            const SizedBox(height: 8),
            TextField(
              controller: _manualWgPubkeyCtrl,
              decoration: const InputDecoration(labelText: '手动服务端 WG 公钥'),
            ),
            const SizedBox(height: 8),
            Align(
              alignment: Alignment.centerRight,
              child: OutlinedButton(onPressed: _runNodeTest, child: const Text('测试当前手动配置')),
            ),
          ],
          if (_testResult != null)
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Text(
                '测试结果 -> WG: ${_testResult!['wg_ok'] == true ? '${_testResult!['wg_rtt_ms']}ms' : '不通'} | '
                'HTTP/2: ${_testResult!['h2_ok'] == true ? '${_testResult!['h2_rtt_ms']}ms' : '不通'}',
              ),
            ),
          const SizedBox(height: 12),
          TextField(
            controller: _h2OverrideCtrl,
            decoration: const InputDecoration(
              labelText: 'HTTP/2 兜底 Server 地址（留空用节点默认）',
              hintText: 'https://your-domain:10808',
            ),
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _h2TokenOverrideCtrl,
            decoration: const InputDecoration(labelText: '兜底 Server Auth Token（留空用节点默认）'),
          ),
          const SizedBox(height: 12),
          DropdownButtonFormField<int>(
            value: _forceMode,
            decoration: const InputDecoration(labelText: '通道测试模式'),
            items: const [
              DropdownMenuItem(value: 0, child: Text('自动（WireGuard 优先，不通自动 HTTP/2 兜底）')),
              DropdownMenuItem(value: 1, child: Text('仅测试 WireGuard')),
              DropdownMenuItem(value: 2, child: Text('强制走 HTTP/2 代理兜底')),
            ],
            onChanged: (v) => setState(() => _forceMode = v ?? 0),
          ),
          const SizedBox(height: 12),
          TextField(controller: _cidrCtrl, decoration: const InputDecoration(labelText: '路由白名单 CIDR（逗号分隔）')),
          const SizedBox(height: 12),
          TextField(controller: _domainCtrl, decoration: const InputDecoration(labelText: '域名白名单（逗号分隔）')),
          const SizedBox(height: 12),
          TextField(controller: _dnsRewriteCtrl, decoration: const InputDecoration(labelText: 'DNS 改写规则（域名=IP，逗号分隔）')),
        ],
      ),
    );
  }
}
