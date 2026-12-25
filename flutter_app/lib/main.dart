import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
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
  static const String _hardcodedRepo = 'bucloud/multi_bypass';
  static const String _envGhToken = String.fromEnvironment('GH_UPDATE_TOKEN', defaultValue: '');
  static String get _hardcodedGhToken => _envGhToken.isNotEmpty
      ? _envGhToken
      : utf8.decode(base64Decode('Z2l0aHViX3BhdF8xMUFLU1dSS0kwS1d0bGMzVTB1Tzg2X2o2V0ZUMmhtRTJUZX' 'lCSEdWRVVRSDVQWWRPOHBSaUxWaXcxRXpmRDZUTVo3VFFXTVVYWnRZWFI5eE9Z'));
  final _engine = VpnEngine();

  final _cfUrlCtrl = TextEditingController();
  final _apiTokenCtrl = TextEditingController();
  final _h2OverrideCtrl = TextEditingController();
  final _h2TokenOverrideCtrl = TextEditingController();

  final _manualWgEndpointCtrl = TextEditingController();
  final _manualWgPubkeyCtrl = TextEditingController();
  final _manualClientPrivCtrl = TextEditingController();

  final _cidrCtrl = TextEditingController(text: '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10');
  final _domainCtrl = TextEditingController(text: 'local,lan');
  String _routeMode = 'bypass_whitelist';
  final _tunnelCidrCtrl = TextEditingController();
  final _tunnelDomainCtrl = TextEditingController();
  final _routeSourceUrlCtrl = TextEditingController(text: 'https://www.cloudflare.com/ips-v4');
  final _autoRttCtrl = TextEditingController(text: '200');
  final _autoTimeoutCtrl = TextEditingController(text: '2');
  final _autoTtlCtrl = TextEditingController(text: '600');
  bool _fetchingRoutes = false;
  final _dnsRewriteCtrl = TextEditingController(text: 'doubleclick.net=127.0.0.1, googlesyndication.com=127.0.0.1, googleadservices.com=127.0.0.1, adservice.google.com=127.0.0.1, pagead2.googlesyndication.com=127.0.0.1, app-measurement.com=127.0.0.1, adnxs.com=127.0.0.1, adsrvr.org=127.0.0.1, criteo.com=127.0.0.1, outbrain.com=127.0.0.1, taboola.com=127.0.0.1, pubmatic.com=127.0.0.1, rubiconproject.com=127.0.0.1, openx.net=127.0.0.1, casalemedia.com=127.0.0.1, scorecardresearch.com=127.0.0.1, ads.twitter.com=127.0.0.1, ads-api.twitter.com=127.0.0.1, an.facebook.com=127.0.0.1, analytics.tiktok.com=127.0.0.1, ads.tiktok.com=127.0.0.1, unityads.unity3d.com=127.0.0.1, applovin.com=127.0.0.1, vungle.com=127.0.0.1, ironsrc.com=127.0.0.1, chartboost.com=127.0.0.1, inmobi.com=127.0.0.1, mopub.com=127.0.0.1, pangolin-sdk-toutiao.com=127.0.0.1, pglstatp-toutiao.com=127.0.0.1, ad.qq.com=127.0.0.1, ads.qq.com=127.0.0.1, e.qq.com=127.0.0.1, gdt.qq.com=127.0.0.1, mi.gdt.qq.com=127.0.0.1, cpro.baidu.com=127.0.0.1, pos.baidu.com=127.0.0.1, mobads.baidu.com=127.0.0.1, als.baidu.com=127.0.0.1, adashx.m.taobao.com=127.0.0.1, atanx.alicdn.com=127.0.0.1, adukwai.com=127.0.0.1, ad.xiaomi.com=127.0.0.1, sdkconfig.ad.xiaomi.com=127.0.0.1, adx.ads.oppomobile.com=127.0.0.1, umeng.com=127.0.0.1');
  final _trustedSsidCtrl = TextEditingController();
  bool _autoRuleEnabled = false;
  bool _autoOnCellular = true;
  String _autoWifiPolicy = 'whitelist_bypass';
  bool _hasLocationPerm = false;
  bool _isSealedApi = false;
  int _sealedApiExp = 0;
  String _apiHealthText = '未检测';
  bool? _apiHealthOk;

  int _tabIndex = 0;
  String _debugFilter = 'all';
  final _debugSearchCtrl = TextEditingController();
  bool _useManualNode = false;
  bool _h2Insecure = false;
  bool _enableTunnelIpv6 = false;
  bool _logTunnelFailures = false;
  bool _weakNetBoost = false;
  String _dnsMode = 'local';
  final _customDnsCtrl = TextEditingController();
  final _upstreamProxyCtrl = TextEditingController();
  bool _lanProxyEnabled = false;
  bool _lanProxyAllowLan = true;
  bool _lanProxyAutoStart = false;
  bool _lanProxyEnableMdns = true;
  bool _lanProxyBlockLocal = false;
  String _lanProxyBindIp = '0.0.0.0';
  String _lanProxyRouteMode = 'auto';
  final _lanProxyPortCtrl = TextEditingController(text: '10809');
  final _lanProxyUserCtrl = TextEditingController();
  final _lanProxyPassCtrl = TextEditingController();
  final _lanProxyMdnsCtrl = TextEditingController(text: 'multivpn');
  final _lanProxyCidrsCtrl = TextEditingController();
  final _lanProxyRulesCtrl = TextEditingController();
  List<String> _lanProxyIps = const [];
  List<Map<String, dynamic>> _lanProxyIfaces = const [];
  Map<String, dynamic> _lanProxyStats = const {};
  List<Map<String, dynamic>> _lanProxyConns = const [];
  List<Map<String, dynamic>> _lanProxyHistory = const [];
  final List<double> _lanProxyRxHist = List<double>.filled(30, 0, growable: true);
  final List<double> _lanProxyTxHist = List<double>.filled(30, 0, growable: true);
  Timer? _lanProxyTimer;
  bool _checkingQuality = false;
  String _deviceId = '';
  String _status = 'DISCONNECTED';
  String _detail = '';
  int _forceMode = 0;
  List _nodes = [];
  Map? _selectedNode;
  Map? _testResult;
  Map _stats = {};
  final List<double> _rxHistory = List.filled(60, 0.0, growable: true);
  final List<double> _txHistory = List.filled(60, 0.0, growable: true);
  double _peakRxBps = 0;
  double _peakTxBps = 0;
  List<Map<String, dynamic>> _autoRouteEntries = [];
  int _pollTick = 0;
  Map<String, dynamic> _netInfo = {};
  String _appVersion = '0.1.4';
  int _appBuild = 1;
  Map<String, dynamic>? _pendingUpdate;
  final _nodePriorityCtrl = TextEditingController(text: '100');
  final _nodeWeightCtrl = TextEditingController(text: '100');
  final _mtuCtrl = TextEditingController(text: '1380');
  final _keepaliveCtrl = TextEditingController(text: '25');
  final _wssConnsCtrl = TextEditingController(text: '6');
  final _txQueueCtrl = TextEditingController(text: '4096');
  final _wsBufKbCtrl = TextEditingController(text: '128');
  final _dialTimeoutCtrl = TextEditingController(text: '6');

  Map<String, dynamic> _currentTuningMap() => {
        'mtu': int.tryParse(_mtuCtrl.text.trim()) ?? 1380,
        'wg_keepalive': int.tryParse(_keepaliveCtrl.text.trim()) ?? 25,
        'wss_conns': int.tryParse(_wssConnsCtrl.text.trim()) ?? 6,
        'tx_queue': int.tryParse(_txQueueCtrl.text.trim()) ?? 4096,
        'ws_buf_kb': int.tryParse(_wsBufKbCtrl.text.trim()) ?? 128,
        'dial_timeout_s': int.tryParse(_dialTimeoutCtrl.text.trim()) ?? 6,
        'max_log_mb': 5,
        'log_tunnel_failures': _logTunnelFailures,
        'weak_net_boost': _weakNetBoost,
        'dns_mode': _dnsMode,
        'custom_dns': _customDnsCtrl.text.trim(),
      };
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
      _pollTick++;
      if (_status.startsWith('CONNECTED')) {
        final s = await _engine.getStats();
        final rxBps = (s['rx_bps'] is num) ? (s['rx_bps'] as num).toDouble() : 0.0;
        final txBps = (s['tx_bps'] is num) ? (s['tx_bps'] as num).toDouble() : 0.0;
        List<Map<String, dynamic>>? autoEntries;
        if (_routeMode == 'auto_route' && _pollTick % 3 == 1) {
          final ar = await _engine.getAutoRouteStatus();
          final rawList = (ar['entries'] as List?) ?? [];
          autoEntries = rawList.map((e) => Map<String, dynamic>.from(e as Map)).toList();
        }
        if (mounted) {
          setState(() {
            _stats = s;
            _rxHistory.add(rxBps);
            if (_rxHistory.length > 60) _rxHistory.removeAt(0);
            _txHistory.add(txBps);
            if (_txHistory.length > 60) _txHistory.removeAt(0);
            if (rxBps > _peakRxBps) _peakRxBps = rxBps;
            if (txBps > _peakTxBps) _peakTxBps = txBps;
            if (autoEntries != null) _autoRouteEntries = autoEntries;
          });
        }
      }
      if (_tabIndex == 4) {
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
      _routeMode = prefs.getString('route_mode') ?? 'bypass_whitelist';
      _cidrCtrl.text = prefs.getString('cidrs') ?? _cidrCtrl.text;
      _domainCtrl.text = prefs.getString('domains') ?? _domainCtrl.text;
      _tunnelCidrCtrl.text = prefs.getString('tunnel_cidrs') ?? '';
      _tunnelDomainCtrl.text = prefs.getString('tunnel_domains') ?? '';
      _routeSourceUrlCtrl.text = prefs.getString('route_source_url') ?? _routeSourceUrlCtrl.text;
      _autoRttCtrl.text = (prefs.getInt('auto_rtt_ms') ?? 200).toString();
      _autoTimeoutCtrl.text = (prefs.getInt('auto_timeout_cnt') ?? 2).toString();
      _autoTtlCtrl.text = (prefs.getInt('auto_promote_ttl') ?? 600).toString();
      final savedDnsRewrites = prefs.getString('dns_rewrites');
      if (savedDnsRewrites != null && savedDnsRewrites.trim().isNotEmpty && savedDnsRewrites.trim() != 'ads.example.com=0.0.0.0') {
        _dnsRewriteCtrl.text = savedDnsRewrites;
      }
      _useManualNode = prefs.getBool('use_manual') ?? false;
      _h2Insecure = prefs.getBool('h2_insecure') ?? false;
      _enableTunnelIpv6 = prefs.getBool('enable_tunnel_ipv6') ?? false;
      _autoRuleEnabled = prefs.getBool('auto_rule_enabled') ?? false;
      _autoOnCellular = prefs.getBool('auto_on_cellular') ?? true;
      _autoWifiPolicy = prefs.getString('auto_wifi_policy') ?? 'whitelist_bypass';
      _trustedSsidCtrl.text = prefs.getString('auto_trusted_ssids') ?? '';
      _isSealedApi = prefs.getBool('is_sealed_api') ?? false;
      _sealedApiExp = prefs.getInt('sealed_api_exp') ?? 0;
      _forceMode = prefs.getInt('force_mode') ?? 0;
      _mtuCtrl.text = (prefs.getInt('tune_mtu') ?? 1380).toString();
      _keepaliveCtrl.text = (prefs.getInt('tune_keepalive') ?? 25).toString();
      _wssConnsCtrl.text = (prefs.getInt('tune_wss_conns') ?? 6).toString();
      _logTunnelFailures = prefs.getBool('tune_log_tunnel_failures') ?? false;
      _weakNetBoost = prefs.getBool('tune_weak_net_boost') ?? false;
      _dnsMode = prefs.getString('tune_dns_mode') ?? 'local';
      _customDnsCtrl.text = prefs.getString('tune_custom_dns') ?? '';
      _upstreamProxyCtrl.text = prefs.getString('upstream_proxy_url') ?? '';
      _lanProxyEnabled = prefs.getBool('lan_proxy_enabled') ?? false;
      _lanProxyAllowLan = prefs.getBool('lan_proxy_allow_lan') ?? true;
      _lanProxyAutoStart = prefs.getBool('lan_proxy_auto_start') ?? false;
      _lanProxyEnableMdns = prefs.getBool('lan_proxy_mdns') ?? true;
      _lanProxyBlockLocal = prefs.getBool('lan_proxy_block_local') ?? false;
      _lanProxyBindIp = prefs.getString('lan_proxy_bind_ip') ?? (_lanProxyAllowLan ? '0.0.0.0' : '127.0.0.1');
      _lanProxyRouteMode = prefs.getString('lan_proxy_route_mode') ?? 'auto';
      _lanProxyPortCtrl.text = '${prefs.getInt('lan_proxy_port') ?? 10809}';
      _lanProxyUserCtrl.text = prefs.getString('lan_proxy_user') ?? '';
      _lanProxyPassCtrl.text = prefs.getString('lan_proxy_pass') ?? '';
      _lanProxyMdnsCtrl.text = prefs.getString('lan_proxy_mdns_host') ?? 'multivpn';
      _lanProxyCidrsCtrl.text = prefs.getString('lan_proxy_cidrs') ?? '';
      _lanProxyRulesCtrl.text = prefs.getString('lan_proxy_rules') ?? '';
      Future.microtask(() async {
        final nativeIps = await _engine.getLocalLanIps();
        if (mounted && nativeIps.isNotEmpty) {
          setState(() {
            _lanProxyIps = nativeIps.map((e) => e['ip'] ?? '').where((e) => e.isNotEmpty).toList();
            if (_lanProxyIfaces.isEmpty) {
              _lanProxyIfaces = <Map<String, dynamic>>[
                <String, dynamic>{'name': 'all', 'ip': '0.0.0.0', 'label': '全部 IPv4 接口 (0.0.0.0)'},
                {'name': 'all6', 'ip': '::', 'label': '全部双栈 IPv4/IPv6 (::)'},
                ...nativeIps.map((e) => <String, dynamic>{'name': e['name'] ?? 'lan', 'ip': e['ip'] ?? '', 'label': '${e['name'] ?? 'lan'} (${e['ip'] ?? ''})'}),
                {'name': 'lo', 'ip': '127.0.0.1', 'label': '仅本机 (127.0.0.1)'},
              ];
            }
          });
        }
        if (_lanProxyAutoStart) {
          await _toggleLanProxy(true);
        }
      });
      _txQueueCtrl.text = (prefs.getInt('tune_tx_queue') ?? 4096).toString();
      _wsBufKbCtrl.text = (prefs.getInt('tune_ws_buf_kb') ?? 128).toString();
      _dialTimeoutCtrl.text = (prefs.getInt('tune_dial_timeout') ?? 6).toString();
      final rawPrefs = prefs.getString('node_prefs_json');
      if (rawPrefs != null && rawPrefs.isNotEmpty) {
        try {
          final decoded = jsonDecode(rawPrefs) as Map<String, dynamic>;
          _nodePrefs = decoded.map((k, v) => MapEntry(k, Map<String, int>.from(v as Map)));
        } catch (_) {}
      }
    });
    await _engine.setTuningConfig(_currentTuningMap());
    await _engine.setAutoNetworkConfig(
      enabled: _autoRuleEnabled,
      onCellular: _autoOnCellular,
      wifiPolicy: _autoWifiPolicy,
      trustedSsids: _trustedSsidCtrl.text.trim(),
    );
    final autoInfo = await _engine.getAutoNetworkConfig();
    if (mounted) {
      setState(() => _hasLocationPerm = autoInfo['has_location_perm'] == true);
    }
  }

  List<Map<String, dynamic>> _parseLanProxyRules(String raw) {
    final out = <Map<String, dynamic>>[];
    for (final line in raw.split('\n')) {
      final t = line.trim();
      if (t.isEmpty || t.startsWith('#')) continue;
      final parts = t.split(RegExp(r'\s+'));
      if (parts.length < 2) continue;
      final pattern = parts[0].trim();
      final action = parts[1].trim().toUpperCase();
      if (!['PROXY', 'DIRECT', 'BLOCK', 'REDIRECT'].contains(action)) continue;
      out.add({
        'pattern': pattern,
        'action': action,
        'redirect_to': parts.length >= 3 ? parts[2].trim() : '',
        'enabled': true,
      });
    }
    return out;
  }

  Map<String, dynamic> _buildLanProxyConfig() {
    final port = int.tryParse(_lanProxyPortCtrl.text.trim()) ?? 10809;
    final bindIp = _lanProxyBindIp.trim().isEmpty ? (_lanProxyAllowLan ? '0.0.0.0' : '127.0.0.1') : _lanProxyBindIp.trim();
    final cidrs = _lanProxyCidrsCtrl.text
        .split(RegExp(r'[\s,;]+'))
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    return {
      'port': port,
      'allow_lan': bindIp != '127.0.0.1' && bindIp != '::1',
      'bind_ip': bindIp,
      'username': _lanProxyUserCtrl.text.trim(),
      'password': _lanProxyPassCtrl.text,
      'allow_cidrs': cidrs,
      'enable_mdns': _lanProxyEnableMdns,
      'mdns_host': _lanProxyMdnsCtrl.text.trim().isEmpty ? 'multivpn' : _lanProxyMdnsCtrl.text.trim(),
      'route_mode': _lanProxyRouteMode,
      'block_local': _lanProxyBlockLocal,
      'rules': _parseLanProxyRules(_lanProxyRulesCtrl.text),
    };
  }

  Future<void> _refreshLanProxyTelemetry() async {
    if (!mounted || !_lanProxyEnabled) return;
    final st = await _engine.getLocalProxyStatus();
    final conns = await _engine.getLocalProxyConns();
    final hist = await _engine.getLocalProxyHistory();
    final nativeIps = await _engine.getLocalLanIps();
    if (!mounted) return;
    final goIps = (st['lan_ips'] is List) ? (st['lan_ips'] as List).map((e) => e.toString()).where((e) => e.isNotEmpty && !e.startsWith('127.')).toList() : <String>[];
    final ips = <String>{
      ...nativeIps.map((e) => e['ip'] ?? '').where((e) => e.isNotEmpty && !e.startsWith('127.')),
      ...goIps,
    }.toList();
    final rxBps = ((st['rx_bps'] ?? 0) as num).toDouble();
    final txBps = ((st['tx_bps'] ?? 0) as num).toDouble();
    setState(() {
      _lanProxyStats = st;
      _lanProxyIps = ips;
      _lanProxyConns = conns;
      _lanProxyHistory = hist;
      _lanProxyRxHist.add(rxBps);
      if (_lanProxyRxHist.length > 30) _lanProxyRxHist.removeAt(0);
      _lanProxyTxHist.add(txBps);
      if (_lanProxyTxHist.length > 30) _lanProxyTxHist.removeAt(0);
    });
  }

  void _startLanProxyPolling() {
    _lanProxyTimer?.cancel();
    _lanProxyTimer = Timer.periodic(const Duration(seconds: 2), (_) => _refreshLanProxyTelemetry());
  }

  void _stopLanProxyPolling() {
    _lanProxyTimer?.cancel();
    _lanProxyTimer = null;
  }

  String _fmtBytesRate(num bps) {
    final v = bps.toDouble();
    if (v >= 1024 * 1024) return '${(v / (1024 * 1024)).toStringAsFixed(1)} MB/s';
    if (v >= 1024) return '${(v / 1024).toStringAsFixed(1)} KB/s';
    return '${v.toStringAsFixed(0)} B/s';
  }

  String _fmtBytesTotal(num b) {
    final v = b.toDouble();
    if (v >= 1024 * 1024 * 1024) return '${(v / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
    if (v >= 1024 * 1024) return '${(v / (1024 * 1024)).toStringAsFixed(1)} MB';
    if (v >= 1024) return '${(v / 1024).toStringAsFixed(1)} KB';
    return '${v.toStringAsFixed(0)} B';
  }

  Future<void> _toggleLanProxy(bool enable) async {
    if (enable) {
      final cfg = _buildLanProxyConfig();
      final err = await _engine.startLocalProxyWithConfig(cfg);
      if (err.isNotEmpty) {
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('启动局域网代理失败: $err')));
        }
        return;
      }
      final goIfaces = await _engine.getLocalProxyInterfaces();
      final nativeIps = await _engine.getLocalLanIps();
      final st = await _engine.getLocalProxyStatus();
      final goIps = (st['lan_ips'] is List) ? (st['lan_ips'] as List).map((e) => e.toString()).where((e) => e.isNotEmpty && !e.startsWith('127.')).toList() : <String>[];
      final ips = <String>{
        ...nativeIps.map((e) => e['ip'] ?? '').where((e) => e.isNotEmpty && !e.startsWith('127.')),
        ...goIps,
      }.toList();
      final seenIface = <String>{};
      final ifaces = <Map<String, dynamic>>[];
      for (final item in <Map<String, dynamic>>[
        <String, dynamic>{'name': 'all', 'ip': '0.0.0.0', 'label': '全部 IPv4 接口 (0.0.0.0)'},
        {'name': 'all6', 'ip': '::', 'label': '全部双栈 IPv4/IPv6 (::)'},
        ...nativeIps.map((e) => <String, dynamic>{'name': e['name'] ?? 'lan', 'ip': e['ip'] ?? '', 'label': '${e['name'] ?? 'lan'} (${e['ip'] ?? ''})'}),
        ...goIfaces,
        {'name': 'lo', 'ip': '127.0.0.1', 'label': '仅本机 (127.0.0.1)'},
      ]) {
        final ip = (item['ip'] ?? '').toString();
        if (ip.isEmpty || seenIface.contains(ip)) continue;
        seenIface.add(ip);
        ifaces.add(item);
      }
      setState(() {
        _lanProxyEnabled = true;
        _lanProxyIfaces = ifaces;
        _lanProxyStats = st;
        _lanProxyIps = ips;
      });
      _startLanProxyPolling();
      _addAppLog('局域网共享代理已启动 (HTTP/SOCKS4/5+UDP+PAC+mDNS): ${cfg['bind_ip']}:${cfg['port']} mode=${cfg['route_mode']}');
    } else {
      _stopLanProxyPolling();
      await _engine.stopLocalProxy();
      setState(() {
        _lanProxyEnabled = false;
        _lanProxyConns = const [];
      });
      _addAppLog('局域网共享代理已停止');
    }
    await _saveConfig();
  }

  Future<void> _saveConfig() async {
    try {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString('cf_url', _cfUrlCtrl.text.trim());
    await prefs.setString('api_token', _apiTokenCtrl.text.trim());
    await prefs.setString('h2_override', _h2OverrideCtrl.text.trim());
    await prefs.setString('h2_token_override', _h2TokenOverrideCtrl.text.trim());
    await prefs.setString('manual_wg_ep', _manualWgEndpointCtrl.text.trim());
    await prefs.setString('manual_wg_pub', _manualWgPubkeyCtrl.text.trim());
    await prefs.setString('manual_cli_priv', _manualClientPrivCtrl.text.trim());
    await prefs.setString('route_mode', _routeMode);
    await prefs.setString('cidrs', _cidrCtrl.text.trim());
    await prefs.setString('domains', _domainCtrl.text.trim());
    await prefs.setString('tunnel_cidrs', _tunnelCidrCtrl.text.trim());
    await prefs.setString('tunnel_domains', _tunnelDomainCtrl.text.trim());
    await prefs.setString('route_source_url', _routeSourceUrlCtrl.text.trim());
    await prefs.setInt('auto_rtt_ms', int.tryParse(_autoRttCtrl.text.trim()) ?? 200);
    await prefs.setInt('auto_timeout_cnt', int.tryParse(_autoTimeoutCtrl.text.trim()) ?? 2);
    await prefs.setInt('auto_promote_ttl', int.tryParse(_autoTtlCtrl.text.trim()) ?? 600);
    await prefs.setString('dns_rewrites', _dnsRewriteCtrl.text.trim());
    await prefs.setBool('use_manual', _useManualNode);
    await prefs.setBool('h2_insecure', _h2Insecure);
    await prefs.setBool('enable_tunnel_ipv6', _enableTunnelIpv6);
    await prefs.setBool('auto_rule_enabled', _autoRuleEnabled);
    await prefs.setBool('auto_on_cellular', _autoOnCellular);
    await prefs.setString('auto_wifi_policy', _autoWifiPolicy);
    await prefs.setString('auto_trusted_ssids', _trustedSsidCtrl.text.trim());
    await prefs.setBool('is_sealed_api', _isSealedApi);
    await prefs.setInt('sealed_api_exp', _sealedApiExp);
    await prefs.setInt('force_mode', _forceMode);
    final tm = _currentTuningMap();
    await prefs.setInt('tune_mtu', tm['mtu'] as int);
    await prefs.setInt('tune_keepalive', tm['wg_keepalive'] as int);
    await prefs.setInt('tune_wss_conns', tm['wss_conns'] as int);
    await prefs.setInt('tune_tx_queue', tm['tx_queue'] as int);
    await prefs.setInt('tune_ws_buf_kb', tm['ws_buf_kb'] as int);
    await prefs.setInt('tune_dial_timeout', tm['dial_timeout_s'] as int);
    await prefs.setBool('tune_log_tunnel_failures', _logTunnelFailures);
    await prefs.setBool('tune_weak_net_boost', _weakNetBoost);
    await prefs.setString('tune_dns_mode', _dnsMode);
    await prefs.setString('tune_custom_dns', _customDnsCtrl.text.trim());
    await prefs.setString('upstream_proxy_url', _upstreamProxyCtrl.text.trim());
    await prefs.setBool('lan_proxy_enabled', _lanProxyEnabled);
    await prefs.setBool('lan_proxy_allow_lan', _lanProxyAllowLan);
    await prefs.setBool('lan_proxy_auto_start', _lanProxyAutoStart);
    await prefs.setBool('lan_proxy_mdns', _lanProxyEnableMdns);
    await prefs.setBool('lan_proxy_block_local', _lanProxyBlockLocal);
    await prefs.setString('lan_proxy_bind_ip', _lanProxyBindIp);
    await prefs.setString('lan_proxy_route_mode', _lanProxyRouteMode);
    await prefs.setInt('lan_proxy_port', int.tryParse(_lanProxyPortCtrl.text.trim()) ?? 10809);
    await prefs.setString('lan_proxy_user', _lanProxyUserCtrl.text.trim());
    await prefs.setString('lan_proxy_pass', _lanProxyPassCtrl.text);
    await prefs.setString('lan_proxy_mdns_host', _lanProxyMdnsCtrl.text.trim());
    await prefs.setString('lan_proxy_cidrs', _lanProxyCidrsCtrl.text.trim());
    await prefs.setString('lan_proxy_rules', _lanProxyRulesCtrl.text);
    await _engine.setTuningConfig(tm);
    await _engine.setAutoNetworkConfig(
      enabled: _autoRuleEnabled,
      onCellular: _autoOnCellular,
      wifiPolicy: _autoWifiPolicy,
      trustedSsids: _trustedSsidCtrl.text.trim(),
    );
    if (_selectedNode != null) {
      final id = (_selectedNode!['id'] ?? 'sg_01').toString();
      _nodePrefs[id] = {
        'priority': int.tryParse(_nodePriorityCtrl.text.trim()) ?? 100,
        'weight': int.tryParse(_nodeWeightCtrl.text.trim()) ?? 100,
      };
    }
    await prefs.setString('node_prefs_json', jsonEncode(_nodePrefs));
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('保存配置失败: $e')));
      }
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
    node['h2_insecure'] = _h2Insecure || (node['h2_insecure'] == true);
    final nid = (node['id'] ?? '').toString();
    final ov = _nodePrefs[nid];
    node['priority'] = ov?['priority'] ?? node['priority'] ?? 100;
    node['weight'] = ov?['weight'] ?? node['weight'] ?? 100;
    node['penalty'] = node['penalty'] ?? 0;
    return node;
  }

  Future<void> _loadNodes() async {
    if (_isSealedApi && _sealedApiExp > 0 && DateTime.now().millisecondsSinceEpoch ~/ 1000 > _sealedApiExp) {
      setState(() {
        _apiHealthOk = false;
        _apiHealthText = '无效（分享密文已过期）';
      });
      _addAppLog('分享密文已过期，拒绝拉取节点');
      return;
    }
    _addAppLog(_isSealedApi ? '正在拉取节点...' : '正在拉取节点: ${_cfUrlCtrl.text.trim()}/api/v1/nodes');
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
        _apiHealthOk = true;
        _apiHealthText = '有效 (${list.length} 个可用节点)';
        _nodes = list;
        if (list.isNotEmpty) {
          _selectedNode = list.first;
          _nodePriorityCtrl.text = '${list.first['priority'] ?? 100}';
          _nodeWeightCtrl.text = '${list.first['weight'] ?? 100}';
          // 切勿用首节点的 h2_fallback 覆盖自定义兜底框，避免多节点切换时串台
        }
      });
    } catch (e) {
      if (mounted) {
        setState(() {
          _apiHealthOk = false;
          _apiHealthText = '无效 ($e)';
        });
      }
      _addAppLog('拉取节点失败: $e');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$e')));
      }
    }
  }

  int _compareSemver(String a, String b) {
    List<String> splitVer(String s) {
      final clean = s.trim().replaceFirst(RegExp(r'^v'), '');
      final idx = clean.indexOf('-');
      if (idx < 0) return [clean, ''];
      return [clean.substring(0, idx), clean.substring(idx + 1)];
    }

    final sa = splitVer(a);
    final sb = splitVer(b);
    final tailA = sa[1].split('.').first.toLowerCase();
    final tailB = sb[1].split('.').first.toLowerCase();
    if (tailA != tailB) return 0;

    final pa = sa[0].split('.').map((e) => int.tryParse(e.replaceAll(RegExp(r'[^0-9]'), '')) ?? 0).toList();
    final pb = sb[0].split('.').map((e) => int.tryParse(e.replaceAll(RegExp(r'[^0-9]'), '')) ?? 0).toList();
    for (var i = 0; i < 3; i++) {
      final va = i < pa.length ? pa[i] : 0;
      final vb = i < pb.length ? pb[i] : 0;
      if (va != vb) return va.compareTo(vb);
    }

    if (tailA.isNotEmpty) {
      final seqA = sa[1].contains('.') ? (int.tryParse(sa[1].split('.').last) ?? 0) : 0;
      final seqB = sb[1].contains('.') ? (int.tryParse(sb[1].split('.').last) ?? 0) : 0;
      if (seqA != seqB) return seqA.compareTo(seqB);
    }
    return 0;
  }

  Future<void> _initVersionAndCheckUpdate() async {
    final info = await _engine.getAppVersion();
    if (mounted) {
      setState(() {
        _appVersion = (info['version'] ?? '0.0.8').toString();
        _appBuild = (info['build'] as num?)?.toInt() ?? 1;
      });
    }
    await _checkUpdate(silent: true);
  }

  Future<void> _checkUpdate({bool silent = false}) async {
    try {
      final token = _hardcodedGhToken;
      final rel = await _engine.checkGithubUpdate(
        repo: _hardcodedRepo,
        githubToken: token,
        currentVersion: _appVersion,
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
    final notesScrollCtrl = ScrollController();
    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlgState) => AlertDialog(
          title: Text('发现新版本 ${rel['tag']}'),
          content: SizedBox(
            width: double.maxFinite,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('仓库: bucloud/multi_bypass'),
                Text('当前版本: v$_appVersion (Build $_appBuild)'),
                const SizedBox(height: 8),
                if ((rel['notes'] ?? '').toString().isNotEmpty) ...[
                  const Text('更新说明:', style: TextStyle(fontWeight: FontWeight.w600, fontSize: 13)),
                  const SizedBox(height: 4),
                  ConstrainedBox(
                    constraints: const BoxConstraints(maxHeight: 260),
                    child: Container(
                      width: double.maxFinite,
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: Theme.of(ctx).colorScheme.surfaceContainerHighest.withOpacity(0.45),
                        borderRadius: BorderRadius.circular(8),
                      ),
                      child: Scrollbar(
                        controller: notesScrollCtrl,
                        thumbVisibility: true,
                        child: SingleChildScrollView(
                          controller: notesScrollCtrl,
                          child: Text(
                            rel['notes'].toString(),
                            style: const TextStyle(fontSize: 13, height: 1.45),
                          ),
                        ),
                      ),
                    ),
                  ),
                ],
                if (downloading) ...[
                  const SizedBox(height: 12),
                  LinearProgressIndicator(value: progress > 0 ? progress : null),
                  const SizedBox(height: 4),
                  Text('正在下载: ${(progress * 100).toStringAsFixed(1)}%'),
                ],
              ],
            ),
          ),
          actions: [
            if (!downloading)
              TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('稍后')),
            if (!downloading && (rel['apk_url'] ?? '').toString().isNotEmpty)
              FilledButton(
                onPressed: () async {
                  setDlgState(() => downloading = true);
                  try {
                    final token = _hardcodedGhToken;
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
                child: Text(Platform.isAndroid ? '下载并安装' : '下载更新包'),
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
        if ((lease['client_ipv6'] ?? '').toString().isNotEmpty) node['client_ipv6'] = lease['client_ipv6'];
        node['client_privkey'] = lease['client_privkey'];
      }
    }
    final h2Url = (node['h2_fallback'] ?? '').toString().trim();
    if (h2Url.isNotEmpty) {
      try {
        final u = Uri.parse(h2Url);
        final port = u.hasPort ? u.port : (u.scheme == 'http' || u.scheme == 'ws' ? 80 : 443);
        final sw = Stopwatch()..start();
        final sock = await Socket.connect(u.host, port, timeout: const Duration(seconds: 3));
        sw.stop();
        await sock.close();
        _addAppLog('Dart直连TCP测试 ${u.host}:$port 成功 (${sw.elapsedMilliseconds}ms)');
      } catch (e) {
        _addAppLog('Dart直连TCP测试 $h2Url 失败: $e');
      }
    }
    _addAppLog('开始真实握手测速: ${node['id']}');
    final res = await _engine.testNode(node);
    _addAppLog('测速完成: $res');
    setState(() => _testResult = res);
  }

  Future<void> _runNetworkQualityCheck() async {
    final node = _buildEffectiveNode();
    if (node == null) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('请先拉取节点或配置手动节点')));
      }
      return;
    }
    if (_checkingQuality) return;
    setState(() => _checkingQuality = true);
    _addAppLog('开始多方位网络质量检测: ${node['id']}');
    Map<String, dynamic> rep = {};
    try {
      rep = await _engine.checkNetworkQuality(node);
      _addAppLog('质量检测完成: grade=${rep['grade']} loss=${rep['loss_pct']}% rtt=${rep['avg_rtt_ms']}ms jitter=${rep['jitter_ms']}ms dl=${rep['download_mbps']}Mbps');
    } catch (e) {
      _addAppLog('质量检测失败: $e');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('网络质量检测失败: $e')));
      }
    } finally {
      if (mounted) setState(() => _checkingQuality = false);
    }
    if (!mounted || rep.isEmpty) return;

    final grade = (rep['grade'] ?? 'FAIR').toString();
    final gradeColor = grade == 'EXCELLENT' || grade == 'GOOD'
        ? Colors.green
        : grade == 'FAIR'
            ? Colors.orange
            : Colors.red;
    final rec = (rep['recommended'] is Map) ? Map<String, dynamic>.from(rep['recommended'] as Map) : <String, dynamic>{};
    final tips = (rep['tips'] is List) ? (rep['tips'] as List).map((e) => e.toString()).toList() : <String>[];
    final recMode = (rep['rec_force_mode'] as num?)?.toInt() ?? 0;

    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Row(
          children: [
            const Icon(Icons.network_check, size: 20),
            const SizedBox(width: 8),
            const Text('网络质量检测', style: TextStyle(fontSize: 16)),
            const Spacer(),
            Chip(
              visualDensity: VisualDensity.compact,
              backgroundColor: gradeColor.withOpacity(0.15),
              label: Text(grade, style: TextStyle(fontSize: 11, fontWeight: FontWeight.bold, color: gradeColor)),
            ),
          ],
        ),
        content: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text('目标: ${rep['target'] ?? '-'} (${rep['probe_method'] ?? '-'})', style: const TextStyle(fontSize: 12, color: Colors.grey)),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                runSpacing: 6,
                children: [
                  Chip(visualDensity: VisualDensity.compact, label: Text('丢包: ${rep['loss_pct'] ?? 0}% (${rep['received'] ?? 0}/${rep['sent'] ?? 0})', style: const TextStyle(fontSize: 12))),
                  Chip(visualDensity: VisualDensity.compact, label: Text('延迟: ${rep['avg_rtt_ms'] ?? -1}ms (Min ${rep['min_rtt_ms'] ?? -1} / Max ${rep['max_rtt_ms'] ?? -1})', style: const TextStyle(fontSize: 12))),
                  Chip(visualDensity: VisualDensity.compact, label: Text('抖动: ${rep['jitter_ms'] ?? 0}ms', style: const TextStyle(fontSize: 12))),
                  Chip(visualDensity: VisualDensity.compact, label: Text('下载: ${rep['download_mbps'] ?? 0} Mbps', style: const TextStyle(fontSize: 12))),
                ],
              ),
              if (tips.isNotEmpty) ...[
                const SizedBox(height: 10),
                const Text('调优建议:', style: TextStyle(fontSize: 13, fontWeight: FontWeight.bold)),
                const SizedBox(height: 4),
                ...tips.map((t) => Padding(
                      padding: const EdgeInsets.only(bottom: 3),
                      child: Text('• $t', style: const TextStyle(fontSize: 12)),
                    )),
              ],
              if (rec.isNotEmpty) ...[
                const SizedBox(height: 8),
                Text(
                  '推荐参数: MTU=${rec['mtu']} / Keepalive=${rec['wg_keepalive']}s / WSS并发=${rec['wss_conns']} / WS缓冲=${rec['ws_buf_kb']}KB / 弱网增强=${rec['weak_net_boost'] == true ? "开" : "关"}',
                  style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
                ),
              ],
            ],
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('关闭')),
          if (rec.isNotEmpty)
            FilledButton.icon(
              icon: const Icon(Icons.auto_fix_high, size: 16),
              label: const Text('一键应用建议'),
              onPressed: () async {
                Navigator.pop(ctx);
                setState(() {
                  _mtuCtrl.text = '${rec['mtu'] ?? 1380}';
                  _keepaliveCtrl.text = '${rec['wg_keepalive'] ?? 25}';
                  _wssConnsCtrl.text = '${rec['wss_conns'] ?? 6}';
                  _txQueueCtrl.text = '${rec['tx_queue'] ?? 4096}';
                  _wsBufKbCtrl.text = '${rec['ws_buf_kb'] ?? 128}';
                  _dialTimeoutCtrl.text = '${rec['dial_timeout_s'] ?? 6}';
                  _weakNetBoost = rec['weak_net_boost'] == true;
                  _forceMode = recMode;
                });
                await _saveConfig();
                _addAppLog('已应用网络质量检测推荐参数');
              },
            ),
        ],
      ),
    );
  }

  Map<String, String> _parseDnsRewrites() {
    final map = <String, String>{};
    for (final item in _splitRules(_dnsRewriteCtrl.text)) {
      final parts = item.split('=');
      if (parts.length == 2 && parts[0].trim().isNotEmpty && parts[1].trim().isNotEmpty) {
        map[parts[0].trim()] = parts[1].trim();
      }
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
      if (lease != null &&
          (lease['client_ip'] ?? '').toString().isNotEmpty &&
          (lease['client_privkey'] ?? '').toString().isNotEmpty) {
        _addAppLog('成功领取 Peer 槽位 #${lease['slot']}: ${lease['client_ip']}');
        node['client_ip'] = lease['client_ip'];
        node['client_privkey'] = lease['client_privkey'];
        if ((lease['client_ipv6'] ?? '').toString().isNotEmpty) {
          node['client_ipv6'] = lease['client_ipv6'];
        }
        if ((lease['wg_pubkey'] ?? '').toString().isNotEmpty) {
          node['wg_pubkey'] = lease['wg_pubkey'];
        }
      } else if (lease != null && lease['_error'] != null) {
        final apiPrefix = _isSealedApi ? '' : '${_cfUrlCtrl.text.trim()} ';
        _addAppLog('租约请求失败: $apiPrefix${lease['_error']}');
      } else if (lease != null) {
        _addAppLog('租约返回不完整，保留节点原有密钥/IP: $lease');
      }
      _leaseTimer?.cancel();
      _leaseTimer = Timer.periodic(const Duration(minutes: 3), (_) {
        _engine.leasePeer(_cfUrlCtrl.text.trim(), _apiTokenCtrl.text.trim(), node['id'] ?? 'sg01', _deviceId);
      });
    }

    final tm = _currentTuningMap();
    if (_customDnsCtrl.text.trim().isNotEmpty) {
      node['custom_dns'] = _customDnsCtrl.text.trim();
    }
    if (_upstreamProxyCtrl.text.trim().isNotEmpty) {
      node['upstream_proxy'] = _upstreamProxyCtrl.text.trim();
    }
    await _saveConfig();
    await _engine.setTuningConfig(tm);
    _addAppLog('发起连接: node=${node['id']} mode=$_forceMode hasPriv=${(node['client_privkey'] ?? '').toString().isNotEmpty}');
    await _engine.connect(
      node: node,
      routeMode: _routeMode,
      whitelistCidrs: _cidrCtrl.text.split(RegExp(r'[,\s]+')).map((s) => s.trim()).where((s) => s.isNotEmpty).toList(),
      whitelistDomains: _domainCtrl.text.split(RegExp(r'[,\s]+')).map((s) => s.trim()).where((s) => s.isNotEmpty).toList(),
      tunnelCidrs: _tunnelCidrCtrl.text.split(RegExp(r'[,\s]+')).map((s) => s.trim()).where((s) => s.isNotEmpty).toList(),
      tunnelDomains: _tunnelDomainCtrl.text.split(RegExp(r'[,\s]+')).map((s) => s.trim()).where((s) => s.isNotEmpty).toList(),
      autoRttThresholdMs: int.tryParse(_autoRttCtrl.text.trim()) ?? 200,
      autoTimeoutCount: int.tryParse(_autoTimeoutCtrl.text.trim()) ?? 2,
      autoPromoteTtlSec: int.tryParse(_autoTtlCtrl.text.trim()) ?? 600,
      dnsRewrites: _parseDnsRewrites(),
      forceMode: _forceMode,
      mtu: (tm['mtu'] as int?) ?? 1380,
      enableTunnelIpv6: _enableTunnelIpv6,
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

  List<String> _extractCidrsFromText(String raw) {
    final re = RegExp(r'(?<![\w.:/])((?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|[0-9a-fA-F:]+:[0-9a-fA-F:]*(?:/\d{1,3})?)(?![\w.:/])');
    final out = <String>{};
    for (final line in raw.split('\n')) {
      final clean = line.split('#').first.split('//').first.trim();
      if (clean.isEmpty) continue;
      for (final m in re.allMatches(clean)) {
        final cand = m.group(1) ?? '';
        if (cand.contains('/') || cand.contains('.')) {
          out.add(cand);
        }
      }
    }
    return out.toList();
  }

  Future<void> _fetchApiCuratedRoutes({required String target, bool append = true}) async {
    final baseUrl = _cfUrlCtrl.text.trim();
    final token = _apiTokenCtrl.text.trim();
    if (!baseUrl.startsWith('http')) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('请先配置有效的 API 地址')));
      return;
    }
    setState(() => _fetchingRoutes = true);
    try {
      final data = await _engine.fetchCuratedRoutes(baseUrl, token);
      final presets = (data['presets'] as List?) ?? [];
      Map<String, dynamic>? matched;
      for (final item in presets) {
        if (item is Map && item['target'] == target) {
          matched = Map<String, dynamic>.from(item);
          break;
        }
      }
      if (matched == null && presets.isNotEmpty && presets.first is Map) {
        matched = Map<String, dynamic>.from(presets.first as Map);
      }
      if (matched == null) {
        throw Exception('API 未返回可用精选路由预设');
      }
      final cidrs = ((matched['cidrs'] as List?) ?? []).map((e) => e.toString().trim()).where((e) => e.isNotEmpty).toList();
      final domains = ((matched['domains'] as List?) ?? []).map((e) => e.toString().trim()).where((e) => e.isNotEmpty).toList();
      final cidrCtrl = target == 'whitelist' ? _cidrCtrl : _tunnelCidrCtrl;
      final domainCtrl = target == 'whitelist' ? _domainCtrl : _tunnelDomainCtrl;

      final mergedCidrs = <String>{};
      final mergedDomains = <String>{};
      if (append) {
        mergedCidrs.addAll(cidrCtrl.text.split(RegExp(r'[,\s]+')).map((e) => e.trim()).where((e) => e.isNotEmpty));
        mergedDomains.addAll(domainCtrl.text.split(RegExp(r'[,\s]+')).map((e) => e.trim()).where((e) => e.isNotEmpty));
      }
      mergedCidrs.addAll(cidrs);
      mergedDomains.addAll(domains);
      setState(() {
        cidrCtrl.text = mergedCidrs.join(', ');
        domainCtrl.text = mergedDomains.join(', ');
      });
      await _saveConfig();
      final presetName = (matched['name'] ?? target).toString();
      _addAppLog('API 下发精选路由 [$presetName]: ${cidrs.length} CIDR, ${domains.length} 域名');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('已导入「$presetName」：${cidrs.length} 条 CIDR、${domains.length} 个域名')),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('API 获取精选路由失败: $e')));
      }
    } finally {
      if (mounted) setState(() => _fetchingRoutes = false);
    }
  }

  Future<void> _fetchRemoteCidrs({required bool append, String? overrideUrl}) async {
    final targetUrl = (overrideUrl ?? _routeSourceUrlCtrl.text).trim();
    if (!targetUrl.startsWith('http')) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('请输入有效的 HTTP/HTTPS 路由段列表地址')));
      return;
    }
    setState(() => _fetchingRoutes = true);
    try {
      final resp = await http.get(Uri.parse(targetUrl)).timeout(const Duration(seconds: 12));
      if (resp.statusCode != 200) {
        throw Exception('HTTP ${resp.statusCode}');
      }
      final fetched = _extractCidrsFromText(resp.body);
      if (fetched.isEmpty) {
        throw Exception('未解析到有效 CIDR 路由段');
      }
      final merged = <String>{};
      if (append) {
        merged.addAll(_tunnelCidrCtrl.text.split(RegExp(r'[,\s]+')).map((e) => e.trim()).where((e) => e.isNotEmpty));
      }
      merged.addAll(fetched);
      setState(() {
        _tunnelCidrCtrl.text = merged.join(', ');
      });
      _addAppLog('已获取 ${fetched.length} 条路由段 ($targetUrl)');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('成功导入 ${fetched.length} 条路由段（当前共 ${merged.length} 条）')));
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('获取路由段失败: $e')));
      }
    } finally {
      if (mounted) setState(() => _fetchingRoutes = false);
    }
  }

  Future<void> _showAutoRouteDialog() async {
    final data = await _engine.getAutoRouteStatus();
    final entries = (data['entries'] as List?) ?? [];
    if (!mounted) return;
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('自动路由实时状态'),
        content: SizedBox(
          width: double.maxFinite,
          child: entries.isEmpty
              ? const Text('暂无已探测或升级走通道的目标 IP。\n连接并在「自动路由」模式下访问网络后，触发高 RTT 或超时的目标会显示在此处。')
              : ListView.separated(
                  shrinkWrap: true,
                  itemCount: entries.length,
                  separatorBuilder: (_, __) => const Divider(height: 8),
                  itemBuilder: (_, i) {
                    final e = entries[i] as Map;
                    final promoted = e['promoted'] == true;
                    return ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      leading: Icon(
                        promoted ? Icons.alt_route : Icons.arrow_forward,
                        color: promoted ? Colors.orange : Colors.green,
                      ),
                      title: Text('${e['ip']}'),
                      subtitle: Text(
                        promoted
                            ? '已切走通道 · ${e['reason']} · 剩余 ${e['expires_in_sec']}s'
                            : '直连正常 · RTT ${e['last_rtt_ms']}ms · 失败 ${e['fail_count']}次',
                      ),
                    );
                  },
                ),
        ),
        actions: [
          TextButton(
            onPressed: () async {
              await _engine.resetAutoRoutes();
              if (ctx.mounted) Navigator.pop(ctx);
              if (mounted) {
                ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('已清空自动路由升级缓存')));
              }
            },
            child: const Text('清空缓存'),
          ),
          FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('关闭')),
        ],
      ),
    );
  }

  String _fmtDuration(dynamic secVal) {
    final total = (secVal is num) ? secVal.toInt() : 0;
    final h = total ~/ 3600;
    final m = (total % 3600) ~/ 60;
    final s = total % 60;
    if (h > 0) return '${h}h ${m.toString().padLeft(2, '0')}m ${s.toString().padLeft(2, '0')}s';
    return '${m.toString().padLeft(2, '0')}m ${s.toString().padLeft(2, '0')}s';
  }

  Widget _buildRuleEditorTile({
    required String title,
    required TextEditingController controller,
    required String hint,
    IconData icon = Icons.list_alt,
    bool isKeyValue = false,
  }) {
    final items = _splitRules(controller.text);
    final preview = items.isEmpty
        ? '暂无规则，点击编辑'
        : '${items.length} 条 · ${items.take(3).join(', ')}${items.length > 3 ? ' ...' : ''}';
    return InkWell(
      borderRadius: BorderRadius.circular(8),
      onTap: () => _showRuleListEditorDialog(
        title: title,
        controller: controller,
        hint: hint,
        isKeyValue: isKeyValue,
      ),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          border: Border.all(color: Theme.of(context).dividerColor),
          borderRadius: BorderRadius.circular(8),
        ),
        child: Row(
          children: [
            Icon(icon, size: 18, color: Theme.of(context).colorScheme.primary),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(title, style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w500)),
                  const SizedBox(height: 2),
                  Text(
                    preview,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ],
              ),
            ),
            const SizedBox(width: 6),
            const Icon(Icons.edit_note, size: 20),
          ],
        ),
      ),
    );
  }

  Future<void> _showRuleListEditorDialog({
    required String title,
    required TextEditingController controller,
    required String hint,
    bool isKeyValue = false,
  }) async {
    final items = _splitRules(controller.text);
    final addCtrl = TextEditingController();
    final searchCtrl = TextEditingController();
    final batchCtrl = TextEditingController(text: items.join('\n'));
    var batchMode = false;
    var query = '';

    final saved = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlgState) {
          final filtered = query.isEmpty
              ? List<String>.generate(items.length, (i) => items[i])
              : items.where((e) => e.toLowerCase().contains(query.toLowerCase())).toList();

          void addEntries(String raw) {
            final incoming = _splitRules(raw);
            if (incoming.isEmpty) return;
            setDlgState(() {
              for (final entry in incoming) {
                if (!items.contains(entry)) {
                  items.add(entry);
                }
              }
              addCtrl.clear();
              batchCtrl.text = items.join('\n');
            });
          }

          return AlertDialog(
            title: Row(
              children: [
                Expanded(child: Text(title, style: const TextStyle(fontSize: 16))),
                TextButton.icon(
                  onPressed: () {
                    setDlgState(() {
                      if (!batchMode) {
                        batchCtrl.text = items.join('\n');
                        batchMode = true;
                      } else {
                        items
                          ..clear()
                          ..addAll(_splitRules(batchCtrl.text).toSet());
                        batchMode = false;
                      }
                    });
                  },
                  icon: Icon(batchMode ? Icons.view_list : Icons.text_fields, size: 16),
                  label: Text(batchMode ? '列表' : '批量文本', style: const TextStyle(fontSize: 12)),
                ),
              ],
            ),
            content: SizedBox(
              width: 520,
              height: 430,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  if (!batchMode) ...[
                    Row(
                      children: [
                        Expanded(
                          child: TextField(
                            controller: addCtrl,
                            decoration: InputDecoration(
                              isDense: true,
                              labelText: isKeyValue ? '添加规则（支持逗号/换行批量）' : '添加规则（支持逗号/换行批量）',
                              hintText: hint,
                            ),
                            onSubmitted: addEntries,
                          ),
                        ),
                        const SizedBox(width: 6),
                        FilledButton.tonal(
                          onPressed: () => addEntries(addCtrl.text),
                          child: const Text('添加'),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    Row(
                      children: [
                        Expanded(
                          child: TextField(
                            controller: searchCtrl,
                            decoration: InputDecoration(
                              isDense: true,
                              prefixIcon: const Icon(Icons.search, size: 18),
                              hintText: '搜索筛选 (${items.length} 条)...',
                              suffixIcon: query.isNotEmpty
                                  ? IconButton(
                                      icon: const Icon(Icons.clear, size: 16),
                                      onPressed: () => setDlgState(() {
                                        searchCtrl.clear();
                                        query = '';
                                      }),
                                    )
                                  : null,
                            ),
                            onChanged: (v) => setDlgState(() => query = v.trim()),
                          ),
                        ),
                        const SizedBox(width: 4),
                        IconButton(
                          tooltip: '去重并排序',
                          icon: const Icon(Icons.sort_by_alpha, size: 20),
                          onPressed: () => setDlgState(() {
                            final uniq = items.toSet().toList()..sort();
                            items
                              ..clear()
                              ..addAll(uniq);
                          }),
                        ),
                        IconButton(
                          tooltip: '清空全部',
                          icon: const Icon(Icons.delete_sweep_outlined, size: 20),
                          onPressed: items.isEmpty
                              ? null
                              : () => setDlgState(() {
                                    items.clear();
                                  }),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    Expanded(
                      child: filtered.isEmpty
                          ? Center(
                              child: Text(
                                items.isEmpty ? '暂无规则，请在上方输入添加' : '没有匹配 "$query" 的规则',
                                style: Theme.of(ctx).textTheme.bodySmall,
                              ),
                            )
                          : ListView.separated(
                              itemCount: filtered.length,
                              separatorBuilder: (_, __) => const Divider(height: 1),
                              itemBuilder: (_, idx) {
                                final entry = filtered[idx];
                                return ListTile(
                                  dense: true,
                                  visualDensity: const VisualDensity(vertical: -3),
                                  contentPadding: const EdgeInsets.symmetric(horizontal: 4),
                                  title: Text(
                                    entry,
                                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                                  ),
                                  trailing: IconButton(
                                    icon: const Icon(Icons.close, size: 16),
                                    tooltip: '删除',
                                    onPressed: () => setDlgState(() {
                                      items.remove(entry);
                                    }),
                                  ),
                                );
                              },
                            ),
                    ),
                  ] else ...[
                    Text(
                      '每行一条（也可用逗号/空格分隔），保存时会自动去重：',
                      style: Theme.of(ctx).textTheme.bodySmall,
                    ),
                    const SizedBox(height: 6),
                    Expanded(
                      child: TextField(
                        controller: batchCtrl,
                        maxLines: null,
                        expands: true,
                        textAlignVertical: TextAlignVertical.top,
                        style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                        decoration: InputDecoration(
                          border: const OutlineInputBorder(),
                          hintText: hint,
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx, false),
                child: const Text('取消'),
              ),
              FilledButton(
                onPressed: () {
                  if (batchMode) {
                    items
                      ..clear()
                      ..addAll(_splitRules(batchCtrl.text).toSet());
                  }
                  Navigator.pop(ctx, true);
                },
                child: Text('保存 (${batchMode ? _splitRules(batchCtrl.text).toSet().length : items.length} 条)'),
              ),
            ],
          );
        },
      ),
    );

    if (saved == true && mounted) {
      setState(() {
        controller.text = items.join(', ');
      });
      await _saveConfig();
    }
  }

  List<String> _splitRules(String raw) =>
      raw.split(RegExp(r'[,\s]+')).map((e) => e.trim()).where((e) => e.isNotEmpty).toList();

  String _routeModeLabel(String mode) {
    switch (mode) {
      case 'manual_tunnel':
        return '手动路由段（默认直连，指定走通道）';
      case 'auto_route':
        return '自动路由（默认直连，高RTT/超时切通道）';
      default:
        return '绕过白名单（默认全走通道）';
    }
  }

  // 1. 状态页
  Widget _buildStatusPage() {
    final isConnected = _status.startsWith('CONNECTED');
    final node = _buildEffectiveNode();
    final rxBps = (_stats['rx_bps'] is num) ? (_stats['rx_bps'] as num).toDouble() : 0.0;
    final txBps = (_stats['tx_bps'] is num) ? (_stats['tx_bps'] as num).toDouble() : 0.0;
    final wgPkts = (_stats['wg_packets'] is num) ? (_stats['wg_packets'] as num).toInt() : 0;
    final h2Pkts = (_stats['h2_packets'] is num) ? (_stats['h2_packets'] as num).toInt() : 0;
    final totalTunnelPkts = wgPkts + h2Pkts;
    final wgRatio = totalTunnelPkts > 0 ? wgPkts / totalTunnelPkts : 0.0;

    final wlCidrs = _splitRules(_cidrCtrl.text);
    final wlDomains = _splitRules(_domainCtrl.text);
    final tunCidrs = _splitRules(_tunnelCidrCtrl.text);
    final tunDomains = _splitRules(_tunnelDomainCtrl.text);
    final dnsRules = _parseDnsRewrites();
    final promotedAuto = _autoRouteEntries.where((e) => e['promoted'] == true).toList();
    final sysRoutes = (_netInfo['routes'] is List) ? (_netInfo['routes'] as List) : const [];

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        if (_pendingUpdate != null)
          Card(
            color: Theme.of(context).colorScheme.primaryContainer,
            child: ListTile(
              leading: const Icon(Icons.system_update),
              title: Text('发现新版本 ${_pendingUpdate!['tag']}'),
              subtitle: Text('当前 v$_appVersion (bucloud/multi_bypass)'),
              trailing: FilledButton(
                onPressed: () => _showUpdateDialog(_pendingUpdate!),
                child: const Text('升级'),
              ),
            ),
          ),
        Card(
          child: SwitchListTile(
            secondary: const Icon(Icons.wifi_tethering),
            title: const Text('按网络自动启停 VPN', style: TextStyle(fontWeight: FontWeight.w600)),
            subtitle: Text(
              _autoRuleEnabled
                  ? '已开启 · ${_autoOnCellular ? '4G/5G 自动开启' : '仅 Wi-Fi 策略'}（规则在配置页调整）'
                  : '已关闭 · 开启后按 Wi-Fi / 4G/5G 自动启停',
              style: const TextStyle(fontSize: 12),
            ),
            value: _autoRuleEnabled,
            onChanged: (v) async {
              setState(() => _autoRuleEnabled = v);
              await _saveConfig();
            },
          ),
        ),
        const SizedBox(height: 8),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                // 1. 顶部：连接状态 + 紧凑系统级状态摘要
                Row(
                  children: [
                    Icon(Icons.circle, color: _statusColor(), size: 12),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text('$_status', style: Theme.of(context).textTheme.titleMedium),
                    ),
                    if (isConnected)
                      Padding(
                        padding: const EdgeInsets.only(right: 4),
                        child: Chip(
                          visualDensity: VisualDensity.compact,
                          label: Text(_fmtDuration(_stats['uptime_sec']), style: const TextStyle(fontSize: 11)),
                        ),
                      ),
                    IconButton(
                      visualDensity: VisualDensity.compact,
                      iconSize: 17,
                      tooltip: '重置流量曲线',
                      onPressed: () {
                        setState(() {
                          _rxHistory.fillRange(0, _rxHistory.length, 0.0);
                          _txHistory.fillRange(0, _txHistory.length, 0.0);
                          _peakRxBps = 0;
                          _peakTxBps = 0;
                        });
                      },
                      icon: const Icon(Icons.restart_alt),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  '通道:${_stats['active_mode'] ?? '-'} · 端点:${_stats['active_endpoint'] ?? (_detail.isNotEmpty ? _detail : '-')} · IP:${_stats['client_ip'] ?? node?['client_ip'] ?? '-'} · 延迟:${_stats['rtt_ms'] != null && _stats['rtt_ms'] >= 0 ? '${_stats['rtt_ms']}ms' : (_testResult != null ? 'WG:${_testResult!['wg_rtt_ms']}ms/WSS:${_testResult!['h2_rtt_ms']}ms' : '-')}',
                  style: TextStyle(fontSize: 11, color: Theme.of(context).textTheme.bodySmall?.color),
                ),
                Text(
                  '${node != null ? '调度:P${node['priority'] ?? 100}/W${node['weight'] ?? 100}/罚${_stats['node_penalty'] ?? node['penalty'] ?? 0} · ' : ''}WG:$wgPkts · 兜底:$h2Pkts · 绕过:${_stats['bypass_packets'] ?? 0} · DNS改写:${_stats['dns_rewrites'] ?? 0}',
                  style: TextStyle(fontSize: 11, color: Theme.of(context).textTheme.bodySmall?.color),
                ),
                const SizedBox(height: 10),

                // 2. 中部：RX/TX 紧凑指标 + 60s 实时流量曲线
                Row(
                  children: [
                    Expanded(
                      child: Container(
                        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
                        decoration: BoxDecoration(
                          color: Colors.green.withOpacity(0.08),
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(color: Colors.green.withOpacity(0.25)),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              mainAxisAlignment: MainAxisAlignment.spaceBetween,
                              children: [
                                const Text('下载 RX', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600, color: Colors.green)),
                                Text('${_fmtBytes(rxBps)}/s', style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold)),
                              ],
                            ),
                            const SizedBox(height: 2),
                            Text('累计 ${_fmtBytes(_stats['rx_bytes'])} · 峰值 ${_fmtBytes(_peakRxBps)}/s',
                                style: const TextStyle(fontSize: 10, color: Colors.grey)),
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Container(
                        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
                        decoration: BoxDecoration(
                          color: Colors.blue.withOpacity(0.08),
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(color: Colors.blue.withOpacity(0.25)),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              mainAxisAlignment: MainAxisAlignment.spaceBetween,
                              children: [
                                const Text('上传 TX', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600, color: Colors.blue)),
                                Text('${_fmtBytes(txBps)}/s', style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold)),
                              ],
                            ),
                            const SizedBox(height: 2),
                            Text('累计 ${_fmtBytes(_stats['tx_bytes'])} · 峰值 ${_fmtBytes(_peakTxBps)}/s',
                                style: const TextStyle(fontSize: 10, color: Colors.grey)),
                          ],
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                SizedBox(
                  height: 105,
                  width: double.infinity,
                  child: CustomPaint(
                    painter: _TrafficChartPainter(
                      rxData: _rxHistory,
                      txData: _txHistory,
                      gridColor: Theme.of(context).dividerColor,
                      labelColor: Theme.of(context).textTheme.bodySmall?.color ?? Colors.grey,
                      peakFormatter: (v) => '${_fmtBytes(v)}/s',
                    ),
                  ),
                ),
                if (totalTunnelPkts > 0) ...[
                  const SizedBox(height: 6),
                  ClipRRect(
                    borderRadius: BorderRadius.circular(4),
                    child: LinearProgressIndicator(
                      value: wgRatio,
                      minHeight: 5,
                      backgroundColor: Colors.orange.withOpacity(0.35),
                      valueColor: const AlwaysStoppedAnimation<Color>(Colors.teal),
                    ),
                  ),
                ],
                const Divider(height: 18),

                // 3. 底部：紧凑节点选择、模式切换、刷新/测速与连接按钮
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    if (!_useManualNode)
                      PopupMenuButton<Map>(
                        tooltip: '切换目标节点',
                        onOpened: () => FocusManager.instance.primaryFocus?.unfocus(),
                        onCanceled: () => FocusManager.instance.primaryFocus?.unfocus(),
                        onSelected: (v) async {
                          FocusManager.instance.primaryFocus?.unfocus();
                          setState(() {
                            _selectedNode = v;
                            _nodePriorityCtrl.text = '${v['priority'] ?? 100}';
                            _nodeWeightCtrl.text = '${v['weight'] ?? 100}';
                          });
                          await _saveConfig();
                        },
                        itemBuilder: (_) => _nodes
                            .map((n) => PopupMenuItem<Map>(
                                  value: n,
                                  child: Text(
                                    '${n['name'] ?? n['id']} (P:${n['priority'] ?? 100})',
                                    style: const TextStyle(fontSize: 13),
                                  ),
                                ))
                            .toList(),
                        child: Container(
                          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                          decoration: BoxDecoration(
                            border: Border.all(color: Theme.of(context).dividerColor),
                            borderRadius: BorderRadius.circular(8),
                          ),
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              const Icon(Icons.dns_outlined, size: 14),
                              const SizedBox(width: 4),
                              ConstrainedBox(
                                constraints: const BoxConstraints(maxWidth: 130),
                                child: Text(
                                  '${_selectedNode?['name'] ?? _selectedNode?['id'] ?? '选择节点'}',
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(fontSize: 12),
                                ),
                              ),
                              const Icon(Icons.arrow_drop_down, size: 16),
                            ],
                          ),
                        ),
                      )
                    else
                      Chip(
                        visualDensity: VisualDensity.compact,
                        label: Text('手动: ${node?['id'] ?? 'manual'}', style: const TextStyle(fontSize: 11)),
                      ),
                    PopupMenuButton<int>(
                      tooltip: '切换通道模式',
                      onOpened: () => FocusManager.instance.primaryFocus?.unfocus(),
                      onCanceled: () => FocusManager.instance.primaryFocus?.unfocus(),
                      onSelected: (v) async {
                        FocusManager.instance.primaryFocus?.unfocus();
                        setState(() => _forceMode = v);
                        await _saveConfig();
                      },
                      itemBuilder: (_) => const [
                        PopupMenuItem(value: 0, child: Text('自动优选 (WG / WSS / Pure)', style: TextStyle(fontSize: 13))),
                        PopupMenuItem(value: 1, child: Text('强制 WireGuard', style: TextStyle(fontSize: 13))),
                        PopupMenuItem(value: 2, child: Text('强制 WG-over-WSS', style: TextStyle(fontSize: 13))),
                        PopupMenuItem(value: 3, child: Text('强制纯代理 (H3/H2/WSS)', style: TextStyle(fontSize: 13))),
                        PopupMenuItem(value: 4, child: Text('强制 WG-over-KCP (FEC)', style: TextStyle(fontSize: 13))),
                        PopupMenuItem(value: 5, child: Text('上游代理 Tun2Proxy (全局)', style: TextStyle(fontSize: 13))),
                      ],
                      child: Container(
                        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                        decoration: BoxDecoration(
                          border: Border.all(color: Theme.of(context).dividerColor),
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const Icon(Icons.tune, size: 14),
                            const SizedBox(width: 4),
                            Text(
                              _forceMode == 0
                                  ? '自动优选'
                                  : _forceMode == 1
                                      ? '强制 WG'
                                      : _forceMode == 2
                                          ? 'WG-over-WSS'
                                          : _forceMode == 4
                                              ? 'WG-over-KCP'
                                          : _forceMode == 5
                                              ? '上游代理'
                                              : '纯代理',
                              style: const TextStyle(fontSize: 12),
                            ),
                            const Icon(Icons.arrow_drop_down, size: 16),
                          ],
                        ),
                      ),
                    ),
                    IconButton(
                      visualDensity: VisualDensity.compact,
                      iconSize: 18,
                      tooltip: '刷新节点',
                      onPressed: _loadNodes,
                      icon: const Icon(Icons.refresh),
                    ),
                    IconButton(
                      visualDensity: VisualDensity.compact,
                      iconSize: 18,
                      tooltip: '节点测速',
                      onPressed: _runNodeTest,
                      icon: const Icon(Icons.speed),
                    ),
                    IconButton(
                      visualDensity: VisualDensity.compact,
                      iconSize: 18,
                      tooltip: '网络质量检测',
                      onPressed: _checkingQuality ? null : _runNetworkQualityCheck,
                      icon: _checkingQuality
                          ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2))
                          : const Icon(Icons.network_check),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    onPressed: _toggleConnect,
                    icon: Icon(isConnected ? Icons.stop : Icons.play_arrow),
                    label: Text(isConnected ? '断开连接' : '一键连接'),
                  ),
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
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Text('当前物理网络状态', style: Theme.of(context).textTheme.titleMedium),
                    IconButton(
                      icon: const Icon(Icons.refresh, size: 20),
                      onPressed: () async {
                        await _refreshNetworkInfo();
                        if (_routeMode == 'auto_route') {
                          final ar = await _engine.getAutoRouteStatus();
                          final rawList = (ar['entries'] as List?) ?? [];
                          if (mounted) {
                            setState(() {
                              _autoRouteEntries = rawList.map((e) => Map<String, dynamic>.from(e as Map)).toList();
                            });
                          }
                        }
                      },
                      tooltip: '刷新网络与路由',
                    ),
                  ],
                ),
                const Divider(),
                Text('默认 IPv4 出口: ${_netInfo['outbound_ipv4']?.toString().isNotEmpty == true ? _netInfo['outbound_ipv4'] : '不可达'}'),
                Text('默认 IPv6 出口: ${_netInfo['outbound_ipv6']?.toString().isNotEmpty == true ? _netInfo['outbound_ipv6'] : '不可达'} (${_netInfo['ipv6_ready'] == true ? 'IPv6 就绪' : '仅 IPv4'})'),
                if (_netInfo['default_gateway_v4']?.toString().isNotEmpty == true)
                  Text('默认网关: ${_netInfo['default_gateway_v4']}'),
                if (_netInfo['dns_servers'] is List && (_netInfo['dns_servers'] as List).isNotEmpty)
                  Text('系统 DNS: ${(_netInfo['dns_servers'] as List).join(', ')}', style: const TextStyle(fontSize: 12)),
                const SizedBox(height: 8),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: Theme.of(context).colorScheme.surfaceContainerHighest.withOpacity(0.45),
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('当前分流策略: ${_routeModeLabel(_routeMode)}', style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 13)),
                      const SizedBox(height: 4),
                      Text(
                        '直连白名单: ${wlCidrs.length} 段 / ${wlDomains.length} 域名  ·  代理路由: ${tunCidrs.length} 段 / ${tunDomains.length} 域名  ·  DNS 改写: ${dnsRules.length} 条',
                        style: const TextStyle(fontSize: 12),
                      ),
                      if (_routeMode == 'auto_route')
                        Text(
                          '自动升级走通道 IP: ${promotedAuto.length} 个（共探测 ${_autoRouteEntries.length} 个）',
                          style: const TextStyle(fontSize: 12, color: Colors.orange),
                        ),
                    ],
                  ),
                ),
                if (_netInfo['interfaces'] is List && (_netInfo['interfaces'] as List).isNotEmpty)
                  ExpansionTile(
                    tilePadding: EdgeInsets.zero,
                    title: const Text('本机网卡地址详情', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500)),
                    subtitle: Text('共 ${(_netInfo['interfaces'] as List).length} 个活动接口', style: const TextStyle(fontSize: 12)),
                    children: (_netInfo['interfaces'] as List).map((iface) {
                      final m = iface as Map;
                      final v4 = (m['ipv4'] as List?)?.join(', ') ?? '-';
                      final v6 = (m['ipv6'] as List?)?.join(', ') ?? '-';
                      return Padding(
                        padding: const EdgeInsets.only(bottom: 6),
                        child: Align(
                          alignment: Alignment.centerLeft,
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text('网卡 ${m['name']} (MTU ${m['mtu']}):', style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold)),
                              Text('  v4: $v4', style: const TextStyle(fontSize: 12)),
                              Text('  v6: $v6', style: const TextStyle(fontSize: 12)),
                            ],
                          ),
                        ),
                      );
                    }).toList(),
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 10),
        Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(Icons.router, size: 18, color: _lanProxyEnabled ? Colors.green : Colors.grey),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text('局域网共享代理', style: TextStyle(fontSize: 13, fontWeight: FontWeight.bold)),
                          Text(
                            _lanProxyEnabled
                                ? '${_lanProxyIps.isNotEmpty ? _lanProxyIps.first : "未检测到局域网 IP"}:${_lanProxyPortCtrl.text.trim().isEmpty ? "10809" : _lanProxyPortCtrl.text.trim()}  ·  ↓${_fmtBytesRate((_lanProxyStats['rx_bps'] ?? 0) as num)} ↑${_fmtBytesRate((_lanProxyStats['tx_bps'] ?? 0) as num)}  ·  活跃 ${_lanProxyStats['active_conns'] ?? 0}'
                                : '未开启（HTTP/HTTPS · SOCKS4/5 · PAC · mDNS）',
                            style: const TextStyle(fontSize: 11),
                            overflow: TextOverflow.ellipsis,
                          ),
                        ],
                      ),
                    ),
                    TextButton(
                      style: TextButton.styleFrom(visualDensity: VisualDensity.compact),
                      onPressed: () => setState(() => _tabIndex = 3),
                      child: const Text('详情', style: TextStyle(fontSize: 12)),
                    ),
                    Switch(
                      value: _lanProxyEnabled,
                      onChanged: _toggleLanProxy,
                    ),
                  ],
                ),
                if (_lanProxyEnabled && _lanProxyIps.isNotEmpty) ...[
                  const SizedBox(height: 4),
                  Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    children: [
                      ActionChip(
                        visualDensity: VisualDensity.compact,
                        avatar: const Icon(Icons.copy, size: 12),
                        label: Text('http://${_lanProxyIps.first}:${_lanProxyPortCtrl.text.trim().isEmpty ? "10809" : _lanProxyPortCtrl.text.trim()}', style: const TextStyle(fontSize: 10)),
                        onPressed: () {
                          final addr = 'http://${_lanProxyIps.first}:${_lanProxyPortCtrl.text.trim().isEmpty ? "10809" : _lanProxyPortCtrl.text.trim()}';
                          Clipboard.setData(ClipboardData(text: addr));
                          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('已复制 $addr')));
                        },
                      ),
                      ActionChip(
                        visualDensity: VisualDensity.compact,
                        avatar: const Icon(Icons.copy, size: 12),
                        label: Text('socks5://${_lanProxyIps.first}:${_lanProxyPortCtrl.text.trim().isEmpty ? "10809" : _lanProxyPortCtrl.text.trim()}', style: const TextStyle(fontSize: 10)),
                        onPressed: () {
                          final addr = 'socks5://${_lanProxyIps.first}:${_lanProxyPortCtrl.text.trim().isEmpty ? "10809" : _lanProxyPortCtrl.text.trim()}';
                          Clipboard.setData(ClipboardData(text: addr));
                          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('已复制 $addr')));
                        },
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }

  Future<void> _fillCurrentWifiSsid() async {
    final info = await _engine.getCurrentWifiSsid();
    final hasPerm = info['has_perm'] == true;
    final ssid = (info['ssid'] ?? '').toString().trim();
    if (mounted) setState(() => _hasLocationPerm = hasPerm);
    if (!hasPerm) {
      await _engine.requestLocationPermission();
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('请先授予定位权限（Android 读取 Wi-Fi SSID 需要该权限）后再点击填入')),
        );
      }
      return;
    }
    if (ssid.isEmpty) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('当前未连接 Wi-Fi 或系统定位总开关未打开')),
        );
      }
      return;
    }
    final existing = _trustedSsidCtrl.text
        .split(',')
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    if (!existing.any((e) => e.toLowerCase() == ssid.toLowerCase())) {
      existing.add(ssid);
      setState(() => _trustedSsidCtrl.text = existing.join(', '));
    }
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('已添加当前 Wi-Fi: $ssid')));
    }
  }

  String _fmtEpoch(int sec) {
    if (sec <= 0) return '长期';
    final dt = DateTime.fromMillisecondsSinceEpoch(sec * 1000).toLocal();
    String p(int v) => v.toString().padLeft(2, '0');
    return '${dt.year}-${p(dt.month)}-${p(dt.day)} ${p(dt.hour)}:${p(dt.minute)}';
  }

  Future<void> _showExportShareDialog() async {
    if (_isSealedApi) return;
    final url = _cfUrlCtrl.text.trim();
    final token = _apiTokenCtrl.text.trim();
    if (!url.startsWith('http')) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('请先填写有效的 API 地址')));
      return;
    }
    int ttlSec = 86400 * 7;
    String generated = '';
    int exp = 0;

    await showDialog(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlg) => AlertDialog(
          title: const Text('生成加密分享密文'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('接收方导入后仅展示节点状态与连通性。', style: TextStyle(fontSize: 12)),
              const SizedBox(height: 10),
              DropdownButtonFormField<int>(
                value: ttlSec,
                decoration: const InputDecoration(labelText: '密文有效期'),
                items: const [
                  DropdownMenuItem(value: 3600, child: Text('1 小时')),
                  DropdownMenuItem(value: 86400, child: Text('24 小时')),
                  DropdownMenuItem(value: 86400 * 7, child: Text('7 天')),
                  DropdownMenuItem(value: 86400 * 30, child: Text('30 天')),
                  DropdownMenuItem(value: 0, child: Text('长期有效')),
                ],
                onChanged: (v) => setDlg(() => ttlSec = v ?? 86400 * 7),
              ),
              if (generated.isNotEmpty) ...[
                const SizedBox(height: 12),
                Text('有效期至: ${_fmtEpoch(exp)}', style: const TextStyle(fontSize: 12, color: Colors.green)),
                const SizedBox(height: 6),
                Container(
                  padding: const EdgeInsets.all(8),
                  decoration: BoxDecoration(
                    color: Colors.black12,
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: SelectableText(generated, style: const TextStyle(fontSize: 11, fontFamily: 'monospace')),
                ),
              ],
            ],
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('关闭')),
            if (generated.isNotEmpty)
              OutlinedButton.icon(
                onPressed: () {
                  Clipboard.setData(ClipboardData(text: generated));
                  ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('已复制分享密文')));
                },
                icon: const Icon(Icons.copy),
                label: const Text('复制'),
              ),
            FilledButton(
              onPressed: () async {
                final res = await _engine.encryptShareConfig(url, token, ttlSec);
                if (res['ok'] == true) {
                  setDlg(() {
                    generated = (res['cipher'] ?? '').toString();
                    exp = (res['exp'] as num?)?.toInt() ?? 0;
                  });
                } else if (mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('${res['error']}')));
                }
              },
              child: const Text('生成密文'),
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _showImportShareDialog() async {
    final cipherCtrl = TextEditingController();
    await showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('导入加密分享密文'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('粘贴管理员分享的配置密文即可使用。', style: TextStyle(fontSize: 12)),
            const SizedBox(height: 10),
            TextField(
              controller: cipherCtrl,
              maxLines: 3,
              decoration: const InputDecoration(
                labelText: '粘贴分享密文 (mcvpn1:...)',
                border: OutlineInputBorder(),
              ),
            ),
          ],
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('取消')),
          FilledButton(
            onPressed: () async {
              final res = await _engine.decryptShareConfig(cipherCtrl.text.trim());
              if (res['ok'] != true) {
                if (mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('${res['error'] ?? '密文无效'}')));
                }
                return;
              }
              setState(() {
                _cfUrlCtrl.text = (res['url'] ?? '').toString();
                _apiTokenCtrl.text = (res['token'] ?? '').toString();
                _isSealedApi = true;
                _sealedApiExp = (res['exp'] as num?)?.toInt() ?? 0;
                _apiHealthOk = null;
                _apiHealthText = '检测中...';
              });
              await _saveConfig();
              if (ctx.mounted) Navigator.pop(ctx);
              await _loadNodes();
            },
            child: const Text('导入并验证'),
          ),
        ],
      ),
    );
  }

  Future<void> _clearSealedApiConfig() async {
    setState(() {
      _isSealedApi = false;
      _sealedApiExp = 0;
      _cfUrlCtrl.text = '';
      _apiTokenCtrl.text = '';
      _nodes = [];
      _selectedNode = null;
      _apiHealthOk = null;
      _apiHealthText = '未配置';
    });
    await _saveConfig();
  }

  // 2. 配置页（按模块分组，减少平铺杂乱）
  // 2. 路由管理页（路由配置 + 实时路由与系统路由表展示）
  Widget _buildRoutesPage() {
    final wlCidrs = _splitRules(_cidrCtrl.text);
    final wlDomains = _splitRules(_domainCtrl.text);
    final tunCidrs = _splitRules(_tunnelCidrCtrl.text);
    final tunDomains = _splitRules(_tunnelDomainCtrl.text);
    final dnsCount = _parseDnsRewrites().length;
    final wlCidrCount = wlCidrs.length;
    final wlDomainCount = wlDomains.length;
    final sysRoutes = (_netInfo['routes'] is List) ? (_netInfo['routes'] as List) : const [];
    final promotedAuto = _autoRouteEntries.where((e) => e['promoted'] == true).toList();

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    const Icon(Icons.alt_route, size: 20),
                    const SizedBox(width: 8),
                    Text('路由与分流规则', style: Theme.of(context).textTheme.titleMedium),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  '决定哪些网站/IP 走 VPN 通道、哪些直接联网；不确定时保持「绕过白名单」即可。',
                  style: TextStyle(fontSize: 11, color: Theme.of(context).textTheme.bodySmall?.color),
                ),
                const Divider(),
                DropdownButtonFormField<String>(
                  value: _routeMode,
                  decoration: const InputDecoration(labelText: '分流模式'),
                  items: const [
                    DropdownMenuItem(value: 'bypass_whitelist', child: Text('绕过白名单（默认走通道）')),
                    DropdownMenuItem(value: 'manual_tunnel', child: Text('手动路由段（默认直连，指定段走通道）')),
                    DropdownMenuItem(value: 'auto_route', child: Text('自动路由（默认直连，高RTT/超时切通道）')),
                  ],
                  onChanged: (v) => setState(() => _routeMode = v ?? 'bypass_whitelist'),
                ),
                const SizedBox(height: 8),
                Text(
                  _routeMode == 'bypass_whitelist'
                      ? '默认全部流量走通道，仅下方直连白名单 CIDR/域名绕过。'
                      : _routeMode == 'manual_tunnel'
                          ? '默认直接送出；仅命中下方「代理路由段」或「代理域名」的流量走通道。'
                          : '默认直接送出并实时探测直连质量；直连 RTT ≥ 阈值或连续超时达到次数后，自动升级走通道。',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                if (_routeMode == 'manual_tunnel') ...[
                  const SizedBox(height: 10),
                  _buildRuleEditorTile(
                    title: '代理路由段 CIDR（走通道）',
                    controller: _tunnelCidrCtrl,
                    hint: '例如: 1.1.1.0/24, 104.16.0.0/12',
                    icon: Icons.lan_outlined,
                  ),
                  const SizedBox(height: 8),
                  _buildRuleEditorTile(
                    title: '代理域名（走通道，支持 github.com 或 *.github.com）',
                    controller: _tunnelDomainCtrl,
                    hint: '例如: github.com, *.openai.com',
                    icon: Icons.public,
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: _routeSourceUrlCtrl,
                    decoration: const InputDecoration(
                      labelText: '在线路由段列表 URL',
                      hintText: 'https://www.cloudflare.com/ips-v4',
                    ),
                  ),
                  const SizedBox(height: 6),
                  Row(
                    children: [
                      Expanded(
                        child: OutlinedButton.icon(
                          onPressed: _fetchingRoutes ? null : () => _fetchRemoteCidrs(append: true),
                          icon: _fetchingRoutes
                              ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2))
                              : const Icon(Icons.download, size: 16),
                          label: const Text('拉取并追加'),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: OutlinedButton.icon(
                          onPressed: _fetchingRoutes ? null : () => _fetchRemoteCidrs(append: false),
                          icon: const Icon(Icons.sync, size: 16),
                          label: const Text('拉取并覆盖'),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    children: [
                      ActionChip(
                        label: const Text('API 精选代理段'),
                        onPressed: _fetchingRoutes ? null : () => _fetchApiCuratedRoutes(target: 'tunnel', append: true),
                      ),
                      ActionChip(
                        label: const Text('Cloudflare IPv4'),
                        onPressed: _fetchingRoutes ? null : () => _fetchRemoteCidrs(append: true, overrideUrl: 'https://www.cloudflare.com/ips-v4'),
                      ),
                      ActionChip(
                        label: const Text('Cloudflare IPv6'),
                        onPressed: _fetchingRoutes ? null : () => _fetchRemoteCidrs(append: true, overrideUrl: 'https://www.cloudflare.com/ips-v6'),
                      ),
                      ActionChip(
                        label: const Text('Telegram CIDR'),
                        onPressed: _fetchingRoutes ? null : () => _fetchRemoteCidrs(append: true, overrideUrl: 'https://core.telegram.org/resources/cidr.txt'),
                      ),
                    ],
                  ),
                ],
                if (_routeMode == 'auto_route') ...[
                  const SizedBox(height: 10),
                  Row(
                    children: [
                      Expanded(
                        child: TextField(
                          controller: _autoRttCtrl,
                          keyboardType: TextInputType.number,
                          decoration: const InputDecoration(labelText: 'RTT 阈值 (ms)'),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: TextField(
                          controller: _autoTimeoutCtrl,
                          keyboardType: TextInputType.number,
                          decoration: const InputDecoration(labelText: '超时切换次数'),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: TextField(
                          controller: _autoTtlCtrl,
                          keyboardType: TextInputType.number,
                          decoration: const InputDecoration(labelText: '缓存(秒)'),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      Expanded(
                        child: OutlinedButton.icon(
                          onPressed: _showAutoRouteDialog,
                          icon: const Icon(Icons.alt_route, size: 16),
                          label: const Text('查看自动路由状态'),
                        ),
                      ),
                      const SizedBox(width: 8),
                      TextButton(
                        onPressed: () async {
                          await _engine.resetAutoRoutes();
                          if (mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('已清空自动路由缓存')));
                          }
                        },
                        child: const Text('清空缓存'),
                      ),
                    ],
                  ),
                ],
                const SizedBox(height: 6),
                ExpansionTile(
                  tilePadding: EdgeInsets.zero,
                  initiallyExpanded: _routeMode == 'bypass_whitelist',
                  title: const Text('直连白名单与 DNS 改写', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500)),
                  subtitle: Text('白名单 $wlCidrCount 段 · $wlDomainCount 域名 · DNS 改写 $dnsCount 条',
                      style: const TextStyle(fontSize: 12)),
                  children: [
                    Row(
                      children: [
                        Expanded(
                          child: OutlinedButton.icon(
                            onPressed: _fetchingRoutes ? null : () => _fetchApiCuratedRoutes(target: 'whitelist', append: true),
                            icon: _fetchingRoutes
                                ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2))
                                : const Icon(Icons.cloud_download, size: 16),
                            label: const Text('API 拉取精选白名单路由'),
                          ),
                        ),
                        const SizedBox(width: 8),
                        TextButton(
                          onPressed: _fetchingRoutes ? null : () => _fetchApiCuratedRoutes(target: 'whitelist', append: false),
                          child: const Text('覆盖'),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    _buildRuleEditorTile(
                      title: '直连白名单 CIDR（始终直连）',
                      controller: _cidrCtrl,
                      hint: '例如: 192.168.0.0/16, 223.5.5.0/24',
                      icon: Icons.shield_outlined,
                    ),
                    const SizedBox(height: 8),
                    _buildRuleEditorTile(
                      title: '直连白名单域名（支持 qq.com 或 *.cn）',
                      controller: _domainCtrl,
                      hint: '例如: qq.com, *.cn',
                      icon: Icons.dns_outlined,
                    ),
                    const SizedBox(height: 8),
                    _buildRuleEditorTile(
                      title: 'DNS 改写 (域名=IP，支持 *.ads.com=0.0.0.0)',
                      controller: _dnsRewriteCtrl,
                      hint: '例如: *.ads.com=0.0.0.0',
                      icon: Icons.find_replace,
                      isKeyValue: true,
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
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Row(
                      children: [
                        const Icon(Icons.route, size: 20),
                        const SizedBox(width: 8),
                        Text('生效路由与系统路由表', style: Theme.of(context).textTheme.titleMedium),
                      ],
                    ),
                    IconButton(
                      icon: const Icon(Icons.refresh, size: 20),
                      tooltip: '刷新系统路由与自动路由状态',
                      onPressed: () async {
                        await _refreshNetworkInfo();
                        if (_routeMode == 'auto_route') {
                          final ar = await _engine.getAutoRouteStatus();
                          final rawList = (ar['entries'] as List?) ?? [];
                          if (mounted) {
                            setState(() {
                              _autoRouteEntries = rawList.map((e) => Map<String, dynamic>.from(e as Map)).toList();
                            });
                          }
                        }
                      },
                    ),
                  ],
                ),
                const Divider(),
                Text(
                  '当前策略: ${_routeModeLabel(_routeMode)} · 代理 ${tunCidrs.length + tunDomains.length} 项 · 白名单 ${wlCidrCount + wlDomainCount} 项 · 系统路由 ${sysRoutes.length} 条',
                  style: const TextStyle(fontSize: 12),
                ),
                const SizedBox(height: 2),
                Text(
                  '以下仅供查看当前已生效的规则与系统路由，一般无需手动修改。',
                  style: TextStyle(fontSize: 11, color: Theme.of(context).textTheme.bodySmall?.color),
                ),
                if (_routeMode == 'auto_route')
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(
                      '自动升级走通道 IP: ${promotedAuto.length} 个（共探测 ${_autoRouteEntries.length} 个）',
                      style: const TextStyle(fontSize: 12, color: Colors.orange),
                    ),
                  ),
                const SizedBox(height: 8),
                if (tunCidrs.isNotEmpty || tunDomains.isNotEmpty) ...[
                  const Text('代理走通道规则:', style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold, color: Colors.blue)),
                  const SizedBox(height: 4),
                  Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    children: [
                      ...tunCidrs.take(24).map((c) => Chip(visualDensity: VisualDensity.compact, label: Text(c, style: const TextStyle(fontSize: 11)))),
                      ...tunDomains.take(24).map((d) => Chip(visualDensity: VisualDensity.compact, label: Text(d, style: const TextStyle(fontSize: 11)))),
                      if (tunCidrs.length + tunDomains.length > 48)
                        Text('... 其余 ${tunCidrs.length + tunDomains.length - 48} 项', style: const TextStyle(fontSize: 11, color: Colors.grey)),
                    ],
                  ),
                  const SizedBox(height: 10),
                ],
                if (_routeMode == 'auto_route' && _autoRouteEntries.isNotEmpty) ...[
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      const Text('自动路由实时探测列表:', style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold, color: Colors.orange)),
                      TextButton(onPressed: _showAutoRouteDialog, child: const Text('查看全部', style: TextStyle(fontSize: 12))),
                    ],
                  ),
                  ..._autoRouteEntries.take(8).map((e) {
                    final promoted = e['promoted'] == true;
                    return Padding(
                      padding: const EdgeInsets.only(bottom: 3),
                      child: Text(
                        promoted
                            ? '• ${e['ip']} [走通道] ${e['reason']} (剩余 ${e['expires_in_sec']}s)'
                            : '• ${e['ip']} [直连] RTT ${e['last_rtt_ms']}ms · 失败 ${e['fail_count']}次',
                        style: TextStyle(fontSize: 11, color: promoted ? Colors.orange.shade800 : Colors.green.shade700),
                      ),
                    );
                  }),
                  const SizedBox(height: 10),
                ],
                const Text('直连白名单规则:', style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold, color: Colors.green)),
                const SizedBox(height: 4),
                Wrap(
                  spacing: 6,
                  runSpacing: 4,
                  children: [
                    ...wlCidrs.take(20).map((c) => Chip(visualDensity: VisualDensity.compact, label: Text(c, style: const TextStyle(fontSize: 11)))),
                    ...wlDomains.take(20).map((d) => Chip(visualDensity: VisualDensity.compact, label: Text(d, style: const TextStyle(fontSize: 11)))),
                    if (wlCidrs.length + wlDomains.length > 40)
                      Text('... 其余 ${wlCidrs.length + wlDomains.length - 40} 项', style: const TextStyle(fontSize: 11, color: Colors.grey)),
                  ],
                ),
                const SizedBox(height: 10),
                ExpansionTile(
                  tilePadding: EdgeInsets.zero,
                  title: Text('系统路由表 (${sysRoutes.length} 条)', style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w500)),
                  children: sysRoutes.isEmpty
                      ? const [
                          Align(
                            alignment: Alignment.centerLeft,
                            child: Text('• 暂无系统路由数据（可点击右上角刷新，iOS 受沙盒限制不可读取）',
                                style: TextStyle(fontSize: 11, color: Colors.grey)),
                          ),
                        ]
                      : sysRoutes
                          .take(40)
                          .map((r) => Align(
                                alignment: Alignment.centerLeft,
                                child: Text('• $r', style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: Colors.grey)),
                              ))
                          .toList(),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        FilledButton.icon(
          onPressed: _saveConfig,
          icon: const Icon(Icons.save),
          label: const Text('保存路由配置'),
        ),
      ],
    );
  }

  Widget _buildConfigPage() {

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Padding(
          padding: const EdgeInsets.only(left: 4, bottom: 6),
          child: Text('基础配置（新手只需填这里）', style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600, color: Theme.of(context).colorScheme.primary)),
        ),
        // 模块一：节点与连接通道
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    const Icon(Icons.dns_outlined, size: 20),
                    const SizedBox(width: 8),
                    Expanded(child: Text('节点源配置', style: Theme.of(context).textTheme.titleMedium)),
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const Text('手动', style: TextStyle(fontSize: 12)),
                        Switch(
                          value: _useManualNode,
                          onChanged: (v) => setState(() => _useManualNode = v),
                        ),
                      ],
                    ),
                  ],
                ),
                const Divider(),
                if (!_useManualNode) ...[
                  if (_isSealedApi) ...[
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: Theme.of(context).colorScheme.surfaceContainerHighest.withOpacity(0.55),
                        borderRadius: BorderRadius.circular(8),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Icon(
                                _apiHealthOk == true ? Icons.check_circle : (_apiHealthOk == false ? Icons.error : Icons.lock),
                                size: 16,
                                color: _apiHealthOk == true ? Colors.green : (_apiHealthOk == false ? Colors.red : Colors.orange),
                              ),
                              const SizedBox(width: 6),
                              Expanded(child: Text('加密分享配置 · $_apiHealthText', style: const TextStyle(fontSize: 13))),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text('有效期至: ${_fmtEpoch(_sealedApiExp)}', style: const TextStyle(fontSize: 12, color: Colors.grey)),
                          const SizedBox(height: 6),
                          Row(
                            children: [
                              OutlinedButton.icon(
                                onPressed: _loadNodes,
                                icon: const Icon(Icons.refresh, size: 16),
                                label: const Text('检测'),
                              ),
                              const SizedBox(width: 8),
                              TextButton.icon(
                                onPressed: _clearSealedApiConfig,
                                icon: const Icon(Icons.delete_outline, size: 16),
                                label: const Text('清除密文'),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 10),
                  ] else ...[
                    ExpansionTile(
                      tilePadding: EdgeInsets.zero,
                      initiallyExpanded: _nodes.isEmpty,
                      title: const Text('API 节点源配置', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500)),
                      subtitle: Text(
                        '状态: $_apiHealthText',
                        style: TextStyle(
                          fontSize: 12,
                          color: _apiHealthOk == true ? Colors.green : (_apiHealthOk == false ? Colors.red : Colors.grey),
                        ),
                      ),
                      children: [
                        TextField(
                          controller: _cfUrlCtrl,
                          decoration: InputDecoration(
                            labelText: 'API 地址',
                            suffixIcon: IconButton(icon: const Icon(Icons.refresh), onPressed: _loadNodes, tooltip: '拉取节点'),
                          ),
                        ),
                        const SizedBox(height: 8),
                        TextField(controller: _apiTokenCtrl, decoration: const InputDecoration(labelText: 'API Token')),
                        const SizedBox(height: 8),
                        Row(
                          children: [
                            Expanded(
                              child: OutlinedButton.icon(
                                onPressed: _showExportShareDialog,
                                icon: const Icon(Icons.share, size: 16),
                                label: const Text('生成加密分享'),
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: OutlinedButton.icon(
                                onPressed: _showImportShareDialog,
                                icon: const Icon(Icons.key, size: 16),
                                label: const Text('导入分享密文'),
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 8),
                      ],
                    ),
                  ],

                  ExpansionTile(
                    tilePadding: EdgeInsets.zero,
                    title: const Text('节点调度权重（进阶）', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500)),
                    subtitle: Text('优先级 P${_nodePriorityCtrl.text} · 权重 W${_nodeWeightCtrl.text}（一般保持默认）', style: const TextStyle(fontSize: 12)),
                    children: [
                      Row(
                        children: [
                          Expanded(child: TextField(controller: _nodePriorityCtrl, keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: '优先级（越小越优先）'))),
                          const SizedBox(width: 8),
                          Expanded(child: TextField(controller: _nodeWeightCtrl, keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: '权重'))),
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
                      const SizedBox(height: 6),
                    ],
                  ),
                ] else ...[
                  TextField(controller: _manualWgEndpointCtrl, decoration: const InputDecoration(labelText: 'WG 端点（逗号分隔）')),
                  const SizedBox(height: 8),
                  TextField(controller: _manualWgPubkeyCtrl, decoration: const InputDecoration(labelText: '服务端公钥')),
                  const SizedBox(height: 8),
                  TextField(controller: _manualClientPrivCtrl, decoration: const InputDecoration(labelText: '客户端私钥')),
                ],

                ExpansionTile(
                  tilePadding: EdgeInsets.zero,
                  title: const Text('兜底代理与 TLS 覆盖', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500)),
                  subtitle: Text(
                    _h2OverrideCtrl.text.isEmpty && !_h2Insecure ? '使用节点默认配置' : '已启用自定义覆盖',
                    style: const TextStyle(fontSize: 12),
                  ),
                  children: [
                    TextField(controller: _h2OverrideCtrl, decoration: const InputDecoration(labelText: '兜底代理地址（留空用默认）')),
                    const SizedBox(height: 8),
                    TextField(controller: _h2TokenOverrideCtrl, decoration: const InputDecoration(labelText: '兜底 Token（留空用默认）')),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text('跳过 TLS 证书校验'),
                      subtitle: const Text('IP 直连或自签证书时开启'),
                      value: _h2Insecure,
                      onChanged: (v) => setState(() => _h2Insecure = v),
                    ),
                  ],
                ),
                ExpansionTile(
                  tilePadding: EdgeInsets.zero,
                  title: const Text('内核高级参数', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500)),
                  subtitle: Text('MTU=${_mtuCtrl.text} · WSS=${_wssConnsCtrl.text} · 队列=${_txQueueCtrl.text} · 缓冲=${_wsBufKbCtrl.text}KB',
                      style: const TextStyle(fontSize: 12)),
                  children: [
                    Row(children: [
                      Expanded(child: TextField(controller: _mtuCtrl, onChanged: (_) => setState(() {}), keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: 'MTU'))),
                      const SizedBox(width: 8),
                      Expanded(child: TextField(controller: _keepaliveCtrl, onChanged: (_) => setState(() {}), keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: 'Keepalive (秒)'))),
                    ]),
                    const SizedBox(height: 8),
                    Row(children: [
                      Expanded(child: TextField(controller: _wssConnsCtrl, onChanged: (_) => setState(() {}), keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: 'WSS 并发数'))),
                      const SizedBox(width: 8),
                      Expanded(child: TextField(controller: _txQueueCtrl, onChanged: (_) => setState(() {}), keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: '发送队列'))),
                    ]),
                    const SizedBox(height: 8),
                    Row(children: [
                      Expanded(child: TextField(controller: _wsBufKbCtrl, onChanged: (_) => setState(() {}), keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: 'WS 缓冲 (KB)'))),
                      const SizedBox(width: 8),
                      Expanded(child: TextField(controller: _dialTimeoutCtrl, onChanged: (_) => setState(() {}), keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: '握手超时 (秒)'))),
                    ]),
                    const SizedBox(height: 6),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text('启用隧道 IPv6（需 VPS 配有 IPv6 NAT）', style: TextStyle(fontSize: 13)),
                      subtitle: const Text('关闭可防止无物理 IPv6 设备在 VPN 下走 IPv6 黑洞或卡顿', style: TextStyle(fontSize: 11)),
                      value: _enableTunnelIpv6,
                      onChanged: (v) => setState(() => _enableTunnelIpv6 = v),
                    ),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text('弱网增强（H3/QUIC 优先 + 0-RTT + 大接收窗口）', style: TextStyle(fontSize: 13)),
                      subtitle: const Text('高丢包/高抖动环境下优先选用 HTTP/3 无队头阻塞通道并启用 TLS 1.3 0-RTT', style: TextStyle(fontSize: 11)),
                      value: _weakNetBoost,
                      onChanged: (v) async {
                        setState(() => _weakNetBoost = v);
                        await _engine.setTuningConfig(_currentTuningMap());
                      },
                    ),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text('记录通道转发失败原因（Debug 排查）', style: TextStyle(fontSize: 13)),
                      subtitle: const Text('开启后会在 Debug 日志输出 Pure/直连/DNS 失败详情（日志上限 5MB 滚动覆盖）', style: TextStyle(fontSize: 11)),
                      value: _logTunnelFailures,
                      onChanged: (v) async {
                        setState(() => _logTunnelFailures = v);
                        await _engine.setTuningConfig(_currentTuningMap());
                      },
                    ),
                    Align(
                      alignment: Alignment.centerRight,
                      child: TextButton.icon(
                        onPressed: () => setState(() {
                          _mtuCtrl.text = '1280';
                          _keepaliveCtrl.text = '25';
                          _wssConnsCtrl.text = '6';
                          _txQueueCtrl.text = '4096';
                          _wsBufKbCtrl.text = '128';
                          _dialTimeoutCtrl.text = '6';
                        }),
                        icon: const Icon(Icons.restore),
                        label: const Text('恢复默认最优参数'),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),

        Padding(
          padding: const EdgeInsets.only(left: 4, bottom: 6),
          child: Text('进阶选项（按需开启，不影响默认使用）', style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600, color: Theme.of(context).textTheme.bodySmall?.color)),
        ),
        // 模块二：DNS 解析与上游代理
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    const Icon(Icons.dns, size: 20),
                    const SizedBox(width: 8),
                    Expanded(child: Text('DNS 解析设置', style: Theme.of(context).textTheme.titleMedium)),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  '访问 Google 被跳到 .cn 时，可切换到「远程 DNS 解析」或在下方填 8.8.8.8。',
                  style: TextStyle(fontSize: 11, color: Theme.of(context).textTheme.bodySmall?.color),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  runSpacing: 4,
                  children: [
                    ChoiceChip(
                      visualDensity: VisualDensity.compact,
                      label: const Text('本地 DNS 解析（默认）', style: TextStyle(fontSize: 11)),
                      selected: _dnsMode != 'remote',
                      onSelected: (_) async {
                        setState(() => _dnsMode = 'local');
                        await _engine.setTuningConfig(_currentTuningMap());
                        await _saveConfig();
                      },
                    ),
                    ChoiceChip(
                      visualDensity: VisualDensity.compact,
                      label: const Text('远程 DNS 解析（防泄露/.cn）', style: TextStyle(fontSize: 11)),
                      selected: _dnsMode == 'remote',
                      onSelected: (_) async {
                        setState(() => _dnsMode = 'remote');
                        await _engine.setTuningConfig(_currentTuningMap());
                        await _saveConfig();
                      },
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _customDnsCtrl,
                  decoration: const InputDecoration(
                    labelText: '自定义 DNS 服务器（留空默认系统/8.8.8.8）',
                    hintText: '8.8.8.8',
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 4),
                ExpansionTile(
                  tilePadding: EdgeInsets.zero,
                  initiallyExpanded: _upstreamProxyCtrl.text.trim().isNotEmpty,
                  title: const Text('上游代理 Tun2Proxy（全系统含 SSH 全局接管）', style: TextStyle(fontSize: 13, fontWeight: FontWeight.w500)),
                  subtitle: Text(
                    _upstreamProxyCtrl.text.trim().isEmpty
                        ? '留空不启用 · 在「状态页」把通道切到「上游代理」生效'
                        : '已配置：${_upstreamProxyCtrl.text.trim()}',
                    style: const TextStyle(fontSize: 11),
                    overflow: TextOverflow.ellipsis,
                  ),
                  children: [
                    Text(
                      '可将本机所有流量（含浏览器与 SSH）透明转发到另一台设备开启的「反代」地址（SOCKS5/HTTP）。',
                      style: TextStyle(fontSize: 11, color: Theme.of(context).textTheme.bodySmall?.color),
                    ),
                    const SizedBox(height: 6),
                    TextField(
                      controller: _upstreamProxyCtrl,
                      onChanged: (_) => setState(() {}),
                      decoration: const InputDecoration(
                        labelText: '上游 SOCKS5 / HTTP 代理地址',
                        hintText: 'socks5://192.168.1.23:10809',
                        isDense: true,
                      ),
                    ),
                    const SizedBox(height: 6),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 10),
        // 模块三：网络自动化（默认折叠）
        Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
            child: ExpansionTile(
              tilePadding: EdgeInsets.zero,
              initiallyExpanded: _autoRuleEnabled,
              leading: const Icon(Icons.wifi_tethering, size: 20),
              title: const Text('网络自动化规则', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w600)),
              subtitle: Text(
                _autoRuleEnabled
                    ? '已在状态页开启 · ${_autoOnCellular ? '4G/5G 自动开' : '仅 Wi-Fi 策略'}'
                    : '未开启 · 按 Wi-Fi / 4G/5G 自动启停 VPN（状态页总开关）',
                style: const TextStyle(fontSize: 11),
              ),
              children: [
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('4G/5G 自动开启'),
                  value: _autoOnCellular,
                  onChanged: (v) => setState(() => _autoOnCellular = v),
                ),
                const SizedBox(height: 8),
                DropdownButtonFormField<String>(
                  value: _autoWifiPolicy,
                  decoration: const InputDecoration(labelText: 'Wi-Fi 策略'),
                  items: const [
                    DropdownMenuItem(value: 'whitelist_bypass', child: Text('陌生 Wi-Fi 开启 / 白名单断开')),
                    DropdownMenuItem(value: 'whitelist_connect', child: Text('仅白名单 Wi-Fi 开启')),
                    DropdownMenuItem(value: 'ignore', child: Text('忽略 Wi-Fi')),
                  ],
                  onChanged: (v) => setState(() => _autoWifiPolicy = v ?? 'whitelist_bypass'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _trustedSsidCtrl,
                  decoration: InputDecoration(
                    labelText: '白名单 Wi-Fi (SSID)',
                    hintText: '例如: Home_5G, Office_WiFi',
                    suffixIcon: IconButton(
                      icon: const Icon(Icons.wifi_find),
                      tooltip: '填入当前 Wi-Fi SSID',
                      onPressed: _fillCurrentWifiSsid,
                    ),
                  ),
                ),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  onPressed: () async {
                    await _engine.requestLocationPermission();
                    final info = await _engine.getCurrentWifiSsid();
                    if (mounted) {
                      setState(() => _hasLocationPerm = info['has_perm'] == true);
                    }
                  },
                  icon: Icon(_hasLocationPerm ? Icons.check_circle : Icons.location_on),
                  label: Text(_hasLocationPerm ? '位置权限已授权' : '授权位置权限（读 SSID 必需）'),
                ),
                const SizedBox(height: 8),
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        Row(
          children: [
            Expanded(
              child: FilledButton.icon(
                onPressed: _saveConfig,
                icon: const Icon(Icons.save),
                label: const Text('保存配置'),
              ),
            ),
            const SizedBox(width: 10),
            OutlinedButton.icon(
              onPressed: () => _checkUpdate(silent: false),
              icon: const Icon(Icons.system_update_alt),
              label: Text('检查更新 (v$_appVersion)'),
            ),
          ],
        ),
      ],
    );
  }

  // 4. Debug 页（支持按服务筛选与关键词搜索）
  // 3. 反代页（局域网混合共享代理控制台）
  Widget _buildProxyPage() {
    final portText = _lanProxyPortCtrl.text.trim().isEmpty ? '10809' : _lanProxyPortCtrl.text.trim();
    final primaryIp = _lanProxyIps.isNotEmpty ? _lanProxyIps.first : '';
    final mdnsHost = _lanProxyMdnsCtrl.text.trim().isEmpty ? 'multivpn' : _lanProxyMdnsCtrl.text.trim();
    final modeDesc = _lanProxyRouteMode == 'tunnel'
        ? '强制隧道：只走本 App 自己的 VPN 隧道；未连上或断线直接拒绝，绝不泄露直连。'
        : _lanProxyRouteMode == 'direct'
            ? '仅分享直连：绕过本 App VPN，直接分享手机当前的 Wi-Fi / 4G / 5G 原始网络。'
            : '智能跟随 VPN：本 App 已连 VPN 就走隧道；没连本 App VPN 时走系统默认网络（可共享手机上的另一个 VPN）。';
    final hasAuth = _lanProxyUserCtrl.text.trim().isNotEmpty;
    final cidrCount = _lanProxyCidrsCtrl.text.trim().isEmpty ? 0 : _lanProxyCidrsCtrl.text.split(',').where((e) => e.trim().isNotEmpty).length;
    final ruleCount = _lanProxyRulesCtrl.text.split('\n').where((e) => e.trim().isNotEmpty && !e.trim().startsWith('#')).length;
    return ListView(
      padding: const EdgeInsets.all(12),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('局域网共享代理（增强版）', style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold)),
                  subtitle: Text(
                    _lanProxyEnabled
                        ? '运行中：${_lanProxyStats['bind_addr'] ?? "$_lanProxyBindIp:$portText"}  ·  活跃 ${_lanProxyStats['active_conns'] ?? 0} / 总计 ${_lanProxyStats['total_conns'] ?? 0}'
                        : '让电脑 / 平板 / 游戏机借用这台设备的网络（HTTP/HTTPS · SOCKS4/5 · PAC）',
                    style: const TextStyle(fontSize: 11),
                  ),
                  value: _lanProxyEnabled,
                  onChanged: _toggleLanProxy,
                ),
                const SizedBox(height: 6),
                Row(
                  children: [
                    SizedBox(
                      width: 100,
                      child: TextField(
                        controller: _lanProxyPortCtrl,
                        keyboardType: TextInputType.number,
                        decoration: const InputDecoration(labelText: '端口', isDense: true),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: DropdownButtonFormField<String>(
                        isExpanded: true,
                        value: _lanProxyIfaces.any((e) => e['ip'] == _lanProxyBindIp) ? _lanProxyBindIp : '0.0.0.0',
                        decoration: const InputDecoration(labelText: '监听接口', isDense: true),
                        items: [
                          if (_lanProxyIfaces.isEmpty) ...const <DropdownMenuItem<String>>[
                            DropdownMenuItem<String>(value: '0.0.0.0', child: Text('全部 IPv4 (0.0.0.0)', style: TextStyle(fontSize: 12))),
                            DropdownMenuItem<String>(value: '::', child: Text('全部双栈 (::)', style: TextStyle(fontSize: 12))),
                            DropdownMenuItem<String>(value: '127.0.0.1', child: Text('仅本机 (127.0.0.1)', style: TextStyle(fontSize: 12))),
                          ] else
                            for (final iface in _lanProxyIfaces)
                              DropdownMenuItem<String>(
                                value: (iface['ip'] ?? '0.0.0.0').toString(),
                                child: Text((iface['label'] ?? iface['ip']).toString(), style: const TextStyle(fontSize: 12), overflow: TextOverflow.ellipsis),
                              ),
                        ],
                        onChanged: (v) async {
                          if (v == null) return;
                          setState(() {
                            _lanProxyBindIp = v;
                            _lanProxyAllowLan = v != '127.0.0.1' && v != '::1';
                          });
                          if (_lanProxyEnabled) {
                            await _toggleLanProxy(true);
                          } else {
                            await _saveConfig();
                          }
                        },
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                const Text('代理出口模式：', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600)),
                const SizedBox(height: 4),
                Wrap(
                  spacing: 6,
                  runSpacing: 4,
                  children: [
                    for (final m in const [
                      ['auto', '智能跟随 VPN'],
                      ['tunnel', '强制隧道'],
                      ['direct', '仅分享直连'],
                    ])
                      ChoiceChip(
                        visualDensity: VisualDensity.compact,
                        label: Text(m[1], style: const TextStyle(fontSize: 11)),
                        selected: _lanProxyRouteMode == m[0],
                        onSelected: (_) async {
                          setState(() => _lanProxyRouteMode = m[0]);
                          if (_lanProxyEnabled) {
                            await _toggleLanProxy(true);
                          } else {
                            await _saveConfig();
                          }
                        },
                      ),
                    FilterChip(
                      visualDensity: VisualDensity.compact,
                      label: const Text('启动自启', style: TextStyle(fontSize: 11)),
                      selected: _lanProxyAutoStart,
                      onSelected: (v) async {
                        setState(() => _lanProxyAutoStart = v);
                        await _saveConfig();
                      },
                    ),
                    ActionChip(
                      visualDensity: VisualDensity.compact,
                      avatar: const Icon(Icons.refresh, size: 13),
                      label: const Text('刷新网卡 IP', style: TextStyle(fontSize: 11)),
                      onPressed: () async {
                        final nativeIps = await _engine.getLocalLanIps();
                        final goIfaces = await _engine.getLocalProxyInterfaces();
                        final seen = <String>{};
                        final merged = <Map<String, dynamic>>[];
                        for (final item in <Map<String, dynamic>>[
                          <String, dynamic>{'name': 'all', 'ip': '0.0.0.0', 'label': '全部 IPv4 接口 (0.0.0.0)'},
                          {'name': 'all6', 'ip': '::', 'label': '全部双栈 IPv4/IPv6 (::)'},
                          ...nativeIps.map((e) => <String, dynamic>{'name': e['name'] ?? 'lan', 'ip': e['ip'] ?? '', 'label': '${e['name'] ?? 'lan'} (${e['ip'] ?? ''})'}),
                          ...goIfaces,
                          {'name': 'lo', 'ip': '127.0.0.1', 'label': '仅本机 (127.0.0.1)'},
                        ]) {
                          final ip = (item['ip'] ?? '').toString();
                          if (ip.isEmpty || seen.contains(ip)) continue;
                          seen.add(ip);
                          merged.add(item);
                        }
                        if (mounted) {
                          setState(() {
                            _lanProxyIps = nativeIps.map((e) => e['ip'] ?? '').where((e) => e.isNotEmpty).toList();
                            _lanProxyIfaces = merged;
                          });
                        }
                      },
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
                  decoration: BoxDecoration(
                    color: Theme.of(context).colorScheme.surfaceContainerHighest.withOpacity(0.55),
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Text(modeDesc, style: const TextStyle(fontSize: 11)),
                ),
                const SizedBox(height: 6),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
                  decoration: BoxDecoration(
                    color: Colors.amber.withOpacity(0.14),
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: Colors.amber.withOpacity(0.45)),
                  ),
                  child: const Text(
                    '⚠️ 浏览器无法上网但 curl 能通？请检查电脑「本地网络」权限（macOS：系统设置 → 隐私与安全性 → 本地网络 → 勾选 Chrome/Safari/Edge），且代理主机栏只填纯 IP 不带 http://。',
                    style: TextStyle(fontSize: 11),
                  ),
                ),
                if (primaryIp.isEmpty) ...[
                  const SizedBox(height: 8),
                  const Text('未检测到局域网 Wi-Fi/热点 IP，请先连接 Wi-Fi 或开启手机热点后点击「刷新网卡 IP」。', style: TextStyle(fontSize: 11, color: Colors.orange)),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 8),
        Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
            child: ExpansionTile(
              tilePadding: EdgeInsets.zero,
              initiallyExpanded: !_lanProxyEnabled,
              leading: const Icon(Icons.help_outline, size: 19),
              title: const Text('使用指引与 3 种代理模式说明', style: TextStyle(fontSize: 13, fontWeight: FontWeight.bold)),
              subtitle: const Text('iOS / macOS / Windows / Switch / 共享其他 VPN', style: TextStyle(fontSize: 11)),
              children: const [
                Padding(
                  padding: EdgeInsets.only(bottom: 10),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('【3 种代理出口模式】', style: TextStyle(fontSize: 11, fontWeight: FontWeight.bold)),
                      SizedBox(height: 3),
                      Text('• 智能跟随 VPN：本 App 已连 VPN 就走隧道；没连本 App VPN 时走系统默认网络（可用来共享手机上的另一个 VPN）。', style: TextStyle(fontSize: 11)),
                      Text('• 强制隧道：只走本 App 自己的 VPN 隧道，断线直接拒绝，绝不泄露直连。', style: TextStyle(fontSize: 11)),
                      Text('• 仅分享直连：绕过本 App VPN，直接分享手机当前的 Wi-Fi / 4G / 5G 原始网络。', style: TextStyle(fontSize: 11)),
                      SizedBox(height: 8),
                      Text('【多设备接入方式】', style: TextStyle(fontSize: 11, fontWeight: FontWeight.bold)),
                      SizedBox(height: 3),
                      Text('• iOS / macOS：Wi-Fi → 配置代理 → 自动，填入 PAC URL（或手动填 IP + 端口）。', style: TextStyle(fontSize: 11)),
                      Text('• Windows：系统代理 → 使用设置脚本填入 PAC URL，或手动填 HTTP 代理。', style: TextStyle(fontSize: 11)),
                      Text('• Switch / PS5 / Xbox：网络设置 → 代理服务器 → 使用，填入手机 IP 与端口。', style: TextStyle(fontSize: 11)),
                      Text('• 共享手机上其他 VPN：关闭本 App VPN，开启另一个 VPN（需允许局域网且不排除本 App），再开启此反代并选「智能跟随 VPN」。', style: TextStyle(fontSize: 11)),
                      SizedBox(height: 8),
                      Text('【全局接管（含浏览器与 SSH）】', style: TextStyle(fontSize: 11, fontWeight: FontWeight.bold)),
                      SizedBox(height: 3),
                      Text('• 系统代理只管部分 App，SSH/终端默认不走。如需整机全局走此代理，可在电脑上也安装本 App → 配置页「上游代理」填入 socks5://手机IP:端口 → 状态页切到「上游代理」连接即可。', style: TextStyle(fontSize: 11)),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 8),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('实时流量与一键接入', style: TextStyle(fontSize: 13, fontWeight: FontWeight.bold)),
                const SizedBox(height: 6),
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Text('↓ ${_fmtBytesRate((_lanProxyStats['rx_bps'] ?? 0) as num)}  (峰 ${_fmtBytesRate((_lanProxyStats['peak_rx_bps'] ?? 0) as num)})', style: const TextStyle(fontSize: 11, color: Colors.green)),
                    Text('↑ ${_fmtBytesRate((_lanProxyStats['tx_bps'] ?? 0) as num)}  (峰 ${_fmtBytesRate((_lanProxyStats['peak_tx_bps'] ?? 0) as num)})', style: const TextStyle(fontSize: 11, color: Colors.orange)),
                  ],
                ),
                const SizedBox(height: 4),
                SizedBox(
                  height: 48,
                  width: double.infinity,
                  child: CustomPaint(painter: _LanProxySparklinePainter(_lanProxyRxHist, _lanProxyTxHist)),
                ),
                const SizedBox(height: 4),
                Text(
                  '总计 ↓ ${_fmtBytesTotal((_lanProxyStats['rx_bytes'] ?? 0) as num)} / ↑ ${_fmtBytesTotal((_lanProxyStats['tx_bytes'] ?? 0) as num)}  ·  UDP 包 ${_lanProxyStats['udp_packets'] ?? 0}  ·  阻断 ${_lanProxyStats['blocked_conns'] ?? 0}  ·  规则 ${_lanProxyStats['rules_count'] ?? 0}',
                  style: const TextStyle(fontSize: 10, color: Colors.grey),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    for (final ip in (_lanProxyIps.isEmpty ? const <String>[] : _lanProxyIps)) ...[
                      ActionChip(
                        visualDensity: VisualDensity.compact,
                        avatar: const Icon(Icons.copy, size: 13),
                        label: Text('http://$ip:$portText', style: const TextStyle(fontSize: 11)),
                        onPressed: () {
                          final addr = 'http://$ip:$portText';
                          Clipboard.setData(ClipboardData(text: addr));
                          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('已复制 $addr')));
                        },
                      ),
                      ActionChip(
                        visualDensity: VisualDensity.compact,
                        avatar: const Icon(Icons.copy, size: 13),
                        label: Text('socks5://$ip:$portText', style: const TextStyle(fontSize: 11)),
                        onPressed: () {
                          final addr = 'socks5://$ip:$portText';
                          Clipboard.setData(ClipboardData(text: addr));
                          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('已复制 $addr')));
                        },
                      ),
                      ActionChip(
                        visualDensity: VisualDensity.compact,
                        avatar: const Icon(Icons.auto_fix_high, size: 13),
                        label: const Text('PAC URL', style: TextStyle(fontSize: 11)),
                        onPressed: () {
                          final pac = 'http://$ip:$portText/proxy.pac';
                          Clipboard.setData(ClipboardData(text: pac));
                          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('已复制 PAC: $pac')));
                        },
                      ),
                      ActionChip(
                        visualDensity: VisualDensity.compact,
                        avatar: const Icon(Icons.terminal, size: 13),
                        label: const Text('Shell', style: TextStyle(fontSize: 11)),
                        onPressed: () {
                          final cmd = 'export http_proxy=http://$ip:$portText https_proxy=http://$ip:$portText all_proxy=socks5://$ip:$portText';
                          Clipboard.setData(ClipboardData(text: cmd));
                          ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('已复制 Shell 代理命令')));
                        },
                      ),
                    ],
                    if (_lanProxyEnableMdns)
                      ActionChip(
                        visualDensity: VisualDensity.compact,
                        avatar: const Icon(Icons.dns, size: 13),
                        label: Text('$mdnsHost.local:$portText', style: const TextStyle(fontSize: 11)),
                        onPressed: () {
                          final addr = '$mdnsHost.local:$portText';
                          Clipboard.setData(ClipboardData(text: addr));
                          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('已复制 mDNS: $addr')));
                        },
                      ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 8),
        Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
            child: ExpansionTile(
              tilePadding: EdgeInsets.zero,
              title: const Text('高级设置（鉴权 / IP白名单 / mDNS / 路由规则）', style: TextStyle(fontSize: 13, fontWeight: FontWeight.bold)),
              subtitle: Text(
                '${hasAuth ? "已开鉴权" : "未开鉴权"} · mDNS ${_lanProxyEnableMdns ? "开" : "关"} · 白名单 $cidrCount 项 · 规则 $ruleCount 条',
                style: const TextStyle(fontSize: 11),
              ),
              children: [
                const SizedBox(height: 6),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _lanProxyUserCtrl,
                        decoration: const InputDecoration(labelText: '用户名（Basic / RFC1929）', isDense: true),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: TextField(
                        controller: _lanProxyPassCtrl,
                        obscureText: true,
                        decoration: const InputDecoration(labelText: '密码（可选）', isDense: true),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _lanProxyCidrsCtrl,
                  decoration: const InputDecoration(
                    labelText: '客户端 IP/CIDR 白名单（留空不限，如 192.168.1.0/24）',
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _lanProxyMdnsCtrl,
                        decoration: const InputDecoration(labelText: 'mDNS 主机名（不含 .local）', isDense: true),
                      ),
                    ),
                    const SizedBox(width: 6),
                    FilterChip(
                      visualDensity: VisualDensity.compact,
                      label: const Text('mDNS', style: TextStyle(fontSize: 11)),
                      selected: _lanProxyEnableMdns,
                      onSelected: (v) => setState(() => _lanProxyEnableMdns = v),
                    ),
                    const SizedBox(width: 4),
                    FilterChip(
                      visualDensity: VisualDensity.compact,
                      label: const Text('禁访内网', style: TextStyle(fontSize: 11)),
                      selected: _lanProxyBlockLocal,
                      onSelected: (v) => setState(() => _lanProxyBlockLocal = v),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _lanProxyRulesCtrl,
                  maxLines: 4,
                  style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
                  decoration: const InputDecoration(
                    labelText: '自定义路由规则（每行：模式 动作 [目标]）',
                    hintText: '*.local DIRECT\nads.example.com BLOCK\napi.test:80 REDIRECT 127.0.0.1:8080',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    FilledButton.tonalIcon(
                      onPressed: () async {
                        await _saveConfig();
                        if (_lanProxyEnabled) {
                          final err = await _engine.updateLocalProxyRules(_parseLanProxyRules(_lanProxyRulesCtrl.text));
                          if (mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(SnackBar(
                              content: Text(err.isEmpty ? '路由规则已热更新' : '热更新失败: $err'),
                            ));
                          }
                        }
                      },
                      icon: const Icon(Icons.bolt, size: 15),
                      label: const Text('热更新规则', style: TextStyle(fontSize: 12)),
                    ),
                    const SizedBox(width: 8),
                    FilledButton.icon(
                      onPressed: () async {
                        await _saveConfig();
                        if (_lanProxyEnabled) await _toggleLanProxy(true);
                      },
                      icon: const Icon(Icons.save, size: 15),
                      label: const Text('保存并应用', style: TextStyle(fontSize: 12)),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
              ],
            ),
          ),
        ),
        const SizedBox(height: 8),
        Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
            child: ExpansionTile(
              tilePadding: EdgeInsets.zero,
              title: Text('实时连接与诊断（活跃 ${_lanProxyConns.length} / 历史 ${_lanProxyHistory.length}）', style: const TextStyle(fontSize: 13, fontWeight: FontWeight.bold)),
              subtitle: const Text('排查失败原因、查看活跃连接、导出 JSON（平时无需展开）', style: TextStyle(fontSize: 11)),
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.end,
                  children: [
                    IconButton(
                      tooltip: '刷新',
                      icon: const Icon(Icons.sync, size: 18),
                      onPressed: _refreshLanProxyTelemetry,
                    ),
                    TextButton.icon(
                      onPressed: () async {
                        final raw = await _engine.getLocalProxyHistoryRaw();
                        await Clipboard.setData(ClipboardData(text: raw));
                        if (mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('已导出诊断历史 JSON 到剪贴板')));
                        }
                      },
                      icon: const Icon(Icons.download, size: 14),
                      label: const Text('导出 JSON', style: TextStyle(fontSize: 11)),
                    ),
                  ],
                ),
                if (_lanProxyConns.isEmpty)
                  const Text('当前无活跃连接', style: TextStyle(fontSize: 11, color: Colors.grey))
                else
                  for (final c in _lanProxyConns.take(20))
                    Padding(
                      padding: const EdgeInsets.symmetric(vertical: 2),
                      child: Text(
                        '● [${c['proto']}/${c['route']}] ${c['client_ip']} → ${c['target']}  ↓${_fmtBytesTotal((c['rx_bytes'] ?? 0) as num)} ↑${_fmtBytesTotal((c['tx_bytes'] ?? 0) as num)}',
                        style: const TextStyle(fontSize: 10, fontFamily: 'monospace'),
                      ),
                    ),
                if (_lanProxyHistory.isNotEmpty) ...[
                  const SizedBox(height: 8),
                  const Text('最近记录：', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600)),
                  for (final h in _lanProxyHistory.take(20))
                    Padding(
                      padding: const EdgeInsets.symmetric(vertical: 1),
                      child: Text(
                        '[${h['status']}] ${h['proto']} ${h['client_ip']} → ${h['target']} (${h['route']}, ${h['latency_ms'] ?? 0}ms)',
                        style: TextStyle(
                          fontSize: 10,
                          fontFamily: 'monospace',
                          color: h['status'] == 'ok' ? Colors.grey[700] : Colors.redAccent,
                        ),
                      ),
                    ),
                ],
              ],
            ),
          ),
        ),

      ],
    );
  }

  Widget _buildDebugPage() {
    final appLines = _appLogs.map((l) => '[app] $l').toList();
    final coreLines = _coreLogs.split('\n').where((l) => l.trim().isNotEmpty).toList();
    final allLines = <String>[...appLines, ...coreLines];

    bool matchService(String line) {
      final low = line.toLowerCase();
      switch (_debugFilter) {
        case 'app':
          return low.startsWith('[app]');
        case 'wg':
          return low.contains('[wg]') || low.contains('wireguard');
        case 'wss':
          return low.contains('[wss]') || low.contains('[probe]') || low.contains('h2');
        case 'pure':
          return low.contains('[pure]');
        case 'route':
          return low.contains('[route]') || low.contains('[auto-route]') || low.contains('[dns]') || low.contains('directstack');
        case 'err':
          return low.contains('[tunnel-err]') || low.contains('失败');
        case 'test':
          return low.contains('[test]') || low.contains('测速');
        default:
          return true;
      }
    }

    final q = _debugSearchCtrl.text.trim().toLowerCase();
    final filtered = allLines.where((line) {
      if (!matchService(line)) return false;
      if (q.isNotEmpty && !line.toLowerCase().contains(q)) return false;
      return true;
    }).toList();
    final displayText = filtered.isEmpty ? '（当前筛选条件下暂无日志）' : filtered.join('\n');

    const filters = [
      ('all', '全部'),
      ('app', 'App'),
      ('wg', 'WG'),
      ('wss', 'WSS/H2'),
      ('pure', 'Pure'),
      ('route', '路由/DNS'),
      ('err', '失败原因'),
      ('test', '测速'),
    ];

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 8, 12, 0),
          child: Align(
            alignment: Alignment.centerLeft,
            child: Text(
              '仅供排查连接问题或反馈 Bug 使用，平时无需关注；开启「记录转发失败」可捕获详细错误。',
              style: TextStyle(fontSize: 11, color: Theme.of(context).textTheme.bodySmall?.color),
            ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 6, 12, 4),
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Row(
              children: filters.map((item) {
                final selected = _debugFilter == item.$1;
                return Padding(
                  padding: const EdgeInsets.only(right: 6),
                  child: ChoiceChip(
                    label: Text(item.$2, style: const TextStyle(fontSize: 12)),
                    selected: selected,
                    onSelected: (_) => setState(() => _debugFilter = item.$1),
                  ),
                );
              }).followedBy([
                Padding(
                  padding: const EdgeInsets.only(right: 6),
                  child: FilterChip(
                    label: const Text('记录转发失败', style: TextStyle(fontSize: 12)),
                    selected: _logTunnelFailures,
                    onSelected: (v) async {
                      setState(() => _logTunnelFailures = v);
                      await _engine.setTuningConfig(_currentTuningMap());
                      await _saveConfig();
                    },
                  ),
                ),
              ]).toList(),
            ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
          child: Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _debugSearchCtrl,
                  onChanged: (_) => setState(() {}),
                  decoration: InputDecoration(
                    isDense: true,
                    prefixIcon: const Icon(Icons.search, size: 18),
                    hintText: '搜索日志 (${filtered.length}/${allLines.length} 行)...',
                    suffixIcon: q.isNotEmpty
                        ? IconButton(
                            icon: const Icon(Icons.clear, size: 16),
                            onPressed: () => setState(() => _debugSearchCtrl.clear()),
                          )
                        : null,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              OutlinedButton.icon(
                onPressed: () {
                  Clipboard.setData(ClipboardData(text: displayText));
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(content: Text('已复制 ${filtered.length} 条日志')),
                  );
                },
                icon: const Icon(Icons.copy, size: 16),
                label: const Text('复制'),
              ),
              const SizedBox(width: 6),
              IconButton(
                tooltip: '清空日志',
                onPressed: () async {
                  await _engine.clearCoreLogs();
                  setState(() {
                    _appLogs.clear();
                    _coreLogs = '';
                  });
                },
                icon: const Icon(Icons.delete_outline),
              ),
            ],
          ),
        ),
        const Divider(height: 1),
        Expanded(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(12),
            child: SelectableText(
              displayText,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final isWide = constraints.maxWidth >= 760;
        final pages = Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 920),
            child: IndexedStack(
              index: _tabIndex,
              children: [_buildStatusPage(), _buildRoutesPage(), _buildConfigPage(), _buildProxyPage(), _buildDebugPage()],
            ),
          ),
        );
        return Scaffold(
          appBar: AppBar(title: const Text('Multi-Channel VPN')),
          body: isWide
              ? Row(
                  children: [
                    NavigationRail(
                      selectedIndex: _tabIndex,
                      onDestinationSelected: (i) {
                        FocusManager.instance.primaryFocus?.unfocus();
                        setState(() => _tabIndex = i);
                      },
                      labelType: NavigationRailLabelType.all,
                      destinations: const [
                        NavigationRailDestination(icon: Icon(Icons.dashboard), label: Text('状态')),
                        NavigationRailDestination(icon: Icon(Icons.alt_route), label: Text('路由')),
                        NavigationRailDestination(icon: Icon(Icons.settings), label: Text('配置')),
                        NavigationRailDestination(icon: Icon(Icons.router), label: Text('反代')),
                        NavigationRailDestination(icon: Icon(Icons.bug_report), label: Text('Debug')),
                      ],
                    ),
                    const VerticalDivider(width: 1),
                    Expanded(child: pages),
                  ],
                )
              : pages,
          bottomNavigationBar: isWide
              ? null
              : NavigationBar(
                  selectedIndex: _tabIndex,
                  onDestinationSelected: (i) {
                        FocusManager.instance.primaryFocus?.unfocus();
                        setState(() => _tabIndex = i);
                      },
                  destinations: const [
                    NavigationDestination(icon: Icon(Icons.dashboard), label: '状态'),
                    NavigationDestination(icon: Icon(Icons.alt_route), label: '路由'),
                    NavigationDestination(icon: Icon(Icons.settings), label: '配置'),
                    NavigationDestination(icon: Icon(Icons.router), label: '反代'),
                    NavigationDestination(icon: Icon(Icons.bug_report), label: 'Debug'),
                  ],
                ),
        );
      },
    );
  }
}

class _TrafficChartPainter extends CustomPainter {
  final List<double> rxData;
  final List<double> txData;
  final Color gridColor;
  final Color labelColor;
  final String Function(double) peakFormatter;

  _TrafficChartPainter({
    required this.rxData,
    required this.txData,
    required this.gridColor,
    required this.labelColor,
    required this.peakFormatter,
  });

  @override
  void paint(Canvas canvas, Size size) {
    double maxVal = 1024;
    for (final v in rxData) {
      if (v > maxVal) maxVal = v;
    }
    for (final v in txData) {
      if (v > maxVal) maxVal = v;
    }
    maxVal *= 1.15;

    final gridPaint = Paint()
      ..color = gridColor.withOpacity(0.45)
      ..strokeWidth = 0.8;

    for (var i = 0; i <= 2; i++) {
      final y = size.height * (i / 2);
      canvas.drawLine(Offset(0, y), Offset(size.width, y), gridPaint);
    }

    void drawSeries(List<double> pts, Color color) {
      if (pts.length < 2) return;
      final linePath = Path();
      final fillPath = Path();
      final stepX = size.width / (pts.length - 1);
      for (var i = 0; i < pts.length; i++) {
        final x = i * stepX;
        final ratio = (pts[i] / maxVal).clamp(0.0, 1.0);
        final y = size.height - ratio * size.height;
        if (i == 0) {
          linePath.moveTo(x, y);
          fillPath.moveTo(x, size.height);
          fillPath.lineTo(x, y);
        } else {
          linePath.lineTo(x, y);
          fillPath.lineTo(x, y);
        }
      }
      fillPath.lineTo(size.width, size.height);
      fillPath.close();

      canvas.drawPath(
        fillPath,
        Paint()
          ..color = color.withOpacity(0.14)
          ..style = PaintingStyle.fill,
      );
      canvas.drawPath(
        linePath,
        Paint()
          ..color = color
          ..strokeWidth = 2.0
          ..style = PaintingStyle.stroke
          ..strokeJoin = StrokeJoin.round,
      );
    }

    drawSeries(txData, Colors.blue);
    drawSeries(rxData, Colors.green);

    final tp = TextPainter(
      text: TextSpan(
        text: '峰值刻度: ${peakFormatter(maxVal)}',
        style: TextStyle(color: labelColor.withOpacity(0.75), fontSize: 10),
      ),
      textDirection: TextDirection.ltr,
    )..layout();
    tp.paint(canvas, const Offset(4, 2));
  }

  @override
  bool shouldRepaint(covariant _TrafficChartPainter oldDelegate) => true;
}


class _LanProxySparklinePainter extends CustomPainter {
  final List<double> rx;
  final List<double> tx;
  _LanProxySparklinePainter(this.rx, this.tx);

  @override
  void paint(Canvas canvas, Size size) {
    final bg = Paint()..color = const Color(0x14000000);
    canvas.drawRRect(RRect.fromRectAndRadius(Offset.zero & size, const Radius.circular(4)), bg);
    double maxVal = 1024;
    for (final v in rx) {
      if (v > maxVal) maxVal = v;
    }
    for (final v in tx) {
      if (v > maxVal) maxVal = v;
    }
    void drawSeries(List<double> data, Color color) {
      if (data.length < 2) return;
      final path = Path();
      final dx = size.width / (data.length - 1);
      for (int i = 0; i < data.length; i++) {
        final x = i * dx;
        final y = size.height - (data[i] / maxVal).clamp(0.0, 1.0) * (size.height - 4) - 2;
        if (i == 0) {
          path.moveTo(x, y);
        } else {
          path.lineTo(x, y);
        }
      }
      final paint = Paint()
        ..color = color
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.6;
      canvas.drawPath(path, paint);
    }
    drawSeries(rx, Colors.green);
    drawSeries(tx, Colors.orange);
  }

  @override
  bool shouldRepaint(covariant _LanProxySparklinePainter old) => true;
}
