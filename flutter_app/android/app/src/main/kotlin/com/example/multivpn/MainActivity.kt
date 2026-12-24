package com.example.multivpn

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.core.app.ActivityCompat
import androidx.core.content.FileProvider
import java.io.File
import java.net.Inet4Address
import org.json.JSONArray
import org.json.JSONObject
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import mobile.Mobile

class MainActivity : FlutterActivity() {
    private val REQ_VPN = 1001
    private val REQ_LOC = 1002
    private var pendingArgs: Map<String, Any>? = null
    private var pendingFromWidget = false
    private var eventSink: EventChannel.EventSink? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        NetworkAutoMonitor.syncWithConfig(applicationContext)
        handleWidgetLaunchIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleWidgetLaunchIntent(intent)
    }

    private fun handleWidgetLaunchIntent(intent: Intent?) {
        if (intent?.getBooleanExtra("extra_auto_connect", false) == true && VpnConfigStore.hasLastConnect(this)) {
            pendingFromWidget = true
            val prep = VpnService.prepare(this)
            if (prep != null) {
                startActivityForResult(prep, REQ_VPN)
            } else {
                VpnConfigStore.buildStartIntent(this)?.let {
                    VpnConfigStore.startServiceCompat(this, it)
                }
                pendingFromWidget = false
            }
        }
    }

    private fun enrichNetworkInfoWithAndroidRoutes(rawJson: String): String {
        return try {
            val obj = JSONObject(rawJson)
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return rawJson
            val routesArr = obj.optJSONArray("routes") ?: JSONArray()
            val seen = HashSet<String>()
            for (i in 0 until routesArr.length()) {
                seen.add(routesArr.optString(i))
            }
            val dnsArr = JSONArray()
            val dnsSeen = HashSet<String>()
            var gwV4 = obj.optString("default_gateway_v4", "")

            val networks = ArrayList<android.net.Network>()
            cm.activeNetwork?.let { networks.add(it) }
            for (n in cm.allNetworks) {
                if (!networks.contains(n)) networks.add(n)
            }
            for (net in networks) {
                val lp = cm.getLinkProperties(net) ?: continue
                val ifName = lp.interfaceName ?: "-"
                for (r in lp.routes) {
                    val dst = r.destination?.toString() ?: continue
                    val gw = r.gateway?.hostAddress ?: "direct"
                    val rIface = r.getInterface() ?: ifName
                    val entry = "$dst -> $gw ($rIface)"
                    if (seen.add(entry) && routesArr.length() < 32) {
                        routesArr.put(entry)
                    }
                    if (gwV4.isEmpty() && r.isDefaultRoute && r.gateway is Inet4Address) {
                        gwV4 = "$gw ($rIface)"
                    }
                }
                for (d in lp.dnsServers) {
                    val host = d.hostAddress ?: continue
                    if (dnsSeen.add(host)) dnsArr.put(host)
                }
            }
            obj.put("routes", routesArr)
            if (gwV4.isNotEmpty()) obj.put("default_gateway_v4", gwV4)
            if (dnsArr.length() > 0) obj.put("dns_servers", dnsArr)
            obj.toString()
        } catch (_: Exception) {
            rawJson
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        EventChannel(flutterEngine.dartExecutor.binaryMessenger, "multivpn/events")
            .setStreamHandler(object : EventChannel.StreamHandler {
                override fun onListen(args: Any?, sink: EventChannel.EventSink?) {
                    eventSink = sink
                    sink?.success(mapOf("state" to MultiChannelVpnService.currentState, "detail" to MultiChannelVpnService.currentDetail))
                }
                override fun onCancel(args: Any?) { eventSink = null }
            })

        MultiChannelVpnService.onStateCallback = { state, detail ->
            runOnUiThread { eventSink?.success(mapOf("state" to state, "detail" to detail)) }
        }

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "multivpn/methods")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "start" -> {
                        val args = call.arguments as? Map<String, Any>
                        pendingArgs = args
                        if (args != null) {
                            val pkgs = (args["pkg_whitelist"] as? List<*>)?.mapNotNull { it?.toString() } ?: emptyList()
                            VpnConfigStore.saveLastConnect(
                                this,
                                args["node_json"] as? String ?: "{}",
                                args["whitelist_json"] as? String ?: "{}",
                                args["client_ip"] as? String ?: "10.172.96.2",
                                (args["force_mode"] as? Int) ?: 0,
                                pkgs
                            )
                            VpnWidgetProvider.updateAllWidgets(this)
                        }
                        val intent = VpnService.prepare(this)
                        if (intent != null) startActivityForResult(intent, REQ_VPN) else launchVpnService()
                        result.success(true)
                    }
                    "stop" -> {
                        startService(Intent(this, MultiChannelVpnService::class.java).apply {
                            action = MultiChannelVpnService.ACTION_STOP
                        })
                        result.success(true)
                    }
                    "setAutoNetworkConfig" -> {
                        val args = call.arguments as? Map<String, Any> ?: emptyMap()
                        val enabled = args["enabled"] as? Boolean ?: false
                        val onCellular = args["on_cellular"] as? Boolean ?: false
                        val wifiPolicy = args["wifi_policy"] as? String ?: "whitelist_bypass"
                        val trustedSsids = args["trusted_ssids"] as? String ?: ""
                        VpnConfigStore.saveAutoConfig(this, enabled, onCellular, wifiPolicy, trustedSsids)
                        NetworkAutoMonitor.syncWithConfig(applicationContext)
                        result.success(true)
                    }
                    "getAutoNetworkConfig" -> {
                        result.success(mapOf(
                            "enabled" to VpnConfigStore.isAutoEnabled(this),
                            "on_cellular" to VpnConfigStore.isAutoOnCellular(this),
                            "wifi_policy" to VpnConfigStore.getAutoWifiPolicy(this),
                            "trusted_ssids" to VpnConfigStore.getTrustedSsidsRaw(this),
                            "has_location_perm" to NetworkAutoMonitor.hasLocationPermission(this)
                        ))
                    }
                    "getCurrentWifiSsid" -> {
                        val hasPerm = NetworkAutoMonitor.hasLocationPermission(this)
                        val ssid = NetworkAutoMonitor.getCurrentWifiSsid(this) ?: ""
                        result.success(mapOf(
                            "has_perm" to hasPerm,
                            "ssid" to ssid
                        ))
                    }
                    "requestLocationPermission" -> {
                        val perms = mutableListOf(Manifest.permission.ACCESS_FINE_LOCATION)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            perms.add(Manifest.permission.NEARBY_WIFI_DEVICES)
                        }
                        ActivityCompat.requestPermissions(this, perms.toTypedArray(), REQ_LOC)
                        result.success(true)
                    }
                    "testNode" -> {
                        val nodeJson = call.arguments as? String ?: "{}"
                        Thread {
                            val res = Mobile.testNode(nodeJson)
                            runOnUiThread { result.success(res) }
                        }.start()
                    }
                    "startLocalProxy" -> {
                        val args = call.arguments as? Map<*, *>
                        val port = (args?.get("port") as? Number)?.toInt() ?: 10809
                        val allowLan = (args?.get("allow_lan") as? Boolean) ?: true
                        val err = Mobile.startLocalProxy(port, allowLan)
                        if (err.isEmpty()) {
                            ProxyForegroundService.start(this, "运行中：端口 $port")
                        }
                        result.success(err)
                    }
                    "stopLocalProxy" -> {
                        Mobile.stopLocalProxy()
                        ProxyForegroundService.stop(this)
                        result.success(true)
                    }
                    "startLocalProxyWithConfig" -> {
                        val cfgJson = call.arguments as? String ?: "{}"
                        val err = Mobile.startLocalProxyWithConfig(cfgJson)
                        if (err.isEmpty()) {
                            ProxyForegroundService.start(this, "运行中（锁屏/后台保活已开启）")
                        }
                        result.success(err)
                    }
                    "getLocalProxyStatus" -> {
                        result.success(Mobile.getLocalProxyStatusJSON())
                    }
                    "getLocalLanIPs" -> {
                        val list = mutableListOf<String>()
                        try {
                            val en = java.net.NetworkInterface.getNetworkInterfaces()
                            while (en != null && en.hasMoreElements()) {
                                val iface = en.nextElement()
                                val name = iface.name.lowercase()
                                if (!iface.isUp || iface.isLoopback || name.startsWith("tun") || name.startsWith("ppp") || name.startsWith("rmnet")) continue
                                val addrs = iface.inetAddresses
                                while (addrs.hasMoreElements()) {
                                    val addr = addrs.nextElement()
                                    if (addr is java.net.Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                                        val ip = addr.hostAddress ?: continue
                                        if (name.startsWith("wlan") || name.startsWith("ap") || name.startsWith("swlan") || name.startsWith("eth") || name.startsWith("rndis")) {
                                            list.add(0, "$name:$ip")
                                        } else {
                                            list.add("$name:$ip")
                                        }
                                    }
                                }
                            }
                        } catch (_: Exception) {}
                        result.success(list)
                    }
                    "getLocalProxyInterfaces" -> {
                        result.success(Mobile.getLocalProxyInterfacesJSON())
                    }
                    "getLocalProxyConns" -> {
                        result.success(Mobile.getLocalProxyConnsJSON())
                    }
                    "getLocalProxyHistory" -> {
                        result.success(Mobile.getLocalProxyHistoryJSON())
                    }
                    "updateLocalProxyRules" -> {
                        val rulesJson = call.arguments as? String ?: "[]"
                        result.success(Mobile.updateLocalProxyRules(rulesJson))
                    }
                    "checkNetworkQuality" -> {
                        val nodeJson = call.arguments as? String ?: "{}"
                        Thread {
                            val res = Mobile.checkNetworkQuality(nodeJson)
                            runOnUiThread { result.success(res) }
                        }.start()
                    }
                    "getStats" -> result.success(Mobile.getStatsJSON())
                    "getLogs" -> result.success(Mobile.getLogs())
                    "clearLogs" -> {
                        Mobile.clearLogs()
                        result.success(true)
                    }
                    "getNetworkInfo" -> {
                        Thread {
                            val info = enrichNetworkInfoWithAndroidRoutes(Mobile.getDeviceNetworkInfoJSON())
                            runOnUiThread { result.success(info) }
                        }.start()
                    }
                    "rankNodes" -> {
                        val nodesJson = call.arguments as? String ?: "[]"
                        result.success(Mobile.rankNodesJSON(nodesJson))
                    }
                    "setTuningConfig" -> {
                        val cfgJson = call.arguments as? String ?: "{}"
                        val err = Mobile.setTuningConfig(cfgJson)
                        result.success(err ?: "")
                    }
                    "getAutoRouteStatus" -> result.success(Mobile.getAutoRouteStatusJSON())
                    "resetAutoRoutes" -> {
                        Mobile.resetAutoRoutes()
                        result.success(true)
                    }
                    "resetPenalties" -> {
                        Mobile.resetPenalties()
                        result.success(true)
                    }
                    "encryptShareConfig" -> {
                        val args = call.arguments as? Map<String, Any> ?: emptyMap()
                        val apiUrl = args["api_url"] as? String ?: ""
                        val token = args["token"] as? String ?: ""
                        val ttlSec = (args["ttl_seconds"] as? Number)?.toLong() ?: 0L
                        result.success(Mobile.encryptShareConfig(apiUrl, token, ttlSec))
                    }
                    "decryptShareConfig" -> {
                        val cipher = call.arguments as? String ?: ""
                        result.success(Mobile.decryptShareConfig(cipher))
                    }
                    "getAppVersion" -> {
                        try {
                            val pInfo = packageManager.getPackageInfo(packageName, 0)
                            val verName = pInfo.versionName ?: "1.0.0"
                            val verCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pInfo.longVersionCode else @Suppress("DEPRECATION") pInfo.versionCode.toLong()
                            result.success(mapOf("version" to verName, "build" to verCode))
                        } catch (e: Exception) {
                            result.success(mapOf("version" to "1.0.0", "build" to 1))
                        }
                    }
                    "installApk" -> {
                        val path = call.arguments as? String
                        if (path.isNullOrEmpty()) {
                            result.error("ARG_ERR", "APK 路径为空", null)
                            return@setMethodCallHandler
                        }
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
                            val permIntent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName"))
                            startActivity(permIntent)
                            result.error("NEED_PERM", "请先开启“允许安装未知应用”权限后重试", null)
                            return@setMethodCallHandler
                        }
                        val srcFile = File(path)
                        val file = if (srcFile.canonicalPath.startsWith(cacheDir.canonicalPath)) {
                            srcFile
                        } else {
                            File(cacheDir, "multivpn_update.apk").also { dst ->
                                srcFile.copyTo(dst, overwrite = true)
                                srcFile.delete()
                            }
                        }
                        val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
                        val installIntent = Intent(Intent.ACTION_VIEW).apply {
                            setDataAndType(uri, "application/vnd.android.package-archive")
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        startActivity(installIntent)
                        result.success(true)
                    }
                    else -> result.notImplemented()
                }
            }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN && resultCode == Activity.RESULT_OK) {
            if (pendingFromWidget) {
                pendingFromWidget = false
                VpnConfigStore.buildStartIntent(this)?.let {
                    VpnConfigStore.startServiceCompat(this, it)
                }
            } else {
                launchVpnService()
            }
        }
    }

    private fun launchVpnService() {
        val args = pendingArgs ?: return
        val intent = Intent(this, MultiChannelVpnService::class.java).apply {
            action = MultiChannelVpnService.ACTION_START
            putExtra("node_json", args["node_json"] as? String)
            putExtra("whitelist_json", args["whitelist_json"] as? String)
            putExtra("client_ip", args["client_ip"] as? String ?: "10.172.96.2")
            putExtra("force_mode", (args["force_mode"] as? Int) ?: 0)
            putExtra("mtu", (args["mtu"] as? Number)?.toInt() ?: 1380)
            val pkgs = (args["pkg_whitelist"] as? List<*>)?.mapNotNull { it?.toString() } ?: emptyList()
            putStringArrayListExtra("pkg_whitelist", ArrayList(pkgs))
        }
        VpnConfigStore.startServiceCompat(this, intent)
    }
}
