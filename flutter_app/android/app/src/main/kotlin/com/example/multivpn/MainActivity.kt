package com.example.multivpn

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import java.io.File
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import mobile.Mobile

class MainActivity : FlutterActivity() {
    private val REQ_VPN = 1001
    private var pendingArgs: Map<String, Any>? = null
    private var eventSink: EventChannel.EventSink? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        EventChannel(flutterEngine.dartExecutor.binaryMessenger, "multivpn/events")
            .setStreamHandler(object : EventChannel.StreamHandler {
                override fun onListen(args: Any?, sink: EventChannel.EventSink?) { eventSink = sink }
                override fun onCancel(args: Any?) { eventSink = null }
            })

        MultiChannelVpnService.onStateCallback = { state, detail ->
            runOnUiThread { eventSink?.success(mapOf("state" to state, "detail" to detail)) }
        }

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "multivpn/methods")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "start" -> {
                        pendingArgs = call.arguments as? Map<String, Any>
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
                    "testNode" -> {
                        val nodeJson = call.arguments as? String ?: "{}"
                        Thread {
                            val res = Mobile.testNode(nodeJson)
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
                            val info = Mobile.getDeviceNetworkInfoJSON()
                            runOnUiThread { result.success(info) }
                        }.start()
                    }
                    "rankNodes" -> {
                        val nodesJson = call.arguments as? String ?: "[]"
                        result.success(Mobile.rankNodesJSON(nodesJson))
                    }
                    "resetPenalties" -> {
                        Mobile.resetPenalties()
                        result.success(true)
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
                        val file = File(path)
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
        if (requestCode == REQ_VPN && resultCode == Activity.RESULT_OK) launchVpnService()
    }

    private fun launchVpnService() {
        val args = pendingArgs ?: return
        val intent = Intent(this, MultiChannelVpnService::class.java).apply {
            action = MultiChannelVpnService.ACTION_START
            putExtra("node_json", args["node_json"] as? String)
            putExtra("whitelist_json", args["whitelist_json"] as? String)
            putExtra("client_ip", args["client_ip"] as? String ?: "10.172.96.2")
            putExtra("force_mode", (args["force_mode"] as? Int) ?: 0)
            val pkgs = (args["pkg_whitelist"] as? List<String>) ?: emptyList()
            putStringArrayListExtra("pkg_whitelist", ArrayList(pkgs))
        }
        startForegroundService(intent)
    }
}
