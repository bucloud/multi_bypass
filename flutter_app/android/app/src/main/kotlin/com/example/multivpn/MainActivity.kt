package com.example.multivpn

import android.app.Activity
import android.content.Intent
import android.net.VpnService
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
