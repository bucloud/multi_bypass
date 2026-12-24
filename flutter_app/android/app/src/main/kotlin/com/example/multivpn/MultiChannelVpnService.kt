package com.example.multivpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import mobile.Mobile
import mobile.PlatformBridge

class MultiChannelVpnService : VpnService(), PlatformBridge {
    private var tunInterface: ParcelFileDescriptor? = null

    companion object {
        const val ACTION_START = "START_VPN"
        const val ACTION_STOP = "STOP_VPN"
        private const val CHANNEL_ID = "multivpn_channel"
        private const val NOTIF_ID = 101
        @Volatile
        var currentState: String = "DISCONNECTED"
        @Volatile
        var currentDetail: String = ""
        var onStateCallback: ((String, String) -> Unit)? = null
    }

    private fun updateState(state: String, detail: String) {
        currentState = state
        currentDetail = detail
        onStateCallback?.invoke(state, detail)
        VpnWidgetProvider.updateAllWidgets(applicationContext)
        VpnTileService.requestRefresh(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureForeground()
        NetworkAutoMonitor.syncWithConfig(applicationContext)
        when (intent?.action) {
            ACTION_START -> {
                val nodeJson = intent.getStringExtra("node_json") ?: return START_NOT_STICKY
                val whitelistJson = intent.getStringExtra("whitelist_json") ?: "{}"
                val clientIp = intent.getStringExtra("client_ip") ?: "10.172.96.2"
                val forceMode = intent.getIntExtra("force_mode", 0)
                val mtu = intent.getIntExtra("mtu", 1380).coerceIn(1200, 1500)
                val pkgWhitelist = intent.getStringArrayListExtra("pkg_whitelist") ?: arrayListOf()
                startVpn(nodeJson, whitelistJson, clientIp, forceMode, mtu, pkgWhitelist)
            }
            ACTION_STOP -> stopVpn()
        }
        return START_NOT_STICKY
    }

    private fun ensureForeground() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(CHANNEL_ID, "MultiChannel VPN", NotificationManager.IMPORTANCE_LOW)
                )
            }
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notif = builder
            .setContentTitle("MultiChannel VPN")
            .setContentText("VPN 服务运行中")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
        startForeground(NOTIF_ID, notif)
    }

    private fun startVpn(nodeJson: String, whitelistJson: String, clientIp: String, forceMode: Int, mtu: Int, pkgWhitelist: List<String>) {
        updateState("CONNECTING", "正在探测可用通道...")
        Thread {
            val preErr = try {
                Mobile.precheckConnection(nodeJson, forceMode)
            } catch (e: Exception) {
                e.message ?: "通道预检异常"
            }
            if (!preErr.isNullOrEmpty()) {
                updateState("ERROR", preErr)
                stopVpn(emitDisconnected = false)
                return@Thread
            }

            var clientIpv6 = ""
            var prefixV6 = 64
            try {
                val rawV6 = org.json.JSONObject(nodeJson).optString("client_ipv6", "")
                if (rawV6.isNotEmpty()) {
                    val parts = rawV6.split("/")
                    clientIpv6 = parts[0].trim()
                    if (parts.size == 2) prefixV6 = parts[1].toIntOrNull() ?: 64
                }
            } catch (_: Exception) {}

            val builder = Builder()
                .setSession("MultiChannelVPN")
                .setMtu(mtu)
                .addAddress(clientIp, 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(try { val d = org.json.JSONObject(nodeJson).optString("custom_dns", "").trim(); if (d.isNotEmpty()) d else "8.8.8.8" } catch (_: Exception) { "8.8.8.8" })
            if (clientIpv6.isNotEmpty()) {
                try {
                    builder.addAddress(clientIpv6, prefixV6)
                    builder.addRoute("::", 0)
                    builder.addDnsServer("2001:4860:4860::8888")
                } catch (_: Exception) {}
            }

            try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
            pkgWhitelist.forEach { pkg ->
                try { builder.addDisallowedApplication(pkg) } catch (_: Exception) {}
            }

            val pfd = builder.establish() ?: run {
                updateState("ERROR", "无法建立 TUN 接口")
                stopVpn(emitDisconnected = false)
                return@Thread
            }
            // 使用 detachFd() 将 fd 所有权完全移交给 Go 内核，避免 Go os.NewFile 与 Kotlin close() 双重关闭触发 fdsan 崩溃
            val tunFd = pfd.detachFd()
            tunInterface = null

            try {
                Mobile.startAndroidVPN(tunFd, nodeJson, whitelistJson, forceMode, this)
            } catch (e: Exception) {
                updateState("ERROR", e.message ?: "启动失败")
                stopVpn(emitDisconnected = false)
            }
        }.start()
    }

    private fun stopVpn(emitDisconnected: Boolean = true) {
        Thread {
            try {
                Mobile.stopVPN()
            } catch (_: Exception) {}
            try {
                tunInterface?.close()
            } catch (_: Exception) {}
            tunInterface = null
            if (emitDisconnected) {
                updateState("DISCONNECTED", "")
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
            stopSelf()
        }.start()
    }

    override fun onDestroy() {
        Thread {
            try { Mobile.stopVPN() } catch (_: Exception) {}
        }.start()
        super.onDestroy()
    }

    override fun protectSocket(fd: Int): Boolean = protect(fd)
    override fun onStateChanged(state: String, detail: String) { updateState(state, detail) }
    override fun writePacketToTUN(pkt: ByteArray?) {}
}
