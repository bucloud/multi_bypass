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
        var onStateCallback: ((String, String) -> Unit)? = null
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureForeground()
        when (intent?.action) {
            ACTION_START -> {
                val nodeJson = intent.getStringExtra("node_json") ?: return START_NOT_STICKY
                val whitelistJson = intent.getStringExtra("whitelist_json") ?: "{}"
                val clientIp = intent.getStringExtra("client_ip") ?: "10.172.96.2"
                val forceMode = intent.getIntExtra("force_mode", 0)
                val pkgWhitelist = intent.getStringArrayListExtra("pkg_whitelist") ?: arrayListOf()
                startVpn(nodeJson, whitelistJson, clientIp, forceMode, pkgWhitelist)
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

    private fun startVpn(nodeJson: String, whitelistJson: String, clientIp: String, forceMode: Int, pkgWhitelist: List<String>) {
        val builder = Builder()
            .setSession("MultiChannelVPN")
            .setMtu(1280)
            .addAddress(clientIp, 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")

        try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
        pkgWhitelist.forEach { pkg ->
            try { builder.addDisallowedApplication(pkg) } catch (_: Exception) {}
        }

        val pfd = builder.establish() ?: run {
            onStateCallback?.invoke("ERROR", "无法建立 TUN 接口")
            stopVpn()
            return
        }
        // 使用 detachFd() 将 fd 所有权完全移交给 Go 内核，避免 Go os.NewFile 与 Kotlin close() 双重关闭触发 fdsan 崩溃
        val tunFd = pfd.detachFd()
        tunInterface = null

        Thread {
            try {
                Mobile.startAndroidVPN(tunFd, nodeJson, whitelistJson, forceMode, this)
            } catch (e: Exception) {
                onStateCallback?.invoke("ERROR", e.message ?: "启动失败")
                stopVpn()
            }
        }.start()
    }

    private fun stopVpn() {
        Thread {
            try {
                Mobile.stopVPN()
            } catch (_: Exception) {}
            try {
                tunInterface?.close()
            } catch (_: Exception) {}
            tunInterface = null
            onStateCallback?.invoke("DISCONNECTED", "")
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
    override fun onStateChanged(state: String, detail: String) { onStateCallback?.invoke(state, detail) }
    override fun writePacketToTUN(pkt: ByteArray?) {}
}
