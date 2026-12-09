package com.example.multivpn

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import mobile.Mobile
import mobile.PlatformBridge

class MultiChannelVpnService : VpnService(), PlatformBridge {
    private var tunInterface: ParcelFileDescriptor? = null

    companion object {
        const val ACTION_START = "START_VPN"
        const val ACTION_STOP = "STOP_VPN"
        var onStateCallback: ((String, String) -> Unit)? = null
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                val nodeJson = intent.getStringExtra("node_json") ?: return START_NOT_STICKY
                val whitelistJson = intent.getStringExtra("whitelist_json") ?: "{}"
                val forceMode = intent.getIntExtra("force_mode", 0)
                val pkgWhitelist = intent.getStringArrayListExtra("pkg_whitelist") ?: arrayListOf()
                startVpn(nodeJson, whitelistJson, forceMode, pkgWhitelist)
            }
            ACTION_STOP -> stopVpn()
        }
        return START_STICKY
    }

    private fun startVpn(nodeJson: String, whitelistJson: String, forceMode: Int, pkgWhitelist: List<String>) {
        val builder = Builder()
            .setSession("MultiChannelVPN")
            .setMtu(1280)
            .addAddress("10.8.0.2", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("10.8.0.1")

        try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
        pkgWhitelist.forEach { pkg ->
            try { builder.addDisallowedApplication(pkg) } catch (_: Exception) {}
        }

        tunInterface = builder.establish() ?: run {
            onStateCallback?.invoke("ERROR", "无法建立 TUN 接口")
            return
        }

        val tunFd = tunInterface!!.fd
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
        Mobile.stopVPN()
        tunInterface?.close()
        tunInterface = null
        onStateCallback?.invoke("DISCONNECTED", "")
        stopSelf()
    }

    override fun protectSocket(fd: Int): Boolean = protect(fd)
    override fun onStateChanged(state: String, detail: String) { onStateCallback?.invoke(state, detail) }
    override fun writePacketToTUN(pkt: ByteArray?) {}
}
