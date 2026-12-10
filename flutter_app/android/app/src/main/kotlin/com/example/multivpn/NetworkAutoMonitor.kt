package com.example.multivpn

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.content.ContextCompat

object NetworkAutoMonitor {
    private var registered = false
    private var callback: ConnectivityManager.NetworkCallback? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private var pendingEval: Runnable? = null

    fun syncWithConfig(context: Context) {
        val appCtx = context.applicationContext
        if (VpnConfigStore.isAutoEnabled(appCtx)) {
            start(appCtx)
            scheduleEvaluate(appCtx, 300L)
        } else {
            stop(appCtx)
        }
    }

    fun start(context: Context) {
        if (registered || Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                scheduleEvaluate(context.applicationContext, 1800L)
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    scheduleEvaluate(context.applicationContext, 1800L)
                }
            }

            override fun onLost(network: Network) {
                scheduleEvaluate(context.applicationContext, 1800L)
            }
        }
        try {
            cm.registerNetworkCallback(req, cb)
            callback = cb
            registered = true
        } catch (_: Exception) {}
    }

    fun stop(context: Context) {
        pendingEval?.let { mainHandler.removeCallbacks(it) }
        pendingEval = null
        if (!registered || Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        try {
            callback?.let { cm.unregisterNetworkCallback(it) }
        } catch (_: Exception) {}
        callback = null
        registered = false
    }

    private fun scheduleEvaluate(context: Context, delayMs: Long) {
        pendingEval?.let { mainHandler.removeCallbacks(it) }
        val r = Runnable { evaluateNow(context) }
        pendingEval = r
        mainHandler.postDelayed(r, delayMs)
    }

    fun hasLocationPermission(context: Context): Boolean {
        val fine = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (fine) return true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val nearby = ContextCompat.checkSelfPermission(context, Manifest.permission.NEARBY_WIFI_DEVICES) == PackageManager.PERMISSION_GRANTED
            if (nearby) return true
        }
        return false
    }

    @Suppress("DEPRECATION")
    private fun findPhysicalNetworkCaps(cm: ConnectivityManager): NetworkCapabilities? {
        var cellularCaps: NetworkCapabilities? = null
        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                return caps
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                cellularCaps = caps
            }
        }
        return cellularCaps
    }

    @Suppress("DEPRECATION")
    fun getCurrentWifiSsid(context: Context): String? {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return null
        val caps = findPhysicalNetworkCaps(cm)
        if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return null

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val info = caps.transportInfo as? WifiInfo
            val raw = info?.ssid?.trim('"')
            if (!raw.isNullOrEmpty() && raw != "<unknown ssid>") {
                return raw
            }
        }
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return null
        val raw = wm.connectionInfo?.ssid?.trim('"')
        if (raw.isNullOrEmpty() || raw == "<unknown ssid>") return null
        return raw
    }

    private fun evaluateNow(context: Context) {
        if (!VpnConfigStore.isAutoEnabled(context)) return
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val caps = findPhysicalNetworkCaps(cm) ?: return

        val isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val isCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)

        if (isWifi) {
            val policy = VpnConfigStore.getAutoWifiPolicy(context)
            if (policy == "ignore") return

            val ssid = getCurrentWifiSsid(context) ?: return
            val trusted = VpnConfigStore.getTrustedSsids(context)
            val inWhitelist = trusted.any { it.equals(ssid, ignoreCase = true) }

            when (policy) {
                "whitelist_bypass" -> {
                    if (inWhitelist) {
                        ensureVpnStopped(context)
                    } else {
                        ensureVpnStarted(context)
                    }
                }
                "whitelist_connect" -> {
                    if (inWhitelist) {
                        ensureVpnStarted(context)
                    } else {
                        ensureVpnStopped(context)
                    }
                }
            }
            return
        }

        if (isCellular && VpnConfigStore.isAutoOnCellular(context)) {
            ensureVpnStarted(context)
        }
    }

    private fun ensureVpnStarted(context: Context) {
        val st = MultiChannelVpnService.currentState
        if (st.startsWith("CONNECTED") || st == "CONNECTING") return
        if (VpnService.prepare(context) != null) return
        val intent = VpnConfigStore.buildStartIntent(context, fromAutoRule = true) ?: return
        VpnConfigStore.startServiceCompat(context, intent)
    }

    private fun ensureVpnStopped(context: Context) {
        val st = MultiChannelVpnService.currentState
        if (!st.startsWith("CONNECTED") && st != "CONNECTING") return
        val stopIntent = Intent(context, MultiChannelVpnService::class.java).apply {
            action = MultiChannelVpnService.ACTION_STOP
        }
        VpnConfigStore.startServiceCompat(context, stopIntent)
    }
}
