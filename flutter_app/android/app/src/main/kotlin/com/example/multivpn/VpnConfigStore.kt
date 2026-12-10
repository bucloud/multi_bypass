package com.example.multivpn

import android.content.Context
import android.content.Intent
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject

object VpnConfigStore {
    private const val PREFS = "multivpn_native"

    fun saveLastConnect(
        context: Context,
        nodeJson: String,
        whitelistJson: String,
        clientIp: String,
        forceMode: Int,
        pkgWhitelist: List<String>
    ) {
        val nodeName = try {
            val obj = JSONObject(nodeJson)
            obj.optString("name").ifEmpty { obj.optString("id", "默认节点") }
        } catch (_: Exception) {
            "默认节点"
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("last_node_json", nodeJson)
            .putString("last_node_name", nodeName)
            .putString("last_whitelist_json", whitelistJson)
            .putString("last_client_ip", clientIp)
            .putInt("last_force_mode", forceMode)
            .putString("last_pkg_whitelist", JSONArray(pkgWhitelist).toString())
            .apply()
    }

    fun hasLastConnect(context: Context): Boolean {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("last_node_json", null)
        return !raw.isNullOrEmpty()
    }

    fun getLastNodeName(context: Context): String {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("last_node_name", "未配置节点") ?: "未配置节点"
    }

    fun buildStartIntent(context: Context, fromAutoRule: Boolean = false): Intent? {
        val sp = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val nodeJson = sp.getString("last_node_json", null) ?: return null
        if (nodeJson.isEmpty()) return null
        val whitelistJson = sp.getString("last_whitelist_json", "{}") ?: "{}"
        val clientIp = sp.getString("last_client_ip", "10.172.96.2") ?: "10.172.96.2"
        val forceMode = sp.getInt("last_force_mode", 0)
        val pkgList = arrayListOf<String>()
        try {
            val arr = JSONArray(sp.getString("last_pkg_whitelist", "[]") ?: "[]")
            for (i in 0 until arr.length()) {
                pkgList.add(arr.optString(i))
            }
        } catch (_: Exception) {}

        return Intent(context, MultiChannelVpnService::class.java).apply {
            action = MultiChannelVpnService.ACTION_START
            putExtra("node_json", nodeJson)
            putExtra("whitelist_json", whitelistJson)
            putExtra("client_ip", clientIp)
            putExtra("force_mode", forceMode)
            putExtra("from_auto_rule", fromAutoRule)
            putStringArrayListExtra("pkg_whitelist", pkgList)
        }
    }

    fun startServiceCompat(context: Context, intent: Intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }

    fun saveAutoConfig(
        context: Context,
        enabled: Boolean,
        onCellular: Boolean,
        wifiPolicy: String,
        trustedSsids: String
    ) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean("auto_rule_enabled", enabled)
            .putBoolean("auto_on_cellular", onCellular)
            .putString("auto_wifi_policy", wifiPolicy)
            .putString("auto_trusted_ssids", trustedSsids)
            .apply()
    }

    fun isAutoEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean("auto_rule_enabled", false)

    fun isAutoOnCellular(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean("auto_on_cellular", false)

    fun getAutoWifiPolicy(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("auto_wifi_policy", "whitelist_bypass") ?: "whitelist_bypass"

    fun getTrustedSsids(context: Context): List<String> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("auto_trusted_ssids", "") ?: ""
        return raw.split(",", "\n", "，")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
    }

    fun getTrustedSsidsRaw(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("auto_trusted_ssids", "") ?: ""
}
