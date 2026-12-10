package com.example.multivpn

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi

@RequiresApi(Build.VERSION_CODES.N)
class VpnTileService : TileService() {

    companion object {
        fun requestRefresh(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                try {
                    requestListeningState(
                        context.applicationContext,
                        ComponentName(context.applicationContext, VpnTileService::class.java)
                    )
                } catch (_: Exception) {}
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        syncTileState()
    }

    private fun syncTileState() {
        val tile = qsTile ?: return
        val state = MultiChannelVpnService.currentState
        val nodeName = VpnConfigStore.getLastNodeName(this)
        val isConnected = state.startsWith("CONNECTED")
        val isConnecting = state == "CONNECTING"

        tile.icon = Icon.createWithResource(this, android.R.drawable.ic_lock_lock)
        tile.label = "MultiChannel VPN"

        if (isConnected) {
            tile.state = Tile.STATE_ACTIVE
        } else if (isConnecting) {
            tile.state = Tile.STATE_ACTIVE
        } else {
            tile.state = Tile.STATE_INACTIVE
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                isConnected -> "已连接 · $nodeName"
                isConnecting -> "连接中..."
                state == "ERROR" -> "连接失败"
                else -> nodeName
            }
        }
        tile.updateTile()
    }

    override fun onClick() {
        super.onClick()
        val state = MultiChannelVpnService.currentState
        if (state.startsWith("CONNECTED") || state == "CONNECTING") {
            val stopIntent = Intent(this, MultiChannelVpnService::class.java).apply {
                action = MultiChannelVpnService.ACTION_STOP
            }
            VpnConfigStore.startServiceCompat(this, stopIntent)
            syncTileState()
            return
        }

        val prep = VpnService.prepare(this)
        val startIntent = VpnConfigStore.buildStartIntent(this, fromAutoRule = false)
        if (prep == null && startIntent != null) {
            VpnConfigStore.startServiceCompat(this, startIntent)
            syncTileState()
        } else {
            val launch = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                putExtra("extra_auto_connect", true)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    2,
                    launch,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(launch)
            }
        }
    }
}
