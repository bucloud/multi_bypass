package com.example.multivpn

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.widget.RemoteViews

class VpnWidgetProvider : AppWidgetProvider() {

    companion object {
        const val ACTION_WIDGET_TOGGLE = "com.example.multivpn.ACTION_WIDGET_TOGGLE"

        fun updateAllWidgets(context: Context) {
            val mgr = AppWidgetManager.getInstance(context)
            val ids = mgr.getAppWidgetIds(ComponentName(context, VpnWidgetProvider::class.java))
            if (ids.isEmpty()) return
            for (id in ids) {
                updateWidget(context, mgr, id)
            }
        }

        private fun updateWidget(context: Context, mgr: AppWidgetManager, widgetId: Int) {
            val views = RemoteViews(context.packageName, R.layout.vpn_widget)
            val state = MultiChannelVpnService.currentState
            val nodeName = VpnConfigStore.getLastNodeName(context)
            val isConnected = state.startsWith("CONNECTED")
            val isConnecting = state == "CONNECTING"

            val statusText = when {
                isConnected -> "已连接 · $nodeName"
                isConnecting -> "正在连接 · $nodeName"
                state == "ERROR" -> "连接失败 · 点击重试"
                else -> "未连接 · $nodeName"
            }

            views.setTextViewText(R.id.widget_status, statusText)
            if (isConnected || isConnecting) {
                views.setTextViewText(R.id.widget_toggle_btn, "断开")
                views.setInt(R.id.widget_toggle_btn, "setBackgroundResource", R.drawable.widget_btn_on)
            } else {
                views.setTextViewText(R.id.widget_toggle_btn, "开启")
                views.setInt(R.id.widget_toggle_btn, "setBackgroundResource", R.drawable.widget_btn_off)
            }

            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }

            val toggleIntent = Intent(context, VpnWidgetProvider::class.java).apply {
                action = ACTION_WIDGET_TOGGLE
            }
            val togglePending = PendingIntent.getBroadcast(context, 0, toggleIntent, flags)
            views.setOnClickPendingIntent(R.id.widget_toggle_btn, togglePending)

            val openIntent = Intent(context, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            }
            val openPending = PendingIntent.getActivity(context, 1, openIntent, flags)
            views.setOnClickPendingIntent(R.id.widget_info_area, openPending)

            mgr.updateAppWidget(widgetId, views)
        }
    }

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        updateAllWidgets(context)
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        if (intent.action == ACTION_WIDGET_TOGGLE) {
            val state = MultiChannelVpnService.currentState
            if (state.startsWith("CONNECTED") || state == "CONNECTING") {
                val stopIntent = Intent(context, MultiChannelVpnService::class.java).apply {
                    action = MultiChannelVpnService.ACTION_STOP
                }
                VpnConfigStore.startServiceCompat(context, stopIntent)
                return
            }

            val prep = VpnService.prepare(context)
            val startIntent = VpnConfigStore.buildStartIntent(context, fromAutoRule = false)
            if (prep == null && startIntent != null) {
                VpnConfigStore.startServiceCompat(context, startIntent)
            } else {
                val launch = Intent(context, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    putExtra("extra_auto_connect", true)
                }
                context.startActivity(launch)
            }
        }
    }
}
