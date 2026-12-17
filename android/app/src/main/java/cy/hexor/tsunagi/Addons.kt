package cy.hexor.tsunagi

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build

internal object Addons {
    const val VPN = BuildConfig.HOST_PACKAGE + ".vpn"
    const val AIRS = BuildConfig.HOST_PACKAGE + ".airs"
    const val RENSHI = BuildConfig.HOST_PACKAGE + ".renshi"
    const val VPN_BIT = 1
    private val known = mapOf(VPN to VPN_BIT, AIRS to 2, RENSHI to 4)

    fun installed(context: Context, pkg: String): Boolean {
        if (pkg !in known) return false
        val pm = context.packageManager
        return try {
            val info = pm.getApplicationInfo(pkg, PackageManager.GET_META_DATA)
            info.enabled && info.metaData?.getInt("cy.hexor.tsunagi.PLUGIN_API") == 1 &&
                pm.checkSignatures(context.packageName, pkg) == PackageManager.SIGNATURE_MATCH &&
                if (pkg == VPN) {
                    pm.resolveService(Intent().setClassName(pkg, "cy.hexor.tsunagi.vpn.VpnBridge"), 0) != null &&
                        pm.resolveActivity(Intent().setClassName(pkg, "cy.hexor.tsunagi.vpn.ConsentActivity"), 0) != null
                } else pm.getLaunchIntentForPackage(pkg) != null
        } catch (_: PackageManager.NameNotFoundException) { false }
    }

    fun mask(context: Context) = known.entries.sumOf { (pkg, bit) -> if (installed(context, pkg)) bit else 0 }

    fun watch(context: Context, refresh: () -> Unit): BroadcastReceiver {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.data?.schemeSpecificPart !in known.keys) return
                if (intent.action == Intent.ACTION_PACKAGE_REMOVED && intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
                refresh()
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_CHANGED)
            addDataScheme("package")
        }
        if (Build.VERSION.SDK_INT >= 33) context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        else context.registerReceiver(receiver, filter)
        return receiver
    }
}
