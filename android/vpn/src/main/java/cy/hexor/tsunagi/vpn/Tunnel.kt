package cy.hexor.tsunagi.vpn

import android.content.Intent
import android.net.Network
import android.net.VpnService
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.RemoteException
import android.system.OsConstants
import cy.hexor.tsunagi.IVpnEvents

/** Android binds the platform VPN endpoint. Only this APK can bind the local one. */
class Tunnel : VpnService() {
    inner class Local : Binder() { val tunnel get() = this@Tunnel }
    override fun onBind(intent: Intent): IBinder? =
        if (intent.action == LOCAL) Local() else super.onBind(intent)

    @Volatile private var events: IVpnEvents? = null
    override fun onRevoke() {
        try { events?.revoked() } catch (_: RemoteException) { /* Host exited. */ }
        super.onRevoke()
    }

    fun establish(addresses: String, routes: String, dns: String, mtu: Int,
                  fullTunnel: Boolean, upstream: Long, callback: IVpnEvents): ParcelFileDescriptor? {
        if (prepare(this) != null) return null
        events = callback
        val builder = Builder().setSession("tsunagi").setMtu(mtu).setBlocking(false)
        builder.setUnderlyingNetworks(networks(upstream))
        // On Q+ the default forces even unmetered Wi-Fi to look metered.
        // False inherits the cost of the current upstream, including cellular.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
        addresses.split(',').forEach { builder.addAddress(it.substringBefore('/'), it.substringAfter('/').toInt()) }
        routes.split(',').forEach { builder.addRoute(it.substringBefore('/'), it.substringAfter('/').toInt()) }
        if (dns.isNotEmpty()) builder.addDnsServer(dns)
        if (!fullTunnel) builder.allowFamily(OsConstants.AF_INET6)
        return builder.establish()
    }

    companion object {
        const val LOCAL = "cy.hexor.tsunagi.vpn.LOCAL"
        fun networks(handle: Long) = if (handle == 0L) emptyArray() else arrayOf(Network.fromNetworkHandle(handle))
    }
}
