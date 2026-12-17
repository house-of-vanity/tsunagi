package cy.hexor.tsunagi.vpn

import android.app.Service
import android.content.ComponentName
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import cy.hexor.tsunagi.IVpnAdapter
import cy.hexor.tsunagi.IVpnEvents
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

internal const val HOST = BuildConfig.HOST_PACKAGE

/** Keep BIND_VPN_SERVICE on the platform service. The host uses a separate signed binding. */
class VpnBridge : Service(), ServiceConnection {
    private val ready = CompletableFuture<Tunnel>()
    private var bound = false

    override fun onCreate() {
        super.onCreate()
        bound = bindService(Intent(this, Tunnel::class.java).setAction(Tunnel.LOCAL), this, BIND_AUTO_CREATE)
    }
    override fun onServiceConnected(name: ComponentName, binder: IBinder) {
        ready.complete((binder as Tunnel.Local).tunnel)
    }
    override fun onServiceDisconnected(name: ComponentName) { ready.cancel(false) }
    override fun onDestroy() {
        if (bound) unbindService(this)
        ready.cancel(false)
        super.onDestroy()
    }

    private fun verifyHost() {
        val caller = Binder.getCallingUid()
        if (packageManager.checkSignatures(caller, applicationInfo.uid) != PackageManager.SIGNATURE_MATCH ||
            packageManager.getApplicationInfo(HOST, 0).uid != caller) throw SecurityException("Tsunagi only")
    }

    override fun onBind(intent: Intent): IBinder = object : IVpnAdapter.Stub() {
        override fun establish(addresses: String, routes: String, dns: String, mtu: Int,
                               fullTunnel: Boolean, upstream: Long, events: IVpnEvents): ParcelFileDescriptor? {
            verifyHost()
            val token = Binder.clearCallingIdentity()
            return try {
                ready.get(4, TimeUnit.SECONDS).establish(addresses, routes, dns, mtu, fullTunnel, upstream, events)
            } catch (_: Exception) { null } finally { Binder.restoreCallingIdentity(token) }
        }

        override fun updateNetwork(upstream: Long) {
            verifyHost()
            val token = Binder.clearCallingIdentity()
            try { ready.getNow(null)?.setUnderlyingNetworks(Tunnel.networks(upstream)) }
            finally { Binder.restoreCallingIdentity(token) }
        }
    }
}
