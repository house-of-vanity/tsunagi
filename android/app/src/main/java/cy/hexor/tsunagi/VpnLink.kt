package cy.hexor.tsunagi

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Network
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.RemoteException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/** A binding for one agent lifetime. Never wait for the service on the main thread. */
internal class VpnLink(private val context: Context, private val lost: () -> Unit) : ServiceConnection, AutoCloseable {
    private val main = Handler(Looper.getMainLooper())
    private val ready = CompletableFuture<IVpnAdapter>()
    @Volatile private var closed = false
    private val events = object : IVpnEvents.Stub() {
        override fun revoked() = disconnected()
    }
    private val bound = try {
        Addons.installed(context, Addons.VPN) && context.bindService(
            Intent().setClassName(Addons.VPN, "cy.hexor.tsunagi.vpn.VpnBridge"), this, Context.BIND_AUTO_CREATE)
    } catch (_: SecurityException) { false }

    init { if (!bound) disconnected() }
    override fun onServiceConnected(name: ComponentName, binder: IBinder) {
        if (closed) return
        if (name.packageName != Addons.VPN || !Addons.installed(context, Addons.VPN)) disconnected()
        else ready.complete(IVpnAdapter.Stub.asInterface(binder))
    }
    override fun onServiceDisconnected(name: ComponentName) = disconnected()
    override fun onBindingDied(name: ComponentName) = disconnected()
    override fun onNullBinding(name: ComponentName) = disconnected()
    private fun disconnected() {
        ready.cancel(false)
        main.post { if (!closed) lost() }
    }

    fun establish(addresses: String, routes: String, dns: String, mtu: Int, fullTunnel: Boolean, network: Network?): Int {
        if (closed || !bound || Looper.myLooper() == Looper.getMainLooper()) return -1
        return try {
            val adapter = ready.get(5, TimeUnit.SECONDS)
            if (closed) return -1
            val fd = adapter.establish(addresses, routes, dns, mtu, fullTunnel, network?.networkHandle ?: 0L, events)
            fd?.use { if (closed) -1 else it.detachFd() } ?: -1
        } catch (_: Exception) { -1 }
    }

    fun update(network: Network?) {
        if (closed || ready.isCancelled) return
        try { ready.getNow(null)?.updateNetwork(network?.networkHandle ?: 0L) }
        catch (_: RemoteException) { disconnected() }
    }

    override fun close() {
        if (closed) return
        closed = true
        ready.cancel(false)
        if (bound) context.unbindService(this)
    }
}
