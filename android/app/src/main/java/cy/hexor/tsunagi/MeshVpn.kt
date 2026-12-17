package cy.hexor.tsunagi

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.Network
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.app.Service
import android.os.Handler
import android.os.Build
import android.os.CancellationSignal
import android.os.Looper
import android.os.ParcelFileDescriptor
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

// The agent owns the underlay and the Rust runtime. The VPN APK owns VpnService.
class MeshVpn : Service() {
    override fun onBind(intent: Intent) = null
    companion object {
        const val STOP_VPN = "cy.hexor.tsunagi.STOP_VPN"
        const val RESTART_AGENT = "cy.hexor.tsunagi.RESTART_AGENT"
        const val ENABLE_VPN = "cy.hexor.tsunagi.ENABLE_VPN"
        const val RESTORE_EXIT = "cy.hexor.tsunagi.RESTORE_EXIT"
        private const val DISCONNECT_EXIT = "cy.hexor.tsunagi.DISCONNECT_EXIT"
        private const val NOTIFICATION_ID = 1
        private const val EXIT_CHANNEL = "exit-node"
        @Volatile var vpnAllowed = false
        @Volatile var started = false
            private set
    }
    private val main = Handler(Looper.getMainLooper())
    private val notifications by lazy { getSystemService(NotificationManager::class.java) }
    @Volatile private var instance = 0L
    private var packages = 0
    private var enableVpn = false
    @Volatile private var vpn: VpnLink? = null
    private var receiver: android.content.BroadcastReceiver? = null
    private var closed = false

    private fun available(): Int {
        val mask = Addons.mask(this) or (if (BuildConfig.PREVIEW) 16 else 0)
        if (mask and Addons.VPN_BIT == 0) vpnAllowed = false
        return if (vpnAllowed) mask else mask or 8
    }

    private fun refreshPackages(force: Boolean = false) {
        if (closed) return
        val next = available()
        if (!force && next == packages) return
        ExitTile.reset(this)
        if (instance != 0L) Native.stop(instance)
        instance = 0L
        vpn?.close()
        packages = next
        vpn = if (!vpnAllowed || packages and Addons.VPN_BIT == 0) null else VpnLink(this) {
            vpnAllowed = false
            restore = null
            refreshPackages()
        }
        upstream?.let(::useUnderlay)
    }
    private var restore: ExitTile.Target? = null
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    @Volatile private var upstream: Network? = null
    private val changes = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = useUnderlay(network)
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            if (network == upstream && !closed) Native.setMetered(instance, isMetered(capabilities))
        }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            if (network == upstream && !closed) updateAddresses(properties)
        }
        override fun onLost(network: Network) {
            if (network != upstream || closed) return
            upstream = null
            // Keep the binding to the lost network until its replacement is ready.
            // Falling back to the default network here could send iroh into its own TUN.
            vpn?.update(null)
            physicalAddresses = ""
            Native.setMetered(instance, true)
            Native.networkChanged(instance, "")
        }
    }

    private var physicalAddresses = ""
    // Query the network the agent actually uses, even while its VPN is the app default.
    private fun isMetered(capabilities: NetworkCapabilities?) =
        capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true
    private fun addresses(properties: LinkProperties?) = properties?.linkAddresses.orEmpty()
        .mapNotNull { it.address.hostAddress?.substringBefore('%') }.distinct().take(32).joinToString(",")
    private fun updateAddresses(properties: LinkProperties) {
        val next = addresses(properties)
        if (next == physicalAddresses) return
        physicalAddresses = next
        Native.networkChanged(instance, next)
    }

    @Synchronized private fun useUnderlay(network: Network) {
        if (closed || !connectivity.bindProcessToNetwork(network)) return
        upstream = network
        vpn?.update(network)
        physicalAddresses = addresses(connectivity.getLinkProperties(network))
        val metered = isMetered(connectivity.getNetworkCapabilities(network))
        if (instance == 0L) {
            Native.trust(applicationContext)
            val startup = if (enableVpn && vpnAllowed) packages or 32 else packages
            enableVpn = false
            instance = Native.start(this, applicationContext, noBackupFilesDir.absolutePath, cacheDir.absolutePath, physicalAddresses, metered, startup)
        } else {
            Native.setMetered(instance, metered)
            Native.networkChanged(instance, physicalAddresses)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            STOP_VPN -> { shutdown(); stopSelf(startId); return START_NOT_STICKY }
            RESTORE_EXIT -> {
                restore = ExitTile.last(this)
                restore?.let { if (ExitTile.restoreIfReady(this, it)) restore = null }
            }
            DISCONNECT_EXIT -> {
                val ids = intent.data?.pathSegments.orEmpty()
                if (started && ids.size == 2 && intent.getLongExtra("instance", 0) == instance) {
                    if (!Native.disconnectExit(instance, ids[0], ids[1])) {
                        android.widget.Toast.makeText(this, "Exit node is busy. Try again.", android.widget.Toast.LENGTH_SHORT).show()
                    }
                } else if (!started) stopSelf(startId)
                return START_NOT_STICKY
            }
        }
        if (intent?.getBooleanExtra(ENABLE_VPN, false) == true && vpnAllowed) enableVpn = true
        if (started) {
            refreshPackages(enableVpn || intent?.action == RESTART_AGENT || Native.failed(instance))
            return START_NOT_STICKY
        }
        closed = false
        notifications.createNotificationChannel(NotificationChannel("vpn", "Tsunagi Agent", NotificationManager.IMPORTANCE_LOW))
        notifications.createNotificationChannel(NotificationChannel(EXIT_CHANNEL, "Exit node", NotificationManager.IMPORTANCE_LOW))
        val startup = notification("vpn").setContentTitle("Starting Tsunagi Agent")
        if (Build.VERSION.SDK_INT >= 31) startup.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_DEFERRED)
        startForeground(NOTIFICATION_ID, startup.build())
        started = true
        receiver = Addons.watch(this) { refreshPackages() }
        refreshPackages(true)
        connectivity.requestNetwork(NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), changes, Handler(Looper.getMainLooper()))
        return START_NOT_STICKY
    }

    private fun notification(channel: String): Notification.Builder {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this, channel).setSmallIcon(R.drawable.tsunagi)
            .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true).setShowWhen(false)
            .setCategory(Notification.CATEGORY_SERVICE)
    }

    // The host has its own foreground lifetime even when no VPN is installed.
    fun updateExitNotification(session: Long, network: String, peer: String, title: String, text: String, name: String, online: Boolean) {
        main.post {
            if (closed || session != instance) return@post
            val selected = if (peer.isEmpty()) null else ExitTile.Target(network, peer, name)
            ExitTile.publish(this, session, selected, online)
            restore?.let { if (ExitTile.restoreIfReady(this, it)) restore = null }
            if (peer.isEmpty()) {
                startForeground(NOTIFICATION_ID, notification("vpn").setContentTitle("Tsunagi Agent").build())
                return@post
            }
            val target = android.net.Uri.Builder().scheme("tsunagi").authority("exit")
                .appendPath(network).appendPath(peer).build()
            val disconnect = PendingIntent.getService(this, 1,
                Intent(this, MeshVpn::class.java).setAction(DISCONNECT_EXIT).setData(target).putExtra("instance", session),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val notice = notification(EXIT_CHANNEL).setContentTitle(title).setContentText(text)
                .addAction(Notification.Action.Builder(null, "Disconnect exit node", disconnect).build())
            if (Build.VERSION.SDK_INT >= 31) notice.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
            startForeground(NOTIFICATION_ID, notice.build())
        }
    }

    // Called from Rust with the exhaustive local plan; detachFd transfers ownership.
    fun establishTun(addresses: String, routes: String, dns: String, mtu: Int, fullTunnel: Boolean): Int =
        vpn?.establish(addresses, routes, dns, mtu, fullTunnel, upstream) ?: -1

    // Called on a bounded Rust blocking worker, never on the UI or TUN reader.
    @android.annotation.TargetApi(29)
    fun resolveDns(query: ByteArray): ByteArray? {
        val network = upstream ?: return null
        val result = CompletableFuture<ByteArray>()
        val cancel = CancellationSignal()
        return try {
            DnsResolver.getInstance().rawQuery(network, query, DnsResolver.FLAG_EMPTY, { it.run() }, cancel,
                object : DnsResolver.Callback<ByteArray> {
                    override fun onAnswer(answer: ByteArray, rcode: Int) { result.complete(answer) }
                    override fun onError(error: DnsResolver.DnsException) { result.completeExceptionally(error) }
                })
            result.get(4, TimeUnit.SECONDS)
        } catch (_: Exception) { null } finally { cancel.cancel() }
    }

    // Android 8 and 9 expose only address lookups through their system resolver.
    fun resolveAddresses(host: String): String? = try {
        upstream?.getAllByName(host)?.mapNotNull { it.hostAddress }?.joinToString(",")
    } catch (_: java.net.UnknownHostException) { null }

    // The endpoint uses the physical network. This one explicitly selected TCP
    // socket must instead follow the same VPN as applications using the VIP.
    @Suppress("DEPRECATION")
    fun bindOverlaySocket(fd: Int, source: String): Boolean {
        val vpn = connectivity.allNetworks.firstOrNull { network ->
            connectivity.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true &&
                connectivity.getLinkProperties(network)?.linkAddresses?.any { it.address.hostAddress == source } == true
        } ?: return false
        return try {
            ParcelFileDescriptor.fromFd(fd).use { vpn.bindSocket(it.fileDescriptor) }
            true
        } catch (_: java.io.IOException) { false }
    }

    override fun onDestroy() { shutdown(); super.onDestroy() }
    @Synchronized private fun shutdown() {
        if (closed) return
        closed = true
        receiver?.let { unregisterReceiver(it) }
        receiver = null
        vpnAllowed = false
        vpn?.close()
        vpn = null
        packages = 0
        restore = null
        ExitTile.reset(this)
        if (started) connectivity.unregisterNetworkCallback(changes)
        started = false
        if (instance != 0L) Native.stop(instance)
        instance = 0L
        upstream = null
        physicalAddresses = ""
        connectivity.bindProcessToNetwork(null)
        stopForeground(STOP_FOREGROUND_REMOVE)
    }
}
