package cy.hexor.tsunagi

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Test

class VpnSourceTest {
    private external fun checkSockets(fd: Int, networkCount: Int)

    @Test fun udpAndPingReceiveFromBothNetworksAfterAddingTheSecond() {
        System.loadLibrary("vpn_source_probe")
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        check(Addons.installed(context, Addons.VPN)) { "Install and authorize the VPN APK first" }
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val upstream = connectivity.activeNetwork
        val unmetered = NetworkCapabilities.NET_CAPABILITY_NOT_METERED
        val expected = connectivity.getNetworkCapabilities(upstream)?.hasCapability(unmetered)
        val vpn = VpnLink(context) { error("VPN service lost") }
        val hosts = listOf("198.18.234.1/24", "198.19.234.1/24")
        val routes = listOf("198.18.234.0/24", "198.19.234.0/24")
        fun establish(count: Int): ParcelFileDescriptor {
            val fd = vpn.establish(hosts.take(count).joinToString(","),
                routes.take(count).joinToString(","), "", 1280, false, upstream)
            check(fd >= 0) { "VPN establishment failed" }
            return ParcelFileDescriptor.adoptFd(fd)
        }
        fun checkVpn(fd: ParcelFileDescriptor, count: Int) {
            val deadline = SystemClock.elapsedRealtime() + 5000
            while (true) {
                val active = connectivity.activeNetwork
                val caps = connectivity.getNetworkCapabilities(active)
                val inheritsCost = android.os.Build.VERSION.SDK_INT < 29 || expected == null ||
                    caps?.hasCapability(unmetered) == expected
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                    && connectivity.getLinkProperties(active)?.linkAddresses?.size == count
                    && inheritsCost) break
                check(SystemClock.elapsedRealtime() < deadline) { "Timed out waiting for VPN routes and upstream metering" }
                SystemClock.sleep(25)
            }
            checkSockets(ParcelFileDescriptor.dup(fd.fileDescriptor).detachFd(), count)
        }
        vpn.use {
            establish(1).use { first ->
                checkVpn(first, 1)
                establish(2).use { both -> checkVpn(both, 2) }
            }
        }
    }
}
