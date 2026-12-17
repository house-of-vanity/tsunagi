package cy.hexor.tsunagi

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Test

class AgentStartupTest {
    @Suppress("DEPRECATION")
    @Test fun launchStartsAgentAndExplicitStopSurvivesReopening() {
        val test = InstrumentationRegistry.getInstrumentation()
        val context = test.targetContext
        val manager = context.getSystemService(ActivityManager::class.java)
        fun running() = manager.getRunningServices(Int.MAX_VALUE).any {
            it.service.className == MeshVpn::class.java.name && it.started
        }
        fun awaitRunning(expected: Boolean) {
            val deadline = SystemClock.elapsedRealtime() + 5000
            while (running() != expected) {
                check(SystemClock.elapsedRealtime() < deadline) { "Agent did not reach started=$expected" }
                SystemClock.sleep(25)
            }
        }
        fun launch() = test.startActivitySync(Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity

        val settings = context.getSharedPreferences("agent", Context.MODE_PRIVATE)
        val old = settings.getBoolean("auto_start", true)
        var activity: MainActivity? = null
        try {
            settings.edit().remove("auto_start").commit()
            activity = launch()
            awaitRunning(true)
            fun awaitInstance(previous: Long): Long {
                val deadline = SystemClock.elapsedRealtime() + 60000
                while (true) {
                    val current = Native.readySession()
                    if (current != 0L && current != previous) return current
                    check(SystemClock.elapsedRealtime() < deadline) { "Agent instance did not change" }
                    SystemClock.sleep(25)
                }
            }
            val first = awaitInstance(0L)
            test.runOnMainSync { activity!!.restartAgent() }
            awaitInstance(first)
            check(settings.getBoolean("auto_start", true))
            test.runOnMainSync { activity!!.stopAgent(); activity!!.finish() }
            awaitRunning(false)
            activity = launch()
            test.waitForIdleSync()
            check(!running())
            test.runOnMainSync { activity!!.requestAgent() }
            awaitRunning(true)
        } finally {
            test.runOnMainSync { activity?.stopAgent(); activity?.finish() }
            awaitRunning(false)
            settings.edit().putBoolean("auto_start", old).commit()
        }
    }

    @Test fun onlyInstalledSignedPluginsAreOffered() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        check(Addons.VPN == context.packageName + ".vpn")
        check(Addons.AIRS == context.packageName + ".airs")
        check(Addons.RENSHI == context.packageName + ".renshi")
        check(context.packageManager.resolveContentProvider(context.packageName + ".airs.bridge", 0)?.packageName == context.packageName)
        check(!Addons.installed(context, "android"))
        check(!Addons.installed(context, "cy.hexor.tsunagi.unknown"))
        val mask = Addons.mask(context)
        check((mask and 1 != 0) == Addons.installed(context, Addons.VPN))
        check((mask and 2 != 0) == Addons.installed(context, Addons.AIRS))
        check((mask and 4 != 0) == Addons.installed(context, Addons.RENSHI))
    }

    @Test fun theHostCannotImpersonateThePhotoCompanion() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val uri = android.net.Uri.parse("content://${context.packageName}.renshi.bridge")
        val provider = context.packageManager.resolveContentProvider(uri.authority!!, 0)
        check(provider?.packageName == context.packageName)
        val reply = try { context.contentResolver.call(uri, "session.v1", null, null) }
            catch (_: SecurityException) { null }
        check(reply == null)
    }
}
