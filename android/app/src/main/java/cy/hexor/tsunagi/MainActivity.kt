package cy.hexor.tsunagi

import android.app.Activity
import android.content.Intent
import android.content.BroadcastReceiver
import android.os.Build
import android.os.Bundle
import android.view.WindowInsets
import android.widget.FrameLayout

class MainActivity : Activity() {
    private val settings by lazy { getSharedPreferences("agent", MODE_PRIVATE) }
    private var checkedAutoStart = false
    private var consentPending = false
    private var enableAfterConsent = false
    private var tileRequested = false
    private var askedForNotifications = false
    internal fun requestExitNotifications() {
        if (Build.VERSION.SDK_INT >= 33 && !askedForNotifications &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            askedForNotifications = true
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 2)
        }
    }
    private lateinit var surface: HostSurface
    private var packagesReceiver: BroadcastReceiver? = null

    internal fun launchAddon(pkg: String) {
        val intent = if (Addons.installed(this, pkg)) packageManager.getLaunchIntentForPackage(pkg) else null
        if (intent != null) {
            try { startActivity(intent); return }
            catch (_: android.content.ActivityNotFoundException) { /* Removed while opening. */ }
            catch (_: SecurityException) { /* Disabled while opening. */ }
        }
        refreshPackages()
        surface.input(5, "Plugin is unavailable")
    }

    private fun refreshPackages() {
        surface.installed = Addons.mask(this)
        surface.requestRender()
    }
    internal fun scanPair() {
        val options = com.journeyapps.barcodescanner.ScanOptions()
            .setDesiredBarcodeFormats(com.journeyapps.barcodescanner.ScanOptions.QR_CODE)
            .setPrompt("Scan a Tsunagi pairing code")
            .setBeepEnabled(false)
        startActivityForResult(options.createScanIntent(this), 3)
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        consentPending = savedInstanceState?.getBoolean("consent_pending") == true
        enableAfterConsent = savedInstanceState?.getBoolean("enable_vpn") == true
        tileRequested = savedInstanceState?.getBoolean("exit_tile") ?: (intent.component == ExitTile.entry(this))
        surface = HostSurface(this)
        refreshPackages()
        if (intent.action == "cy.hexor.tsunagi.PAIR_RENSHI" &&
            callingPackage == Addons.RENSHI && Addons.installed(this, Addons.RENSHI)) {
            val code = intent.getStringExtra("code").orEmpty()
            intent.removeExtra("code")
            surface.pair(code.takeIf { it.length <= Native.INVITATION_LIMIT }.orEmpty())
        }
        val root = FrameLayout(this)
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            root.setOnApplyWindowInsetsListener { view, insets ->
                val area = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                view.setPadding(area.left, area.top, area.right, area.bottom)
                insets
            }
        } else root.fitsSystemWindows = true
        root.addView(surface)
        setContentView(root)
    }
    override fun onPostResume() {
        super.onPostResume()
        if (tileRequested && !consentPending) {
            checkedAutoStart = true
            requestAgent()
            return
        }
        if (checkedAutoStart) return
        checkedAutoStart = true
        if (!MeshVpn.started && settings.getBoolean("auto_start", true) && !consentPending) {
            requestAgent()
        }
    }
    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean("consent_pending", consentPending)
        outState.putBoolean("enable_vpn", enableAfterConsent)
        outState.putBoolean("exit_tile", tileRequested)
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.component == ExitTile.entry(this)) tileRequested = true
    }
    internal fun requestAgent(enableVpn: Boolean = false) {
        if (consentPending) return
        enableAfterConsent = enableVpn
        if (Addons.installed(this, Addons.VPN) && !MeshVpn.vpnAllowed) {
            try {
                consentPending = true
                val intent = Intent().setClassName(Addons.VPN, "cy.hexor.tsunagi.vpn.ConsentActivity")
                intent.putExtra("checkOnly", !enableVpn && !tileRequested)
                startActivityForResult(intent, 1)
                return
            } catch (_: android.content.ActivityNotFoundException) { refreshPackages() }
              catch (_: SecurityException) { surface.input(5, "VPN permission unavailable") }
            consentPending = false
        }
        startAgent()
    }
    private fun startAgent() {
        settings.edit().putBoolean("auto_start", true).apply()
        val service = Intent(this, MeshVpn::class.java)
        if (MeshVpn.vpnAllowed && enableAfterConsent) service.putExtra(MeshVpn.ENABLE_VPN, true)
        enableAfterConsent = false
        if (!MeshVpn.vpnAllowed) tileRequested = false
        if (tileRequested) {
            tileRequested = false
            if (ExitTile.last(this) != null) service.action = MeshVpn.RESTORE_EXIT
            else surface.openExitPicker()
        }
        // A retry of an existing service may already have left foreground mode.
        if (MeshVpn.started) startService(service) else startForegroundService(service)
    }
    internal fun stopAgent() {
        settings.edit().putBoolean("auto_start", false).apply()
        startService(Intent(this, MeshVpn::class.java).setAction(MeshVpn.STOP_VPN))
    }
    internal fun restartAgent() {
        if (MeshVpn.started) startService(Intent(this, MeshVpn::class.java).setAction(MeshVpn.RESTART_AGENT))
        else requestAgent()
    }
    @Deprecated("Platform consent result")
    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        super.onActivityResult(request, result, data)
        if (request == 3 && result == RESULT_OK) {
            data?.getStringExtra("SCAN_RESULT")?.takeIf { it.length <= Native.INVITATION_LIMIT }?.let { surface.input(7, it) }
        }
        if (request == 1) {
            consentPending = false
            MeshVpn.vpnAllowed = result == RESULT_OK && Addons.installed(this, Addons.VPN)
            if (result == RESULT_CANCELED) surface.input(5, "Android VPN permission was declined")
            startAgent()
        }
    }
    @Deprecated("Forward system Back to the current Rust view")
    override fun onBackPressed() { surface.dispatchBack() }
    override fun onResume() {
        super.onResume()
        refreshPackages()
        packagesReceiver = Addons.watch(this, ::refreshPackages)
        surface.onResume()
    }
    override fun onPause() {
        packagesReceiver?.let { unregisterReceiver(it) }
        packagesReceiver = null
        surface.onPause()
        super.onPause()
    }
}
