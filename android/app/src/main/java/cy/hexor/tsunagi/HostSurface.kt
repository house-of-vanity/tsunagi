package cy.hexor.tsunagi

import android.content.ClipboardManager

class HostSurface(private val activity: MainActivity) : MeshSurface(activity) {
    override val serviceStarted get() = MeshVpn.started
    @Volatile var installed: Int = 0
    // Permission state is distinct from installation. Rust can offer a retry.
    override val packages get() = if (MeshVpn.vpnAllowed) installed else installed or 8
    private val invitation = java.util.concurrent.atomic.AtomicReference<String?>()
    fun pair(code: String) { invitation.set(code); requestRender() }
    override fun onDrawFrame(gl: javax.microedition.khronos.opengles.GL10?) {
        invitation.getAndSet(null)?.let { Native.input(8, it) }
        super.onDrawFrame(gl)
    }
    fun openAirs() { post { activity.launchAddon(Addons.AIRS) } }
    fun openRenshi() { post { activity.launchAddon(Addons.RENSHI) } }
    fun startAgent() { post { activity.requestAgent() } }
    fun allowVpn() { post { activity.requestAgent(enableVpn = true) } }
    fun stopAgent() { post { activity.stopAgent() } }
    fun restartAgent() { post { activity.restartAgent() } }
    fun scanPair() { post { activity.scanPair() } }
    fun pastePair() { post {
        val clip = activity.getSystemService(ClipboardManager::class.java).primaryClip
        val code = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text
        if (code != null && code.length <= Native.INVITATION_LIMIT) input(7, code.toString())
        else input(5, "Clipboard does not contain a pairing code")
    } }
    fun requestExitNotifications() { post { activity.requestExitNotifications() } }
}
