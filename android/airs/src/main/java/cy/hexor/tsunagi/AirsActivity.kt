package cy.hexor.tsunagi

import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowInsets

internal class AirsBridge(private val context: Context) {
    // Called on the Airs runtime's blocking pool. Never send credentials in an intent.
    fun request(bytes: ByteArray): ByteArray? {
        val pm = context.packageManager
        val host = BuildConfig.HOST_PACKAGE
        if (pm.resolveContentProvider("$host.airs.bridge", 0)?.packageName != host ||
            pm.checkSignatures(context.packageName, host) != PackageManager.SIGNATURE_MATCH) return null
        return try {
            context.contentResolver.call(Uri.parse("content://$host.airs.bridge"), "airs.v1", null,
                Bundle().apply { putByteArray("request", bytes) })?.getByteArray("reply")
        } catch (_: RuntimeException) { null } finally { bytes.fill(0) }
    }
}

class AirsActivity : Activity() {
    private lateinit var surface: MeshSurface
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Native.attach(AirsBridge(applicationContext))
        surface = MeshSurface(this)
        val root = android.widget.FrameLayout(this)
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
    @Deprecated("Forward Back to the Airs renderer")
    override fun onBackPressed() = surface.dispatchBack()
    override fun onResume() { super.onResume(); surface.onResume() }
    override fun onPause() { surface.onPause(); super.onPause() }
}
