package app.alextran.immich

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import app.alextran.immich.renshi.RenshiHost
import app.alextran.immich.renshi.RenshiSession
import io.flutter.embedding.engine.FlutterEngine

class RenshiBridge(private val activity: Activity) : RenshiHost {
  private val host = activity.packageName.removeSuffix(".renshi")
  private val authority = "$host.renshi.bridge"

  fun attach(engine: FlutterEngine) {
    RenshiHost.setUp(engine.dartExecutor.binaryMessenger, this)
  }

  private fun trusted() = activity.packageManager.checkSignatures(
    activity.packageName, host
  ) == PackageManager.SIGNATURE_MATCH

  @Suppress("DEPRECATION")
  override fun pair(code: String): Boolean {
    if (!trusted() || code.length > 1536) return false
    val intent = Intent("cy.hexor.tsunagi.PAIR_RENSHI").setClassName(host, "cy.hexor.tsunagi.MainActivity")
    if (code.isNotBlank()) intent.putExtra("code", code)
    return try {
      activity.startActivityForResult(intent, 4401)
      true
    } catch (_: android.content.ActivityNotFoundException) {
      false
    } catch (_: SecurityException) {
      false
    }
  }

  override fun session(): RenshiSession? {
    if (!trusted() || activity.packageManager.resolveContentProvider(authority, 0)?.packageName != host) return null
    return try {
      val response = activity.contentResolver.call(Uri.parse("content://$authority"), "session.v1", null, null)
      val endpoint = response?.getString("apiUrl") ?: return null
      val token = response.getString("accessToken") ?: return null
      if (endpoint.length > 256 || token.length !in 1..8192 || token.any { it <= ' ' || it.code > 126 }) return null
      RenshiSession(endpoint, token)
    } catch (_: RuntimeException) {
      null
    }
  }
}
