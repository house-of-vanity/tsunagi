package cy.hexor.tsunagi

import android.content.ContentProvider
import android.content.ContentValues
import android.net.Uri
import android.os.Binder
import android.os.Bundle

/** Private Binder endpoint. Both the permission and the exact caller must match. */
abstract class CompanionProvider : ContentProvider() {
    override fun onCreate() = true
    protected fun trusted(name: String): Boolean {
        val ctx = context ?: return false
        if (callingPackage != name || !Addons.installed(ctx, name)) return false
        return try { ctx.packageManager.getApplicationInfo(name, 0).uid == Binder.getCallingUid() }
        catch (_: android.content.pm.PackageManager.NameNotFoundException) { false }
    }
    override fun query(uri: Uri, projection: Array<out String>?, selection: String?, selectionArgs: Array<out String>?, sortOrder: String?) = null
    override fun getType(uri: Uri) = null
    override fun insert(uri: Uri, values: ContentValues?) = null
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
}

class RenshiProvider : CompanionProvider() {
    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        if (!BuildConfig.PREVIEW || method != "session.v1" || !trusted(Addons.RENSHI)) return null
        val token = Native.renshiToken() ?: return null
        return Bundle().apply {
            putString("apiUrl", "http://127.0.0.1:28163/api")
            putString("accessToken", token)
        }
    }
}

class AirsProvider : CompanionProvider() {
    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        val ctx = context ?: return null
        ctx.enforceCallingPermission("${ctx.packageName}.permission.AIRS", "Airs only")
        if (method != "airs.v1" || !trusted(Addons.AIRS)) return null
        val bytes = extras?.getByteArray("request") ?: return null
        if (bytes.size > 256 * 1024) return null
        val reply = try { Native.airsRequest(bytes) } finally { bytes.fill(0) }
        return Bundle().apply { putByteArray("reply", reply) }
    }
}
