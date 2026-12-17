package cy.hexor.tsunagi

import android.content.ContentProvider
import android.content.ContentValues
import android.net.Uri
import android.os.Binder
import android.os.Bundle

/** Private Binder endpoint. Both the permission and the exact caller must match. */
class AirsProvider : ContentProvider() {
    override fun onCreate() = true
    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        val ctx = context ?: return null
        ctx.enforceCallingPermission("${ctx.packageName}.permission.AIRS", "Airs only")
        if (method != "airs.v1" || callingPackage != Addons.AIRS ||
            !Addons.installed(ctx, Addons.AIRS) ||
            ctx.packageManager.getApplicationInfo(Addons.AIRS, 0).uid != Binder.getCallingUid()) return null
        val bytes = extras?.getByteArray("request") ?: return null
        if (bytes.size > 256 * 1024) return null
        val reply = try { Native.airsRequest(bytes) } finally { bytes.fill(0) }
        return Bundle().apply { putByteArray("reply", reply) }
    }
    override fun query(uri: Uri, projection: Array<out String>?, selection: String?, selectionArgs: Array<out String>?, sortOrder: String?) = null
    override fun getType(uri: Uri) = null
    override fun insert(uri: Uri, values: ContentValues?) = null
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
}
