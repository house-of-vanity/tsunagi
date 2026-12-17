package cy.hexor.tsunagi

import android.content.Context

/** OS entry points. Network commands and all views live in the Rust library. */
internal object Native {
    const val INVITATION_LIMIT = 1536
    init { System.loadLibrary("tsunagi_android") }
    external fun trust(context: Context)
    external fun start(service: MeshVpn, context: Context, state: String, cache: String, addresses: String, metered: Boolean, packages: Int): Long
    external fun readySession(): Long
    external fun failed(instance: Long): Boolean
    external fun stop(instance: Long)
    external fun disconnectExit(instance: Long, network: String, peer: String): Boolean
    external fun tileExit(instance: Long, network: String, peer: String, connect: Boolean, waitForDiscovery: Boolean): String?
    external fun networkChanged(instance: Long, addresses: String)
    external fun setMetered(instance: Long, metered: Boolean)

    external fun airsRequest(bytes: ByteArray): ByteArray?
    external fun renshiToken(): String?
    external fun surface(cacheDir: String)
    external fun pauseTraffic()
    external fun draw(host: MeshSurface, width: Int, height: Int, density: Float, serviceStarted: Boolean, landscape: Boolean, packages: Int): Long
    external fun touch(action: Int, id: Int, x: Float, y: Float)
    external fun input(kind: Int, value: String)
    external fun editDraft(session: Long, text: String, anchor: Int, caret: Int)
    external fun key(key: Int)
    external fun back(host: MeshSurface)
}
