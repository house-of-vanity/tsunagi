package cy.hexor.tsunagi

internal object Native {
    init { System.loadLibrary("tsunagi_android") }
    external fun attach(bridge: AirsBridge)
    external fun surface(cacheDir: String)
    external fun pauseTraffic()
    external fun draw(host: MeshSurface, width: Int, height: Int, density: Float, serviceStarted: Boolean, landscape: Boolean, packages: Int): Long
    external fun touch(action: Int, id: Int, x: Float, y: Float)
    external fun input(kind: Int, value: String)
    external fun editDraft(session: Long, text: String, anchor: Int, caret: Int)
    external fun key(key: Int)
    external fun back(host: MeshSurface)
}
