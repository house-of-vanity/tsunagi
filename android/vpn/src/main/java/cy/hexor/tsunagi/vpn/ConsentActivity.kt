package cy.hexor.tsunagi.vpn

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle

class ConsentActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (callingPackage != HOST) return finish()
        if (state != null) return
        val consent = VpnService.prepare(this)
        if (consent == null) {
            setResult(RESULT_OK)
            finish()
        } else if (intent.getBooleanExtra("checkOnly", false)) {
            // Starting the host or a companion must not request VPN permission.
            setResult(RESULT_FIRST_USER)
            finish()
        } else startActivityForResult(consent, 1)
    }

    @Deprecated("Platform VPN consent")
    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        super.onActivityResult(request, result, data)
        setResult(result)
        finish()
    }
}
