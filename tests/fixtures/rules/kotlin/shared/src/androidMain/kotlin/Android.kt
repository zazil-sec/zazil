// Test cases for src/zazil/rules/kotlin (androidMain).
package zazil.cases

import io.ktor.client.HttpClient
import io.ktor.client.engine.okhttp.OkHttp
import javax.net.ssl.X509TrustManager

fun trustAllHosts() = HttpClient(OkHttp) {
    engine {
        config {
            // ruleid: zazil.kotlin.tls-validation-disabled
            hostnameVerifier { _, _ -> true }
        }
    }
}

val trustAll = object : X509TrustManager {
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
    // ruleid: zazil.kotlin.tls-validation-disabled
    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
}

fun secure(activity: Activity) {
    // ruleid: zazil.kotlin.protection.screenshot-prevention
    activity.window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
}
