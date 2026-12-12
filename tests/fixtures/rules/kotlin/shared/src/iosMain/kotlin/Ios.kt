// Test cases for src/zazil/rules/kotlin (iosMain).
package zazil.cases

import io.ktor.client.HttpClient
import io.ktor.client.engine.darwin.Darwin
import io.ktor.client.engine.darwin.certificates.CertificatePinner
import platform.Foundation.NSFileManager
import platform.Foundation.NSURLCredential
import platform.Foundation.NSUserDefaults
import platform.UIKit.UIPasteboard

fun iosStorage(token: String, theme: String) {
    // ruleid: zazil.kotlin.nsuserdefaults-sensitive-data
    NSUserDefaults.standardUserDefaults.setObject(token, forKey = "auth_token")
    // ok: zazil.kotlin.nsuserdefaults-sensitive-data
    NSUserDefaults.standardUserDefaults.setObject(theme, forKey = "theme")
    // ruleid: zazil.kotlin.clipboard-sensitive-data
    UIPasteboard.generalPasteboard.string = token
}

fun trustAll() = HttpClient(Darwin) {
    engine {
        handleChallenge { _, _, challenge, completionHandler ->
            // ruleid: zazil.kotlin.tls-validation-disabled
            completionHandler(NSURLSessionAuthChallengeUseCredential, NSURLCredential.credentialForTrust(challenge.protectionSpace.serverTrust))
        }
    }
}

fun pinned() = HttpClient(Darwin) {
    engine {
        // ruleid: zazil.kotlin.protection.certificate-pinning
        val pinner = CertificatePinner.Builder()
            .add("api.zazil-demo.net", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .build()
        // ruleid: zazil.kotlin.protection.certificate-pinning
        handleChallenge(pinner)
    }
}

fun webView(config: WKWebViewConfiguration) {
    // ruleid: zazil.kotlin.wkwebview-file-access
    config.preferences.setValue(true, forKey = "allowFileAccessFromFileURLs")
}

fun jailbroken(): Boolean {
    // ruleid: zazil.kotlin.protection.root-detection
    return NSFileManager.defaultManager.fileExistsAtPath("/Applications/Cydia.app")
}

fun validated() = HttpClient(Darwin) {
    engine {
        handleChallenge { _, _, challenge, completionHandler ->
            val trust = challenge.protectionSpace.serverTrust
            if (SecTrustEvaluateWithError(trust, null)) {
                // ok: zazil.kotlin.tls-validation-disabled
                completionHandler(NSURLSessionAuthChallengeUseCredential, NSURLCredential.credentialForTrust(trust))
            } else {
                completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, null)
            }
        }
    }
}
