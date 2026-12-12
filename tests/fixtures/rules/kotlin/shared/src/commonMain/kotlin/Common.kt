// Test cases for src/zazil/rules/kotlin (common code).
package zazil.cases

import com.russhwolf.settings.Settings
import io.ktor.client.HttpClient
import io.ktor.client.plugins.logging.LogLevel
import io.ktor.client.plugins.logging.Logging
import io.github.aakira.napier.Napier
import kotlin.random.Random

class StorageCases(private val settings: Settings) {
    fun save(token: String, theme: String, password: String) {
        // ruleid: zazil.kotlin.settings-sensitive-data
        settings.putString("auth_token", token)
        // ruleid: zazil.kotlin.settings-sensitive-data
        settings["password"] = password
        // ok: zazil.kotlin.settings-sensitive-data
        settings.putString("theme", theme)
        // ok: zazil.kotlin.settings-sensitive-data
        settings.putString("token_type", "bearer")
    }
}

class NetworkCases {
    // ruleid: zazil.kotlin.cleartext-http-url
    val api = "http://api.zazil-demo.net/v1"
    // ok: zazil.kotlin.cleartext-http-url
    val local = "http://10.0.2.2:8080"
    // ok: zazil.kotlin.cleartext-http-url
    val secure = "https://api.zazil-demo.net/v1"

    fun client(isDebug: Boolean) = HttpClient {
        install(Logging) {
            // ruleid: zazil.kotlin.ktor-logging-in-release
            level = LogLevel.ALL
        }
    }

    fun debugClient(isDebug: Boolean) = HttpClient {
        if (isDebug) {
            install(Logging) {
                // ok: zazil.kotlin.ktor-logging-in-release
                level = LogLevel.ALL
            }
        }
    }
}

class LoggingCases {
    fun login(userName: String, accessToken: String, password: String) {
        // ruleid: zazil.kotlin.sensitive-data-logged
        Napier.d("Login ok, token: $accessToken")
        // ruleid: zazil.kotlin.sensitive-data-logged
        println("password=" + password)
        // ok: zazil.kotlin.sensitive-data-logged
        Napier.d("Login ok for $userName")
        // ok: zazil.kotlin.sensitive-data-logged
        println("password length ${password.length}")
    }
}

class CryptoCases(private val provider: CryptographyProvider) {
    suspend fun cases(data: ByteArray) {
        // ruleid: zazil.kotlin.weak-hash
        val md5 = provider.get(MD5).hasher().hash(data)
        // ok: zazil.kotlin.weak-hash
        val sha = provider.get(SHA256).hasher().hash(data)
        // ruleid: zazil.kotlin.broken-cipher
        val ecb = provider.get(AES.ECB)
        val gcm = provider.get(AES.GCM)
        // ruleid: zazil.kotlin.hardcoded-crypto-key
        val key = gcm.keyDecoder().decodeFromByteArray(AES.Key.Format.RAW, "0123456789abcdef".encodeToByteArray())
    }

    fun newSessionToken(): String {
        // ruleid: zazil.kotlin.insecure-random
        return Random.nextBytes(32).toHexString()
    }

    fun shuffle(items: List<String>): List<String> {
        // ok: zazil.kotlin.insecure-random
        val delay = Random.nextInt(100, 500)
        return items.shuffled()
    }

    fun codes() {
        // ruleid: zazil.kotlin.insecure-random
        val otpCode = Random.nextInt(100000, 999999)
        // ok: zazil.kotlin.insecure-random
        val nonce = CryptographyRandom.nextBytes(12)
    }
}

class SqlCases(private val driver: SqlDriver) {
    fun delete(title: String) {
        // ruleid: zazil.kotlin.sql-injection
        driver.execute(null, "DELETE FROM note WHERE title = '$title'", 0)
        // ruleid: zazil.kotlin.sql-injection
        driver.executeQuery(null, "SELECT * FROM note WHERE title = '" + title + "'", mapper, 0)
        // ok: zazil.kotlin.sql-injection
        driver.execute(null, "DELETE FROM note WHERE title = ?", 1) { bindString(0, title) }
    }
}
