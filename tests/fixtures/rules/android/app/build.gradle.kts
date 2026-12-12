// Test cases for src/zazil/rules/android/gradle.yaml.
android {
    buildTypes {
        // ok: zazil.android.release-minify-disabled
        debug {
            isMinifyEnabled = false
            isDebuggable = true
        }
        // ruleid: zazil.android.release-debuggable, zazil.android.release-minify-disabled
        release {
            isDebuggable = true
            isMinifyEnabled = false
        }
    }
}
