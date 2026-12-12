# Zazil Mobile Sec

**Claridad sobre la seguridad de tu app.** *Zazil* means "clarity" in Maya.

Zazil is a local, Burp-style security scanner for mobile apps of any stack: native Android and iOS, Flutter, React Native, Ionic, .NET MAUI and Kotlin Multiplatform.

It will:

- Scan binaries and source code with MobSF (through its API), mobsfscan, Opengrep (with Zazil's own rules), Gitleaks and OSV-Scanner
- Point to the exact file and line of each finding
- Map every finding to OWASP MASVS and MASTG
- Explain how to fix each finding, with a code example for Zazil's own rules
- Run fully on your machine

## Status

Early development (phase F4, .NET MAUI, Kotlin Multiplatform and CI). `zazil scan` runs an APK or IPA through MobSF, a source folder through mobsfscan (native code), Opengrep with Zazil's own rules for Dart/Flutter, JavaScript/TypeScript, C# (.NET MAUI, Xamarin), Kotlin Multiplatform and app config, Gitleaks (secrets) and OSV-Scanner (dependencies), or both at once. Every finding is normalized into one schema mapped to OWASP MASVS v2, MASTG tests and CWE, and written as JSON and SARIF. `zazil ui` does the same from a local web page, and a GitHub Action and a GitLab CI template run it on every push.

## Quick start (PowerShell)

Requirements: Python 3.10+ and Docker Desktop.

```powershell
# 1. Install from source
py -m pip install -e ".[dev]"

# 2. Configure: pick an API key that MobSF and the CLI will share
Copy-Item .env.example .env
py -c "import secrets; print(secrets.token_hex(32))"   # paste it as MOBSF_API_KEY in .env

# 3. Start MobSF (first start takes a minute)
docker compose up -d

# 4. Scan
zazil scan .\InsecureBankv2.apk --pdf
```

Or use the local web UI: drop an APK or IPA, type the path of a source folder, or both; scan, browse the findings by engine, severity and MASVS group, and download the SARIF, JSON and PDF reports.

```powershell
zazil ui            # opens http://127.0.0.1:8765 in your browser
```

The UI listens on 127.0.0.1 only and keeps every report in the same `zazil-out\` folder as the CLI. Stop it with Ctrl+C.

## Scanning source code

Binary analysis misses most of what hybrid apps do: MobSF sees React Native, Cordova and Ionic JavaScript but has no rules for it, and Flutter (Dart) and Xamarin/.NET code is barely analyzed. Scanning the source folder fills that gap:

| Engine | Looks at | Maps to |
| --- | --- | --- |
| [mobsfscan](https://github.com/MobSF/mobsfscan) | Java, Kotlin, Swift, Objective-C and Android XML | MASVS v2 from each rule's MASVS v1 id, CWE, MASTG tests |
| [Opengrep](https://github.com/opengrep/opengrep) with Zazil's rules | Dart (Flutter), JavaScript/TypeScript (React Native, Ionic, Capacitor, Cordova), C# and `.csproj` (.NET MAUI, Xamarin), Kotlin Multiplatform (`commonMain`, `iosMain`), `capacitor.config`, Cordova `config.xml`, Expo `app.json`, `Info.plist` (ATS), Android Gradle files | CWE, MASVS v2 and MASTG tests set by each rule, plus how to fix it |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Hardcoded keys and tokens in any file (Dart, JS, JSON, plist...) | MASVS-CRYPTO-2, CWE-798, MASTG-TEST-0212/0213/0214 |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Lockfiles: `pubspec.lock`, `package-lock.json`, `yarn.lock`, `packages.lock.json` (NuGet), `gradle.lockfile`, `Podfile.lock`... | MASVS-CODE-3, CWE-1395 + the advisory's CWEs, MASTG-TEST-0272/0273 |

```powershell
zazil scan C:\code\my-app                                # source folder only (MobSF not needed)
zazil scan .\app-release.apk --source C:\code\my-app     # binary + source in one report
zazil scan C:\code\my-app --engines gitleaks,osv         # pick engines
zazil scan C:\code\my-app --offline-deps                 # see "Privacy" below
zazil doctor                                             # which engines can run here
```

Zazil also detects the stack (Flutter, React Native, Ionic, Capacitor, Cordova, .NET MAUI, KMP, native) and records it in the report. Findings point to your own files (`uriBaseId: SOURCE`). When two engines flag the same line for the same CWE, they become one finding that lists the other in `related`.

### Installing the engines

Each engine runs as its own process. With `ZAZIL_TOOLS=auto` (the default) Zazil uses the local binary if it is on `PATH`, otherwise the engine's official Docker image, mounting your folder read-only. On Windows the simplest setup is Docker Desktop alone: nothing else to install.

| Engine | Docker image (pulled on first use) | Local install |
| --- | --- | --- |
| mobsfscan | `opensecurity/mobsfscan` | `pipx install mobsfscan --include-deps` (it needs semgrep; keep it out of Zazil's own environment, their dependencies conflict) |
| Opengrep | `zazil/opengrep:2.1.0`, built locally on first use from `src/zazil/docker/opengrep` (Opengrep publishes no official image; the build downloads the official release binary) | `irm https://raw.githubusercontent.com/opengrep/opengrep/main/install.ps1 \| iex` |
| Gitleaks | `zricethezav/gitleaks` | Binary from the [releases page](https://github.com/gitleaks/gitleaks/releases) |
| OSV-Scanner | `ghcr.io/google/osv-scanner` | Binary from the [releases page](https://github.com/google/osv-scanner/releases) |

Force one way with `--tools docker` / `--tools local` or `ZAZIL_TOOLS`, and swap an image with `ZAZIL_MOBSFSCAN_IMAGE`, `ZAZIL_OPENGREP_IMAGE`, `ZAZIL_GITLEAKS_IMAGE` or `ZAZIL_OSV_SCANNER_IMAGE`. An engine that cannot run is skipped with a message; the others still report.

Third-party and generated folders (`node_modules`, `Pods`, `Carthage`, `build`, `.dart_tool`, `.gradle`, `.kotlin`, `bin`, `obj`...) are skipped by mobsfscan and Gitleaks; known issues in dependencies are OSV-Scanner's job. A project's own `.mobsf` or `.gitleaks.toml` replaces Zazil's defaults.

### Flutter

MobSF and mobsfscan barely see Dart: in a release APK it is compiled to native code, and mobsfscan has no Dart rules. Zazil's own rules (`src/zazil/rules`, run by Opengrep) cover what Flutter apps get wrong most often:

| Area | Rules |
| --- | --- |
| Network | `badCertificateCallback` / Dio `validateCertificate` that trust every certificate, hardcoded `http://` URLs |
| Storage | secrets in `shared_preferences`, Hive boxes without `encryptionCipher`, external storage, secrets copied to the clipboard |
| Crypto | hardcoded keys (`encrypt`, `pointycastle`), static or zero IVs, MD5/SHA-1, ECB/DES/RC4, `Random()` for tokens and keys |
| Logs | secrets reaching `print`/`debugPrint`/`log` (taint tracking), Dio `LogInterceptor` outside `kDebugMode` |
| WebView | file access from file URLs, JavaScript bridges, JavaScript enabled, HTML built by interpolation |
| Code and auth | SQL built by interpolation (`sqflite`, `drift`), `local_auth` results not bound to a key |
| `ios/` | ATS exceptions (cleartext per domain, web content, TLS 1.0/1.1, no forward secrecy), `UIFileSharingEnabled` |
| `android/` | debuggable or non-minified release build in Gradle (mobsfscan already reads the manifest and network security config) |

Every finding says how to fix it, with a Dart example (in the UI under "How to fix", and as SARIF `help`). When the Dart code pins certificates, detects root/jailbreak, sets `FLAG_SECURE` or requests integrity attestation, mobsfscan's "missing protection" findings for those are dropped, since mobsfscan only looks for them in Java/Kotlin/Swift; the report says where the protection was found.

Known limit: Opengrep's Dart parser does not understand all Dart 3 syntax yet (records, `switch` expressions, `case final x?`). Files that use it are only partly analyzed; they show up as `PartialParsing` warnings in `opengrep-report.json`.

### React Native, Ionic, Capacitor and Cordova

MobSF sees the JavaScript bundle of a hybrid app but has no rules for it, and mobsfscan has only a few generic JavaScript rules (DOM XSS sinks, `eval`, cleartext URLs, Cordova `<access origin="*">`) and nothing for React Native, Capacitor or Expo. When both engines flag the same line, the report keeps one finding. Zazil's rules in `src/zazil/rules/js` (JavaScript, TypeScript, JSX/TSX) and `src/zazil/rules/hybrid` (config files) cover:

| Area | Rules |
| --- | --- |
| Storage | secrets in `AsyncStorage`, `localStorage` or Capacitor `Preferences`, MMKV without `encryptionKey`, secrets copied to the clipboard |
| Network | TLS validation turned off (`rejectUnauthorized: false`, `setServerTrustMode('nocheck')`), hardcoded `http://` URLs |
| WebView (`react-native-webview`) | file access from file URLs, `originWhitelist={['*']}`, `mixedContentMode="always"`, debugging outside `__DEV__`, `onMessage` bridges, HTML or `injectJavaScript` built by interpolation |
| Deep links | URLs from `Linking`, Capacitor `appUrlOpen`, Cordova `handleOpenURL` or route params reaching a WebView, `Linking.openURL`, `window.location` or `fetch` unchecked (taint tracking) |
| Crypto | hardcoded keys and static IVs (`crypto-js`, Node / `react-native-quick-crypto`, `node-forge`), MD5/SHA-1, ECB/DES/3DES/RC4, `Math.random()` for tokens and keys |
| Logs | secrets reaching `console.*` outside `__DEV__` (taint tracking), `redux-logger` / `axios-logger` in release |
| Code and auth | SQL built by interpolation (`expo-sqlite`, `react-native-sqlite-storage`), `eval`, `innerHTML`, `dangerouslySetInnerHTML`, Angular `bypassSecurityTrust*`, biometric prompts not bound to a key |
| Capacitor config | `cleartext`, `allowMixedContent`, `webContentsDebuggingEnabled`, remote `http://` `server.url`, `allowNavigation: ['*']` |
| Cordova `config.xml` | `<access origin="*">`, `<allow-navigation href="*">`, `AndroidInsecureFileModeEnabled`, `usesCleartextTraffic`, weak Content-Security-Policy in the app's HTML |
| Expo `app.json` / `app.config.js` | `usesCleartextTraffic`, `NSAllowsArbitraryLoads`, `allowBackup` (a managed Expo project has no manifest or Info.plist for mobsfscan to read) |

Pinning (`react-native-ssl-public-key-pinning`, `react-native-ssl-pinning`, `cordova-plugin-advanced-http`), root detection (`jail-monkey`, freeRASP, `cordova-plugin-iroot`), screenshot blocking (`expo-screen-capture`, `@capacitor-community/privacy-screen`...) and integrity checks set up from JavaScript answer mobsfscan's "missing protection" findings, as in Flutter.

npm dependencies are checked by OSV-Scanner through the lockfile (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`). A `package.json` with dependencies and no lockfile (here or in a parent folder) is reported, since its versions cannot be checked.

Opengrep skips test code (`__tests__`, `*.test.*`, `*.spec.*`, `e2e`), minified files and bundles, and the copies of the web app that Capacitor and Cordova put in the native projects (`android/app/src/main/assets/public`, `ios/App/App/public`, `platforms/`, `plugins/`, and `www/` when the app is built from `src/`). In a plain Cordova app, `www/` is the source, so only its library folders (`www/lib`, `www/resources`...) are skipped. mobsfscan skips the same folders, plus vendored, minified and `-dbg.js` files: on DVHMA that takes it from 72 findings (66 in the bundled OpenUI5 library) to 10.

Rule test cases live in `tests/fixtures/rules` (`// ruleid:` / `// ok:` annotations, `{/* ruleid: */}` in JSX, `<!-- ruleid: -->` in XML and HTML); `pytest` runs them when `opengrep` is on `PATH`, and the CI workflow (`.github/workflows/ci.yml`) runs them on every pull request with the real Opengrep release, plus a self-test of the GitHub Action.

### .NET MAUI and Xamarin

mobsfscan has no C# rules, and in a MAUI app the Android manifest is generated at build time from C# attributes, so neither it nor MobSF's source view sees most of what the app sets. Zazil's rules in `src/zazil/rules/csharp` cover:

| Area | Rules |
| --- | --- |
| Storage | secrets in `Preferences` (instead of `SecureStorage`), secrets copied to the clipboard |
| Network | `ServerCertificateCustomValidationCallback` / `ServicePointManager` / `TrustOverrideForUrl` that accept every certificate, `DangerousAcceptAnyServerCertificateValidator`, hardcoded `http://` URLs |
| Crypto | hardcoded keys and static or zero IVs (`Aes`, `AesGcm`, HMAC), MD5/SHA-1, DES/3DES/RC2/ECB, `System.Random` for tokens and codes |
| Logs | secrets reaching `Console`, `Trace`, `ILogger` or `Android.Util.Log` (taint tracking; `Debug.WriteLine` is removed from Release builds, so it is not flagged) |
| WebView | file access from file URLs, mixed content, `SetWebContentsDebuggingEnabled(true)`, JavaScript bridges, `HtmlWebViewSource` built by interpolation |
| Code and auth | SQL built by interpolation (`sqlite-net`, `Microsoft.Data.Sqlite`, EF `FromSqlRaw`), `BinaryFormatter` and Json.NET `TypeNameHandling`, `Plugin.Fingerprint` / `Plugin.Maui.Biometric` results not bound to a key |
| Android attributes | `[Application(Debuggable = true)]`, `UsesCleartextTraffic = true`, `AllowBackup = true` |
| `.csproj` | Android signing passwords written in the project file |

Certificate pinning in a validation callback (comparing the public key or thumbprint), `FLAG_SECURE` / `Plugin.Maui.ScreenSecurity`, root detection and Play Integrity / App Attest answer mobsfscan's "missing protection" findings, as in Flutter. A `.csproj` with NuGet packages and no `packages.lock.json` is reported (`RestorePackagesWithLockFile`), since OSV-Scanner cannot check unlocked versions. Opengrep skips `obj/`, `bin/` and generated C# (`*.g.cs`, `*.Designer.cs`). Findings under `Platforms/Android` and `Platforms/iOS` get that platform's MASTG tests.

### Kotlin Multiplatform

mobsfscan already reads Kotlin, but only with Android rules: the iOS code of a KMP app (`iosMain`) and the multiplatform libraries are not covered. Zazil's rules in `src/zazil/rules/kotlin` add:

| Area | Rules |
| --- | --- |
| Storage | secrets in multiplatform-settings (`Settings`, backed by SharedPreferences / NSUserDefaults), `NSUserDefaults` from `iosMain`, secrets copied to the clipboard |
| Network | Ktor Darwin `handleChallenge` that trusts every server, `hostnameVerifier { _, _ -> true }`, empty `checkServerTrusted`, hardcoded `http://` URLs |
| Crypto | hardcoded keys (cryptography-kotlin, `SecretKeySpec`), MD5/SHA-1 (cryptography-kotlin, krypto, okio), AES-ECB, `kotlin.random.Random` for tokens and codes |
| Logs | secrets reaching `println`, Napier, Kermit or `NSLog` (taint tracking), Ktor `Logging` with headers or bodies outside debug builds |
| Code and WebView | SQL built by string templates (SQLDelight driver, Room `SimpleSQLiteQuery`), `WKWebView` file access set from `iosMain` |

Each finding gets the platform of its source set: `iosMain` (and `iosArm64Main`, `appleMain`...) is iOS, `androidMain` is Android, `commonMain` is shared by both. Ktor `CertificatePinner`, `FLAG_SECURE`, jailbreak checks in `iosMain`, freeRASP and Play Integrity / App Attest count as protections.

### Privacy

Your code never leaves your machine: mobsfscan, Opengrep and Gitleaks run locally and Gitleaks runs with `--redact`, so secret values are not stored in any report. OSV-Scanner by default sends package names and versions (not code) to osv.dev. With `--offline-deps` (or the UI checkbox) it downloads the vulnerability databases instead and matches locally.

## CI

### GitHub Actions

The repository is a GitHub Action: it installs Zazil and the engines (release binaries, or `tools: docker` for the official images), scans, uploads the SARIF to code scanning, keeps the report as an artifact and writes a summary on the run page.

```yaml
# .github/workflows/zazil.yml
name: Zazil
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # upload to code scanning
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: zazil-sec/zazil@main
        with:
          path: .                # or the app's folder in a monorepo
          fail-on: high          # optional: fail on high findings
          # engines: opengrep,gitleaks
          # offline-deps: "true"
```

Code scanning on a private repository needs GitHub Advanced Security (Code Security); without it the upload step only warns, and the report is still in the run's artifacts.

### GitLab CI

`ci/gitlab/zazil.gitlab-ci.yml` runs the same scan (engines as release binaries, no Docker-in-Docker) and publishes a SAST report (merge requests and vulnerability report, GitLab Ultimate), a Code Quality report (merge requests, every tier) and the full `zazil-out/` folder. Copy it into the project and include it:

```yaml
include:
  - local: ci/zazil.gitlab-ci.yml
variables:
  ZAZIL_FAIL_ON: high
```

### In any CI

```bash
zazil scan . --fail-on high                      # exit code 3 when there is a high finding
zazil export zazil-out/<report> --format gitlab-sast -o gl-sast-report.json
zazil export zazil-out/<report> --format codequality -o gl-code-quality-report.json
```

`src/zazil/ci/install-engines.sh` installs Opengrep, Gitleaks, OSV-Scanner and mobsfscan on a Linux runner. The SARIF's `SOURCE` base carries the scanned folder's absolute `file:` URI, so code scanning maps findings to repository files even when the scanned folder is a subfolder.

## Reports

The report lands in `zazil-out\<app>-<hash>\` (or `<folder>-src-<hash>` for a source-only scan):

| File | What it is |
| --- | --- |
| `zazil-findings.json` | Normalized findings (`schema: zazil.findings/1`): rule, severity, file and lines, CWE, MASVS v2 controls, MASTG tests |
| `zazil-report.sarif` | The same findings as SARIF 2.1.0, with MASVS as a taxonomy (works with GitHub code scanning and SARIF viewers) |
| `mobsf-report.json`, `mobsf-scorecard.json` | MobSF's raw output |
| `mobsf-report.pdf` | MobSF's PDF, with `--pdf` |
| `mobsfscan-report.json`, `opengrep-report.json`, `gitleaks-report.json`, `osv-scanner-report.json` | Raw source engine output (Gitleaks redacted, Opengrep without the matched code) |

MobSF code findings point to the sources it decompiled (`uriBaseId: DECOMPILED`); pass `--source` to get findings on your own files too. MobSF's web UI is at http://127.0.0.1:8000 (default login `mobsf` / `mobsf`).

Settings come from the environment or `.env` in the current folder:

| Variable | Default | Purpose |
| --- | --- | --- |
| `MOBSF_API_KEY` | (required) | Key MobSF accepts; compose passes it to the container |
| `ZAZIL_MOBSF_URL` | `http://127.0.0.1:8000` | Where the CLI reaches MobSF |
| `MOBSF_VERSION` | `latest` | MobSF image tag |
| `MOBSF_PORT` | `8000` | Host port (bound to localhost only) |
| `ZAZIL_TOOLS` | `auto` | How source engines run: `auto`, `local` or `docker` |

Only scan apps you own or are authorized to test, such as DIVA, InsecureBankv2, DVIA or the OWASP MASTG demos.

## MASVS and MASTG mapping

- MobSF code and binary rules carry MASVS v1 ids (`MSTG-CRYPTO-2`); Zazil turns them into MASVS v2 controls and MASTG tests using the OWASP MASTG catalog.
- MobSF sections without standard ids (manifest, certificate, network security config, ATS, Mach-O checks, secrets, permissions, trackers) are mapped by our own table in `src/zazil/normalizers/mobsf.py`.
- mobsfscan rules carry MASVS v1 ids too; Gitleaks and OSV-Scanner findings map to fixed controls (see the table above), in `src/zazil/normalizers/`.
- Zazil's Opengrep rules carry their own CWE, MASVS v2 controls and MASTG tests in each rule's `metadata`.
- The OWASP data lives in `src/zazil/data/owasp_mas.json`, built offline by `scripts/build_owasp_data.py` from the official MASVS and MASTG repositories. Regenerate it when OWASP publishes new tests.

## Editions

| | Community (this repository) | Pro (coming) |
| --- | --- | --- |
| Static scan of APK, IPA and source code (MobSF, mobsfscan, Opengrep, Gitleaks, OSV-Scanner) | ✓ | ✓ |
| Findings mapped to OWASP MASVS v2, MASTG and CWE; JSON, SARIF and CI exports | ✓ | ✓ |
| Local web UI, GitHub Action and GitLab CI template | ✓ | ✓ |
| AI agents that write, build and test the fix | | ✓ |
| Desktop app | | ✓ |
| Dynamic analysis (traffic, pinning and runtime storage) | | ✓ |
| MASVS compliance report in PDF | | ✓ |
| Per-seat licenses with offline activation | | ✓ |

Community is free and open source under Apache-2.0, and it always runs on its own.

## License

Apache-2.0. MobSF is a separate GPL-3.0 project that Zazil calls over its REST API; no MobSF code is included here. mobsfscan (LGPL-3.0), Opengrep (LGPL-2.1), Gitleaks (MIT) and OSV-Scanner (Apache-2.0) run as separate processes or containers; Zazil only reads their JSON output. The rules in `src/zazil/rules` are written for Zazil (Apache-2.0); none come from the Semgrep registry.

`src/zazil/data/owasp_mas.json` contains identifiers, titles and control statements from the OWASP MASVS and MASTG, licensed [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) by the OWASP MAS project.
