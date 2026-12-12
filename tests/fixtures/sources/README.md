Raw outputs used by `tests/test_sources.py`, produced by the real tools:

- `mobsfscan-insecurebankv2.json`: mobsfscan 1.2.0 over the InsecureBankv2 source tree (matched code removed).
- `gitleaks-dvia.json`, `gitleaks-injuredandroid.json`: Gitleaks 8 (`--redact`) over DVIA-v2 and InjuredAndroid.
- `osv-lodash.json`: OSV-Scanner 2.7.1 over a `package-lock.json` pinning lodash 4.17.11, matched offline
  against GitHub advisories GHSA-jf85-cpcp-j695 and GHSA-p6mc-m468-83gw (GitHub Advisory Database, CC BY 4.0).
- `opengrep-flutter.json`: Zazil's rules (`src/zazil/rules`) over `tests/fixtures/rules`, matched code removed. Recorded with
  Semgrep CE 1.189 as a stand-in for Opengrep (same engine lineage, same JSON output); rule ids carry the config-folder
  prefix that Opengrep adds.
- `opengrep-hybrid.json`: the same for the JavaScript/TypeScript and hybrid config rules (`src/zazil/rules/js`,
  `src/zazil/rules/hybrid`) over `tests/fixtures/rules/js` and `tests/fixtures/rules/hybrid`.
