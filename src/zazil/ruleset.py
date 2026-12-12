"""Zazil's own Opengrep rules (``src/zazil/rules``), written for this project.

The rules are YAML files in Opengrep's (Semgrep-compatible) format, grouped by
language or platform: ``dart/`` for Flutter code, ``js/`` for JavaScript and
TypeScript (React Native, Ionic, Capacitor, Cordova), ``csharp/`` for .NET MAUI and
Xamarin (C# code, [Application] attributes and .csproj files), ``kotlin/`` for Kotlin
Multiplatform (commonMain and iosMain code), ``hybrid/`` for hybrid app config
(capacitor.config, Cordova config.xml, Expo app.json), ``ios/`` for Info.plist and
``android/`` for Gradle files. No rule comes from the Semgrep registry.

Each finding rule carries in ``metadata``: ``title``, ``severity`` (high, medium,
low, info), ``cwe``, ``masvs`` (v2 controls), ``mastg`` (tests per platform),
``references``, ``fix`` and ``fix-example``. Rules with ``metadata.kind:
protection`` are not findings: they record that the code implements a protection
(certificate pinning, root detection...) that mobsfscan only looks for in
Java/Kotlin/Swift, see :data:`PROTECTION_SUPPRESSES`. ``dart/``, ``js/``, ``csharp/`` and
``kotlin/`` have them.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

RULES_DIR = Path(__file__).parent / "rules"
_ID = re.compile(r"^\s*-\s+id:\s*([\w.-]+)\s*$", re.MULTILINE)

# Protection found by a Zazil rule -> mobsfscan "missing protection" rules it answers.
PROTECTION_SUPPRESSES: dict[str, tuple[str, ...]] = {
    "certificate-pinning": ("android_ssl_pinning", "android_certificate_pinning", "ios_cert_pinning"),
    "screenshot-prevention": ("android_prevent_screenshot",),
    "root-detection": ("android_root_detection", "ios_jailbreak_detect", "ios_detect_jailbreak_check"),
    "device-integrity": ("android_safetynet", "android_safetynet_api"),
}


def rule_files() -> list[Path]:
    return sorted(RULES_DIR.glob("*/*.yaml"))


def config_files() -> dict[str, str]:
    """{file name: YAML text} for every rule file, flattened (``dart/network.yaml`` -> ``dart-network.yaml``)."""
    return {
        f"{path.parent.name}-{path.name}": path.read_text(encoding="utf-8") for path in rule_files()
    }


@lru_cache(maxsize=1)
def rule_ids() -> tuple[str, ...]:
    ids: list[str] = []
    for path in rule_files():
        ids += _ID.findall(path.read_text(encoding="utf-8"))
    # Longest first, so suffix matching picks the most specific id.
    return tuple(sorted(ids, key=len, reverse=True))


def resolve_rule_id(check_id: str) -> str:
    """Opengrep prefixes rule ids with the config file's folder; strip it back to our id."""
    for rule_id in rule_ids():
        if check_id == rule_id or check_id.endswith("." + rule_id):
            return rule_id
    return check_id
