"""Helpers shared by the source-code normalizers (mobsfscan, Gitleaks, OSV-Scanner)."""

from __future__ import annotations

import re

from zazil import masvs as mas


# Kotlin Multiplatform source sets: iosMain, iosArm64Main, appleMain... are iOS code,
# androidMain is Android, and commonMain (or jvm/js/wasm) is shared by both.
_KMP_SOURCE_SET = re.compile(r"/src/(\w+?)(main|test)/")


def platform_of_path(path: str, default: str = "") -> str:
    """Best guess of the platform a source file belongs to ("" when shared, as in Dart, JS or KMP commonMain)."""
    lower = "/" + path.lower().replace("\\", "/")
    kmp = _KMP_SOURCE_SET.search(lower)
    if kmp and kmp.group(1) not in ("", "debug", "release"):
        source_set = kmp.group(1)
        if source_set.startswith(("ios", "apple", "darwin", "macos", "tvos", "watchos", "native")):
            return "ios"
        if source_set.startswith("android"):
            return "android"
        if source_set.startswith(("common", "jvm", "js", "wasm", "desktop", "nonandroid", "mobile")):
            return ""
    if "/platforms/maccatalyst/" in lower:
        return "ios"
    if "/android/" in lower or lower.endswith((".java", ".kt", ".kts", ".gradle", "androidmanifest.xml")):
        return "android"
    if any(h in lower for h in ("/ios/", ".xcodeproj/")) or lower.endswith(
        (".swift", ".m", ".mm", "podfile", "podfile.lock", "info.plist", "package.resolved")
    ):
        return "ios"
    return default


def mastg_tests(platform: str, *, v1_ids: list[str] = (), controls: list[str] = ()) -> list[str]:  # type: ignore[assignment]
    """MASTG tests for one platform, or for both when the platform is unknown or shared."""
    platforms = [platform] if platform else ["android", "ios"]
    found: list[str] = []
    for p in platforms:
        found += mas.tests_for(p, v1_ids=list(v1_ids), controls_v2=list(controls))
    return sorted(set(found))


def project_platform(platforms: list[str]) -> str:
    """The project's platform when there is only one, else "" (both, or unknown)."""
    return platforms[0] if len(platforms) == 1 else ""
