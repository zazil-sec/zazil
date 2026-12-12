"""Detect which mobile frameworks a source folder uses.

Looks at a few marker files only (no code is parsed), so it is fast on large
trees. Build output and dependency folders are skipped.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "Pods", "build", ".gradle", ".dart_tool", ".idea",
    ".vscode", "DerivedData", "bin", "obj", ".venv", "venv", "__pycache__", "zazil-out", ".expo",
    ".kotlin", ".vs",
}
MAX_DEPTH = 6

# Framework id -> display name.
FRAMEWORKS = {
    "flutter": "Flutter",
    "react-native": "React Native",
    "ionic": "Ionic",
    "capacitor": "Capacitor",
    "cordova": "Cordova",
    "maui": ".NET MAUI / Xamarin",
    "kmp": "Kotlin Multiplatform",
    "android": "Android (native)",
    "ios": "iOS (native)",
}


# A Gradle build script that applies the Kotlin Multiplatform plugin (Kotlin DSL,
# Groovy DSL or a version catalog alias).
KMP_MARKERS = re.compile(
    r"""kotlin\(\s*["']multiplatform["']\s*\)|org\.jetbrains\.kotlin\.multiplatform|kotlin-multiplatform"""
    r"""|plugins\.kotlin\.?multiplatform|kotlinMultiplatform\s*\{|\bkotlin\s*\{[^}]*\b(iosArm64|iosX64|iosSimulatorArm64|androidTarget)\b""",
    re.IGNORECASE,
)


def _walk(root: Path):
    root_depth = len(root.parts)
    for current, dirs, files in os.walk(root):
        depth = len(Path(current).parts) - root_depth
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")] if depth < MAX_DEPTH else []
        # Xcode project bundles are folders: report them as files.
        bundles = [d for d in dirs if d.endswith((".xcodeproj", ".xcworkspace"))]
        yield Path(current), files + bundles


def _package_json(path: Path) -> set[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    deps: set[str] = set()
    for key in ("dependencies", "devDependencies", "peerDependencies"):
        if isinstance(data.get(key), dict):
            deps.update(data[key])
    found: set[str] = set()
    if "react-native" in deps or "expo" in deps:
        found.add("react-native")
    if any(d.startswith("@ionic/") for d in deps):
        found.add("ionic")
    if any(d.startswith("@capacitor/") for d in deps):
        found.add("capacitor")
    if "cordova-android" in deps or "cordova-ios" in deps:
        found.add("cordova")
    return found


def detect(root: Path) -> dict[str, object]:
    """{"frameworks": [...], "platforms": [...]} for a source folder."""
    found: set[str] = set()
    platforms: set[str] = set()
    for folder, names in _walk(root):
        for name in names:
            lower = name.lower()
            path = folder / name
            if name == "pubspec.yaml":
                found.add("flutter")
            elif name == "package.json":
                found |= _package_json(path)
            elif name in ("capacitor.config.json", "capacitor.config.ts"):
                found.add("capacitor")
            elif name == "config.xml" and (folder / "www").is_dir():
                found.add("cordova")
            elif lower.endswith(".csproj"):
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    text = ""
                if "UseMaui" in text or "Xamarin" in text or "-android" in text or "-ios" in text:
                    found.add("maui")
            elif name in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"):
                platforms.add("android")
                if name.startswith("build."):
                    try:
                        text = path.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        text = ""
                    if KMP_MARKERS.search(text):
                        found.add("kmp")
            elif name == "AndroidManifest.xml":
                platforms.add("android")
            elif lower.endswith((".xcodeproj", ".xcworkspace")) or name in ("Podfile", "Package.swift", "Info.plist"):
                platforms.add("ios")
    native = {"android", "ios"} & platforms
    if not found:
        found |= native
    return {
        "frameworks": sorted(found, key=list(FRAMEWORKS).index),
        "platforms": sorted(native),
    }
