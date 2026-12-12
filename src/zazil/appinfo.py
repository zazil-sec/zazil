"""What the app is: name, package or bundle id, version, SDK levels, framework.

* :func:`binary_app_info` reads MobSF's report of an APK or IPA, and finds the
  cross-platform framework from the files inside the package (``libflutter.so``,
  ``index.android.bundle``, ``cordova.js``...).
* :func:`source_app_info` reads the project's own config files: Gradle and
  ``AndroidManifest.xml``, ``Info.plist`` and ``project.pbxproj``, ``pubspec.yaml``,
  ``package.json`` and ``app.json`` (Expo), ``capacitor.config.*``, Cordova's
  ``config.xml`` and ``.csproj`` (MAUI).

Both return the same flat dict; keys that could not be found are left out. The
values are shown in the UI header and saved in the findings document's target.
"""

from __future__ import annotations

import json
import plistlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterator

from zazil import detect

# Display name of every key, in the order the UI shows them.
FIELDS = {
    "name": "App name",
    "identifier": "Package / bundle id",
    "version": "Version",
    "build": "Build",
    "platform": "Platform",
    "frameworks": "Framework",
    "android_package": "Android package",
    "ios_bundle_id": "iOS bundle id",
    "min_sdk": "Min SDK",
    "target_sdk": "Target SDK",
    "compile_sdk": "Compile SDK",
    "min_ios": "Min iOS",
    "ios_sdk": "Built with SDK",
    "language": "Language",
    "main_activity": "Main activity",
    "arch": "Architecture",
    "size": "Size",
    "permissions": "Permissions",
    "exported": "Exported components",
    "trackers": "Trackers",
    "signer": "Signed by",
    "sha256": "SHA-256",
    "package_name": "Package (pubspec / npm)",
}

FRAMEWORK_NAMES = {**detect.FRAMEWORKS, "unity": "Unity", "expo": "Expo"}

# Files inside an APK or IPA that give away the framework that built it.
BINARY_MARKERS: list[tuple[str, re.Pattern[str]]] = [
    ("flutter", re.compile(r"(^|/)(libflutter\.so|libapp\.so|Flutter\.framework/|App\.framework/|flutter_assets/)", re.I)),
    ("react-native", re.compile(r"(^|/)(index\.android\.bundle|main\.jsbundle|libreactnativejni\.so|libhermes\.so|React\.framework/|hermes\.framework/)", re.I)),
    ("capacitor", re.compile(r"(^|/)(capacitor\.config\.json|capacitor\.plugins\.json|Capacitor\.framework/)", re.I)),
    ("cordova", re.compile(r"(^|/)(www/cordova\.js|www/cordova_plugins\.js|Cordova\.framework/)", re.I)),
    ("maui", re.compile(r"(^|/)(libmonodroid\.so|libmonosgen-2\.0\.so|libxamarin-app\.so|assemblies/|Xamarin\.[A-Za-z.]+\.dll|Microsoft\.Maui[A-Za-z.]*\.dll)", re.I)),
    ("unity", re.compile(r"(^|/)(libunity\.so|UnityFramework\.framework/)", re.I)),
]


def _clean(info: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in info.items():
        if value is None or value == "" or value == [] or value == {}:
            continue
        out[key] = value
    return out


def binary_frameworks(files: list[str], report: dict[str, Any] | None = None) -> list[str]:
    """Cross-platform frameworks found from the file list of an APK or IPA."""
    found: list[str] = []
    for fw, pattern in BINARY_MARKERS:
        if any(pattern.search(f) for f in files if isinstance(f, str)):
            found.append(fw)
    # The Capacitor web app lives in assets/public; Ionic apps ship it too.
    if "capacitor" in found and "cordova" in found:
        found.remove("cordova")
    for fw in ((report or {}).get("js_analysis") or {}).get("frameworks") or []:
        name = str(fw).lower().replace(" ", "-")
        if name in FRAMEWORK_NAMES and name not in found:
            found.append(name)
    return found


def _signer(report: dict[str, Any]) -> str:
    text = ((report.get("certificate_analysis") or {}).get("certificate_info")) or ""
    match = re.search(r"X\.509 Subject:\s*(.+)", text)
    if match:
        cn = re.search(r"CN=([^,]+)", match.group(1))
        return (cn.group(1) if cn else match.group(1)).strip()
    signing = ((report.get("binary_info") or {}).get("code_signing")) or ""
    cn = re.search(r"Common Name:\s*([^,]+)", signing)
    return cn.group(1).strip() if cn else ""


def binary_app_info(report: dict[str, Any]) -> dict[str, Any]:
    """App facts from a MobSF report (APK or IPA)."""
    ios = report.get("bundle_id") is not None or "macho_analysis" in report
    files = [f for f in report.get("files") or [] if isinstance(f, str)]
    frameworks = binary_frameworks(files, report)
    trackers = report.get("trackers") or {}
    info: dict[str, Any] = {
        "name": report.get("app_name"),
        "identifier": report.get("bundle_id") if ios else report.get("package_name"),
        "version": report.get("app_version") if ios else report.get("version_name"),
        "build": report.get("build") if ios else report.get("version_code"),
        "platform": "ios" if ios else "android",
        "frameworks": frameworks or (["ios"] if ios else ["android"]),
        "size": report.get("size"),
        "sha256": report.get("sha256"),
        "signer": _signer(report),
        "trackers": trackers.get("detected_trackers") or None,
        "permissions": len(report.get("permissions") or {}) or None,
    }
    if ios:
        binary = report.get("binary_info") or {}
        info.update(
            min_ios=report.get("min_os_version"),
            ios_sdk=report.get("sdk_name"),
            language=report.get("app_type"),
            arch=" ".join(x for x in (binary.get("arch"), binary.get("bit")) if x),
        )
    else:
        exported = report.get("exported_count") or {}
        info.update(
            min_sdk=report.get("min_sdk"),
            target_sdk=report.get("target_sdk"),
            main_activity=report.get("main_activity"),
            exported=sum(v for v in exported.values() if isinstance(v, int)) or None,
        )
    return _clean(info)


# -- source folders -----------------------------------------------------------

_VAR = re.compile(r"^\$[({]([A-Za-z0-9_]+)(?::[^)}]*)?[)}]$")


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _files(root: Path) -> Iterator[tuple[Path, str]]:
    for folder, names in detect._walk(root):
        for name in names:
            yield folder / name, name


def _rank(path: Path, root: Path) -> tuple[int, int]:
    """Prefer the main app module: fewer folders deep, `app`/`src/main` over samples and tests."""
    rel = path.relative_to(root).as_posix().lower()
    penalty = 0
    if re.search(r"(^|/)(test|tests|androidtest|example|examples|sample|samples|demo|fixtures?|node_modules|pods)(/|$)", rel):
        penalty += 10
    if re.search(r"(^|/)(app|android/app|src/main|composeapp|androidapp)(/|$)", rel):
        penalty -= 2
    return penalty, rel.count("/")


def _gradle_vars(texts: list[str]) -> dict[str, str]:
    """`name = value` assignments in Gradle scripts (Capacitor's variables.gradle, ext { } blocks)."""
    found: dict[str, str] = {}
    for text in texts:
        for name, quoted, bare in re.findall(r"""^[ \t]*(?:ext\.)?(\w+)[ \t]*=[ \t]*(?:["']([^"'\n]+)["']|(\d[\w.]*))""", text, re.M):
            found.setdefault(name, quoted or bare)
    return found


def _gradle(text: str, *names: str, variables: dict[str, str] | None = None) -> str:
    """The value given to the first of these settings (literal, or a variable we can look up)."""
    for name in names:
        for match in re.finditer(
            rf"""\b{name}\b[ \t]*(?:=|\()?[ \t]*\(?[ \t]*(?:["']([^"'\n]+)["']|(\d[\w.\-]*)|([A-Za-z_][\w.]*))""", text
        ):
            quoted, number, ref = match.groups()
            if quoted or number:
                return quoted or number
            last = ref.split(".")[-1]
            if variables and last in variables:
                return variables[last]
    return ""


def _android(root: Path, gradles: list[Path], manifests: list[Path]) -> dict[str, Any]:
    info: dict[str, Any] = {}
    texts = [_read(path) for path in gradles]
    variables = _gradle_vars(texts)
    for text in texts:
        if "applicationId" not in text and "com.android.application" not in text:
            continue
        info = {
            "android_package": _gradle(text, "applicationId", variables=variables)
            or _gradle(text, "namespace", variables=variables),
            "version": _gradle(text, "versionName", variables=variables),
            "build": _gradle(text, "versionCode", variables=variables),
            "min_sdk": _gradle(text, "minSdk", "minSdkVersion", variables=variables),
            "target_sdk": _gradle(text, "targetSdk", "targetSdkVersion", variables=variables),
            "compile_sdk": _gradle(text, "compileSdk", "compileSdkVersion", variables=variables),
        }
        if info["android_package"] or info["version"]:
            break
    for path in manifests:
        try:
            tree = ET.parse(path)
        except (ET.ParseError, OSError):
            continue
        manifest = tree.getroot()
        ns = "{http://schemas.android.com/apk/res/android}"
        app = manifest.find("application")
        label = app.get(f"{ns}label", "") if app is not None else ""
        if label.startswith("@string/"):
            label = _string_resource(path.parent, label.split("/", 1)[1])
        sdk = manifest.find("uses-sdk")
        info.setdefault("android_package", "")
        info["android_package"] = info["android_package"] or manifest.get("package", "")
        info["name"] = label if label and not label.startswith("@") else ""
        info.setdefault("version", manifest.get(f"{ns}versionName", ""))
        if sdk is not None:
            info["min_sdk"] = info.get("min_sdk") or sdk.get(f"{ns}minSdkVersion", "")
            info["target_sdk"] = info.get("target_sdk") or sdk.get(f"{ns}targetSdkVersion", "")
        if app is not None:
            break
    return {k: v for k, v in info.items() if v}


def _string_resource(manifest_dir: Path, name: str) -> str:
    strings = manifest_dir / "res" / "values" / "strings.xml"
    try:
        for item in ET.parse(strings).getroot().iter("string"):
            if item.get("name") == name:
                return (item.text or "").strip()
    except (ET.ParseError, OSError):
        pass
    return ""


def _pbxproj_settings(paths: list[Path]) -> dict[str, str]:
    settings: dict[str, str] = {}
    for path in paths:
        text = _read(path)
        for key in ("PRODUCT_BUNDLE_IDENTIFIER", "MARKETING_VERSION", "CURRENT_PROJECT_VERSION",
                    "IPHONEOS_DEPLOYMENT_TARGET", "PRODUCT_NAME", "INFOPLIST_KEY_CFBundleDisplayName"):
            for value in re.findall(rf"\b{key}\s*=\s*\"?([^\";\n]+)\"?;", text):
                value = value.strip()
                # The first concrete value wins: skip variables and test targets.
                if key not in settings and "$" not in value and not value.lower().endswith(("tests", "uitests")):
                    settings[key] = value
    return settings


def _ios(plists: list[Path], pbxprojs: list[Path]) -> dict[str, Any]:
    settings = _pbxproj_settings(pbxprojs)

    def resolve(value: Any) -> str:
        if not isinstance(value, str):
            return ""
        match = _VAR.match(value.strip())
        if match:
            return settings.get(match.group(1), "")
        return "" if "$" in value else value

    for path in plists:
        try:
            data = plistlib.loads(path.read_bytes())
        except Exception:  # noqa: BLE001 - malformed or binary-but-broken plists are skipped
            continue
        if not isinstance(data, dict) or "CFBundleIdentifier" not in data and "CFBundleExecutable" not in data:
            continue
        return {
            k: v
            for k, v in {
                "name": resolve(data.get("CFBundleDisplayName")) or resolve(data.get("CFBundleName"))
                or settings.get("INFOPLIST_KEY_CFBundleDisplayName", ""),
                "ios_bundle_id": resolve(data.get("CFBundleIdentifier")) or settings.get("PRODUCT_BUNDLE_IDENTIFIER", ""),
                "version": resolve(data.get("CFBundleShortVersionString")) or settings.get("MARKETING_VERSION", ""),
                "build": resolve(data.get("CFBundleVersion")) or settings.get("CURRENT_PROJECT_VERSION", ""),
                "min_ios": resolve(data.get("MinimumOSVersion")) or settings.get("IPHONEOS_DEPLOYMENT_TARGET", ""),
            }.items()
            if v
        }
    out = {
        "name": settings.get("INFOPLIST_KEY_CFBundleDisplayName", ""),
        "ios_bundle_id": settings.get("PRODUCT_BUNDLE_IDENTIFIER", ""),
        "version": settings.get("MARKETING_VERSION", ""),
        "build": settings.get("CURRENT_PROJECT_VERSION", ""),
        "min_ios": settings.get("IPHONEOS_DEPLOYMENT_TARGET", ""),
    }
    return {k: v for k, v in out.items() if v}


def _yaml_top(text: str, key: str) -> str:
    match = re.search(rf"^{key}:\s*['\"]?([^'\"\n#]+?)['\"]?\s*(#.*)?$", text, re.M)
    return match.group(1).strip() if match else ""


def _flutter(path: Path) -> dict[str, Any]:
    text = _read(path)
    version = _yaml_top(text, "version")
    name, _, build = version.partition("+")
    return {k: v for k, v in {"package_name": _yaml_top(text, "name"), "version": name, "build": build}.items() if v}


def _json_file(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(_read(path))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _npm(package_json: Path) -> dict[str, Any]:
    data = _json_file(package_json)
    out: dict[str, Any] = {"package_name": data.get("name"), "version": data.get("version")}
    app_json = _json_file(package_json.parent / "app.json")
    expo = app_json.get("expo") if isinstance(app_json.get("expo"), dict) else None
    if expo:
        out.update(
            name=expo.get("name"),
            version=expo.get("version") or out["version"],
            ios_bundle_id=(expo.get("ios") or {}).get("bundleIdentifier"),
            android_package=(expo.get("android") or {}).get("package"),
            build=(expo.get("ios") or {}).get("buildNumber") or (expo.get("android") or {}).get("versionCode"),
            expo=True,
        )
    elif app_json:
        out["name"] = app_json.get("displayName") or app_json.get("name")
    else:
        config = _read(package_json.parent / "app.config.ts") or _read(package_json.parent / "app.config.js")
        if config:
            out.update(
                name=_js_string(config, "name"),
                ios_bundle_id=_js_string(config, "bundleIdentifier"),
                android_package=_js_string(config, "package"),
                expo=True,
            )
    return {k: v for k, v in out.items() if v}


def _js_string(text: str, key: str) -> str:
    match = re.search(rf"""\b{key}["']?\s*:\s*["']([^"']+)["']""", text)
    return match.group(1) if match else ""


def _capacitor(path: Path) -> dict[str, Any]:
    text = _read(path)
    out = {"identifier": _js_string(text, "appId"), "name": _js_string(text, "appName")}
    return {k: v for k, v in out.items() if v}


def _cordova(path: Path) -> dict[str, Any]:
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        return {}
    if not root.tag.endswith("widget"):
        return {}
    name = next((el.text for el in root if el.tag.endswith("name")), "") or ""
    out = {"identifier": root.get("id", ""), "version": root.get("version", ""), "name": name.strip()}
    return {k: v for k, v in out.items() if v}


def _xml_tag(text: str, tag: str) -> str:
    match = re.search(rf"<{tag}>\s*([^<$]+?)\s*</{tag}>", text)
    return match.group(1) if match else ""


def _maui(path: Path) -> dict[str, Any]:
    text = _read(path)
    if "<ApplicationId>" not in text:
        return {}
    min_os = re.search(r"<SupportedOSPlatformVersion[^>]*'ios'[^>]*>\s*([\d.]+)", text)
    min_android = re.search(r"<SupportedOSPlatformVersion[^>]*'android'[^>]*>\s*([\d.]+)", text)
    out = {
        "identifier": _xml_tag(text, "ApplicationId"),
        "name": _xml_tag(text, "ApplicationTitle"),
        "version": _xml_tag(text, "ApplicationDisplayVersion"),
        "build": _xml_tag(text, "ApplicationVersion"),
        "min_ios": min_os.group(1) if min_os else "",
        "min_sdk": min_android.group(1) if min_android else "",
    }
    return {k: v for k, v in out.items() if v}


def source_app_info(root: Path, detected: dict[str, Any] | None = None) -> dict[str, Any]:
    """App facts from the config files of a source folder."""
    detected = detected or detect.detect(root)
    found: dict[str, list[Path]] = {}
    for path, name in _files(root):
        lower = name.lower()
        key = (
            "gradle" if name in ("build.gradle", "build.gradle.kts", "variables.gradle", "gradle.properties")
            else "manifest" if name == "AndroidManifest.xml"
            else "plist" if name == "Info.plist"
            else "pbxproj" if lower.endswith(".xcodeproj")
            else "pubspec" if name == "pubspec.yaml"
            else "package" if name == "package.json"
            else "capacitor" if name in ("capacitor.config.json", "capacitor.config.ts", "capacitor.config.js")
            else "cordova" if name == "config.xml"
            else "csproj" if lower.endswith(".csproj")
            else None
        )
        if key == "pbxproj":
            path = path / "project.pbxproj"
            if not path.is_file():
                continue
        if key:
            found.setdefault(key, []).append(path)
    for paths in found.values():
        paths.sort(key=lambda p: _rank(p, root))

    android = _android(root, found.get("gradle", []), found.get("manifest", []))
    ios = _ios(found.get("plist", []), found.get("pbxproj", []))
    if found.get("pbxproj") and not ios.get("name") and ios:
        ios["name"] = found["pbxproj"][0].parent.stem
    # Cross-platform configs name the whole app; the native folders fill the rest.
    shared: dict[str, Any] = {}
    for path in found.get("capacitor", [])[:1]:
        shared = {**_capacitor(path), **shared}
    for path in found.get("cordova", []):
        if (cordova := _cordova(path)):
            shared = {**cordova, **shared}
            break
    for path in found.get("csproj", []):
        if (maui := _maui(path)):
            shared = {**maui, **shared}
            break
    npm: dict[str, Any] = {}
    packages = [p for p in found.get("package", []) if "plugins" not in p.relative_to(root).parts]
    for path in packages:
        if (npm := _npm(path)) and (npm.get("name") or npm.get("expo") or len(packages) == 1):
            break
    flutter = _flutter(found["pubspec"][0]) if found.get("pubspec") else {}

    frameworks = list(detected.get("frameworks", []))
    if npm.pop("expo", False) and "expo" not in frameworks:
        frameworks.append("expo")
    android_package = npm.get("android_package") or android.get("android_package")
    ios_bundle = npm.get("ios_bundle_id") or ios.get("ios_bundle_id")
    platforms = list(detected.get("platforms", []))

    info: dict[str, Any] = {
        "name": shared.get("name") or npm.get("name") or android.get("name") or ios.get("name")
        or flutter.get("package_name") or npm.get("package_name"),
        "identifier": shared.get("identifier") or android_package or ios_bundle,
        "version": shared.get("version") or flutter.get("version") or npm.get("version")
        or android.get("version") or ios.get("version"),
        "build": shared.get("build") or flutter.get("build") or npm.get("build") or android.get("build") or ios.get("build"),
        "platform": "/".join(platforms) if platforms else "",
        "frameworks": frameworks,
        "android_package": android_package,
        "ios_bundle_id": ios_bundle,
        "min_sdk": shared.get("min_sdk") or android.get("min_sdk"),
        "target_sdk": android.get("target_sdk"),
        "compile_sdk": android.get("compile_sdk"),
        "min_ios": shared.get("min_ios") or ios.get("min_ios"),
        "package_name": flutter.get("package_name") or npm.get("package_name"),
    }
    # Only show the per-platform ids when they add something.
    for key in ("android_package", "ios_bundle_id"):
        if info.get(key) == info.get("identifier"):
            info.pop(key)
    if info.get("package_name") == info.get("name"):
        info.pop("package_name")
    return _clean(info)


def merge(binary: dict[str, Any], source: dict[str, Any]) -> dict[str, Any]:
    """Binary facts win (they are what ships); the source fills the gaps and adds frameworks."""
    out = {**source, **binary}
    frameworks = [f for f in binary.get("frameworks", []) if f not in ("android", "ios")]
    for fw in source.get("frameworks", []):
        if fw not in frameworks:
            frameworks.append(fw)
    out["frameworks"] = frameworks or binary.get("frameworks") or source.get("frameworks") or []
    return _clean(out)


def describe(info: dict[str, Any]) -> list[tuple[str, str]]:
    """(label, text) pairs in display order, for the CLI and the UI."""
    rows: list[tuple[str, str]] = []
    for key, label in FIELDS.items():
        value = info.get(key)
        if value in (None, "", []):
            continue
        if key == "frameworks":
            value = ", ".join(FRAMEWORK_NAMES.get(f, f) for f in value)
        elif key == "platform":
            value = str(value).replace("android", "Android").replace("ios", "iOS")
        rows.append((label, str(value)))
    return rows
