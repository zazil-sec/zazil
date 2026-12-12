"""Source folder scanning: mobsfscan and Opengrep for code, Gitleaks for secrets, OSV-Scanner for dependencies.

mobsfscan covers native code (Java, Kotlin, Swift, Objective-C) and Android XML.
Opengrep runs Zazil's own rules (``src/zazil/rules``): Dart/Flutter code,
JavaScript/TypeScript (React Native, Ionic, Capacitor, Cordova), C# (.NET MAUI,
Xamarin), Kotlin Multiplatform, hybrid app config (Capacitor, Cordova, Expo), iOS
Info.plist and Android Gradle files.

Every engine runs as its own process (local binary or Docker image, see
:mod:`zazil.tools`) over the folder, which Docker mounts read-only. Raw
outputs are kept next to the normalized findings.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from zazil import detect, ruleset
from zazil.findings import Finding, Location
from zazil.normalizers import gitleaks as gitleaks_normalizer
from zazil.normalizers import mobsfscan as mobsfscan_normalizer
from zazil.normalizers import opengrep as opengrep_normalizer
from zazil.normalizers import osv as osv_normalizer
from zazil.normalizers._source import mastg_tests, project_platform
from zazil.progress import Progress
from zazil.tools import TOOLS, ToolError, ToolRunner

ENGINES = ("mobsfscan", "opengrep", "gitleaks", "osv-scanner")
RAW_FILES = {
    "mobsfscan": "mobsfscan-report.json",
    "opengrep": "opengrep-report.json",
    "gitleaks": "gitleaks-report.json",
    "osv-scanner": "osv-scanner-report.json",
}
# Folders the engines should not descend into: third-party code (its known
# vulnerabilities are OSV-Scanner's job), build output and tool caches.
EXCLUDES = (
    "node_modules", "Pods", "Carthage", "build", "DerivedData", ".dart_tool", ".gradle",
    ".pub-cache", "bin", "obj", ".git", "zazil-out", ".kotlin", ".vs",
)


# Opengrep only: tests, stories, generated JavaScript (bundles, minified code) and
# vendored libraries, plus the copies of the web app that Capacitor and Cordova make
# inside the native projects (see generated_web_dirs).
OPENGREP_EXCLUDES = (
    "__tests__", "__mocks__", "*.test.*", "*.spec.*", "*.stories.*", "e2e", "coverage",
    ".expo", "web-build", "*.bundle", "*.jsbundle", "*.min.js", "*-dbg.js", "*.bundle.js",
    "*-bundle.js", "bower_components", "jspm_packages", "vendor", "vendors", "thirdparty",
    "third_party", "third-party", "scripts",
    # Generated C# (XAML code-behind, resource designers, source generators).
    "*.g.cs", "*.g.i.cs", "*.Designer.cs", "*.designer.cs",
)
# Folders of a plain Cordova www/ (the app's source) that by convention hold vendored
# libraries (Ionic 1 / bower lib/, OpenUI5 resources/...).
WWW_LIBRARY_DIRS = ("lib", "libs", "resources", "js/lib", "js/libs", "js/vendor")
NPM_LOCKFILES = (
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
)
_WEB_DIR = re.compile(r"""\bwebDir["']?\s*:\s*["']([^"']+)["']""")


def generated_web_dirs(root: Path) -> list[str]:
    """Folders (relative to root) of a hybrid app that hold build output or vendored code.

    Capacitor copies the built web app into android/app/src/main/assets/public and
    ios/App/App/public; Cordova keeps generated platforms in platforms/ and installed
    plugins in plugins/. Ionic builds src/ into webDir (www/ by default), which is only
    skipped when a src/ folder exists: in a plain Cordova app www/ is the source, and
    only its library folders (WWW_LIBRARY_DIRS) are skipped.
    """
    found: list[str] = []
    for folder, names in detect._walk(root):
        rel = folder.relative_to(root).as_posix()
        prefix = "" if rel == "." else rel + "/"
        has_src = (folder / "src").is_dir()
        capacitor = [n for n in names if n.startswith("capacitor.config.")]
        if capacitor:
            found += [f"{prefix}android/app/src/main/assets/public", f"{prefix}ios/App/App/public"]
            web_dir = "www"
            for name in capacitor:
                try:
                    match = _WEB_DIR.search((folder / name).read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    match = None
                if match:
                    web_dir = match.group(1).strip("./") or web_dir
            if has_src and web_dir not in ("src", ""):
                found.append(prefix + web_dir)
        if "config.xml" in names and (folder / "www").is_dir():
            found += [f"{prefix}platforms", f"{prefix}plugins"]
            if has_src:
                found.append(f"{prefix}www")
            else:
                found += [f"{prefix}www/{d}" for d in WWW_LIBRARY_DIRS if (folder / "www" / d).is_dir()]
    return sorted(set(found))


def _dependencies(package_json: Path) -> bool:
    try:
        data = json.loads(package_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and any(
        isinstance(data.get(key), dict) and data[key] for key in ("dependencies", "devDependencies")
    )


def npm_lockfile_findings(root: Path, default_platform: str = "") -> list[Finding]:
    """A finding for each package.json with dependencies but no lockfile.

    OSV-Scanner checks npm dependencies through the lockfile (package-lock.json,
    yarn.lock, pnpm-lock.yaml...); without one it cannot see which versions the app
    ships, and every install may pull different (possibly compromised) versions. A
    lockfile in a parent folder (workspaces, monorepos) counts.
    """
    findings: list[Finding] = []
    resolved_root = root.resolve()
    for folder, names in detect._walk(root):
        if "package.json" not in names or not _dependencies(folder / "package.json"):
            continue
        current = folder.resolve()
        locked = False
        while True:
            if any((current / name).is_file() for name in NPM_LOCKFILES):
                locked = True
                break
            if current == resolved_root or resolved_root not in current.parents:
                break
            current = current.parent
        if locked:
            continue
        path = (folder / "package.json").relative_to(root).as_posix()
        findings.append(
            Finding(
                engine="osv-scanner",
                rule_id="osv-scanner/zazil.npm-no-lockfile",
                title="npm dependencies not locked (no lockfile)",
                severity="low",
                description=(
                    "This package.json has dependencies but no lockfile (package-lock.json, "
                    "yarn.lock, pnpm-lock.yaml) next to it or above it. The versions the app "
                    "ships are unknown, so OSV-Scanner cannot check them for known "
                    "vulnerabilities, and each install may pull different versions."
                ),
                section="dependencies",
                platform=default_platform,
                location=Location(path, "SOURCE"),
                cwe=["CWE-1357"],
                masvs=["MASVS-CODE-3"],
                mastg=mastg_tests(default_platform, controls=["MASVS-CODE-3"]),
                references=[
                    "https://docs.npmjs.com/cli/configuring-npm/package-lock-json",
                    "https://mas.owasp.org/MASTG/tests/android/MASVS-CODE/MASTG-TEST-0272/",
                ],
                remediation=(
                    "Run npm install (or yarn / pnpm install) and commit the lockfile it "
                    "creates; install with npm ci in CI and release builds."
                ),
            )
        )
    return findings


def _package_references(csproj: Path) -> bool:
    try:
        text = csproj.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return "<PackageReference" in text


def nuget_lockfile_findings(root: Path, default_platform: str = "") -> list[Finding]:
    """A finding for each .csproj with NuGet PackageReferences but no packages.lock.json.

    OSV-Scanner checks NuGet dependencies through packages.lock.json, which .NET only
    writes when the project opts in (RestorePackagesWithLockFile). Without it the
    versions the app ships (floating versions, transitive packages) cannot be checked.
    """
    findings: list[Finding] = []
    for folder, names in detect._walk(root):
        if (folder / "packages.lock.json").is_file():
            continue
        for name in sorted(n for n in names if n.lower().endswith(".csproj")):
            if not _package_references(folder / name):
                continue
            path = (folder / name).relative_to(root).as_posix()
            findings.append(
                Finding(
                    engine="osv-scanner",
                    rule_id="osv-scanner/zazil.nuget-no-lockfile",
                    title="NuGet dependencies not locked (no packages.lock.json)",
                    severity="low",
                    description=(
                        "This project references NuGet packages but has no packages.lock.json "
                        "next to it. The exact versions the app ships (including transitive "
                        "packages) are unknown, so OSV-Scanner cannot check them for known "
                        "vulnerabilities, and each restore may pull different versions."
                    ),
                    section="dependencies",
                    platform=default_platform,
                    location=Location(path, "SOURCE"),
                    cwe=["CWE-1357"],
                    masvs=["MASVS-CODE-3"],
                    mastg=mastg_tests(default_platform, controls=["MASVS-CODE-3"]),
                    references=[
                        "https://learn.microsoft.com/nuget/consume-packages/package-references-in-project-files#locking-dependencies",
                        "https://mas.owasp.org/MASTG/tests/android/MASVS-CODE/MASTG-TEST-0272/",
                    ],
                    remediation=(
                        "Add <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile> to the "
                        "project (or Directory.Build.props), run dotnet restore and commit the "
                        "packages.lock.json it writes; restore with --locked-mode in CI."
                    ),
                    remediation_code=(
                        "<PropertyGroup>\n"
                        "  <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>\n"
                        "</PropertyGroup>"
                    ),
                )
            )
    return findings


# mobsfscan has some JavaScript rules too: keep it off vendored and generated JS.
MOBSFSCAN_VENDOR_DIRS = ("bower_components", "jspm_packages", "vendor", "thirdparty", "third_party", "third-party")
MOBSFSCAN_IGNORE_FILES = ("*.min.js", "*-dbg.js", "*.bundle.js", "*-bundle.js", "*.bundle", "*.jsbundle")


def mobsfscan_config(root: Path | None = None) -> str:
    """A .mobsf config (YAML) that skips EXCLUDES; used when the project has none.

    mobsfscan matches ignore-paths as substrings of each path, so they end with "/";
    bin/ and obj/
    (.NET output, which mobsfscan does not scan) are left out to avoid hitting folders
    such as "robin/". With ``root``, the hybrid app folders from
    :func:`generated_web_dirs` (Capacitor/Cordova copies, vendored www/ libraries) are
    skipped too. ignore-filenames are fnmatch patterns.
    """
    names = [name for name in (*EXCLUDES, *MOBSFSCAN_VENDOR_DIRS) if name not in ("bin", "obj")]
    paths = [f"{name}/" for name in names]
    if root is not None:
        paths += [f"{rel}/" for rel in generated_web_dirs(root)]
    return (
        "---\n- ignore-paths:\n"
        + "".join(f"  - {p}\n" for p in paths)
        + "  ignore-filenames:\n"
        + "".join(f"  - '{name}'\n" for name in MOBSFSCAN_IGNORE_FILES)
    )


def gitleaks_config() -> str:
    """Gitleaks' default rules plus a path allowlist for EXCLUDES; used when the project has none."""
    pattern = "|".join(re.escape(name) for name in EXCLUDES)
    return (
        "[extend]\nuseDefault = true\n\n"
        "[allowlist]\n"
        'description = "Zazil: third-party code and build output"\n'
        "paths = ['(^|/)(" + pattern + ")/']\n"
    )


@dataclass
class SourceScan:
    root: Path
    findings: list[Finding] = field(default_factory=list)
    engines: list[dict[str, Any]] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)
    detected: dict[str, Any] = field(default_factory=dict)
    # Protections found in the code (Opengrep): name -> ["file:line", ...].
    protections: dict[str, list[str]] = field(default_factory=dict)


def parse_engines(value: str | None) -> list[str]:
    if not value:
        return list(ENGINES)
    names = [n.strip().lower() for n in value.split(",") if n.strip()]
    aliases = {
        "osv": "osv-scanner", "secrets": "gitleaks", "code": "mobsfscan", "deps": "osv-scanner",
        "dart": "opengrep", "rules": "opengrep", "js": "opengrep", "javascript": "opengrep",
        "typescript": "opengrep", "csharp": "opengrep", "cs": "opengrep", "maui": "opengrep",
        "kotlin": "opengrep", "kmp": "opengrep",
    }
    names = [aliases.get(n, n) for n in names]
    unknown = [n for n in names if n not in ENGINES]
    if unknown:
        raise ValueError(f"Unknown engine(s): {', '.join(unknown)}. Choose from {', '.join(ENGINES)}")
    return list(dict.fromkeys(names))


def _json(text: str, empty: Any) -> Any:
    text = text.strip()
    if not text:
        return empty
    start = min((i for i in (text.find("{"), text.find("[")) if i >= 0), default=0)
    return json.loads(text[start:])


def run_mobsfscan(runner: ToolRunner, root: Path, default_platform: str) -> tuple[list[Finding], dict, Any]:
    spec = TOOLS["mobsfscan"]
    if (root / ".mobsf").is_file():  # the project's own config wins
        out = runner.run(spec, ["--json", "--no-fail", "."], root)
    else:
        args = ["--json", "--no-fail", "-c", "{files}/mobsf.yaml", "."]
        out = runner.run(spec, args, root, {"mobsf.yaml": mobsfscan_config(root)})
    data = _json(out.stdout, {})
    return (
        mobsfscan_normalizer.normalize(data, default_platform),
        mobsfscan_normalizer.engine_info(data, runner.how(spec) or ""),
        data,
    )


def run_opengrep(
    runner: ToolRunner, root: Path, default_platform: str
) -> tuple[list[Finding], dict, Any, dict[str, list[str]]]:
    spec = TOOLS["opengrep"]
    files = ruleset.config_files()
    # Per rule and file: give up on a slow match instead of stalling the scan.
    args = ["scan", "--json", "--quiet", "--timeout", "30", "--timeout-threshold", "3"]
    for name in files:
        args += ["--config", f"{{files}}/{name}"]
    for name in (*EXCLUDES, *OPENGREP_EXCLUDES, *generated_web_dirs(root)):
        args += ["--exclude", name]
    out = runner.run(spec, [*args, "."], root, files)
    data = _json(out.stdout, {"results": [], "errors": []})
    # The raw report keeps locations and rule metadata, not the matched code.
    for result in data.get("results") or []:
        (result.get("extra") or {}).pop("lines", None)
    items, protections = opengrep_normalizer.normalize(data, default_platform)
    info = opengrep_normalizer.engine_info(data, runner.version(spec), runner.how(spec) or "")
    if protections:
        info["protections"] = protections
    return items, info, data, protections


def suppress_answered_protections(findings: list[Finding], protections: dict[str, list[str]]) -> list[str]:
    """Drop mobsfscan "missing protection" findings for protections the code implements.

    mobsfscan looks for certificate pinning, root detection, FLAG_SECURE... in native
    code only, so a Flutter, hybrid, MAUI or KMP app that does it in Dart, JavaScript, C#
    or iosMain Kotlin is reported as missing it. Returns
    the dropped mobsfscan rule ids.
    """
    answered = {rule for name in protections for rule in ruleset.PROTECTION_SUPPRESSES.get(name, ())}
    dropped: list[str] = []
    for f in list(findings):
        rule = f.rule_id.removeprefix("mobsfscan/")
        if f.engine == "mobsfscan" and f.location is None and rule in answered:
            findings.remove(f)
            dropped.append(rule)
    return sorted(set(dropped))


def run_gitleaks(runner: ToolRunner, root: Path, default_platform: str) -> tuple[list[Finding], dict, Any]:
    spec = TOOLS["gitleaks"]
    args = ["dir", ".", "--report-format", "json", "--report-path", "-", "--redact", "--exit-code", "0"]
    args += ["--no-banner", "--log-level", "error"]
    if (root / ".gitleaks.toml").is_file():  # the project's own config wins
        out = runner.run(spec, args, root)
    else:
        out = runner.run(spec, [*args, "--config", "{files}/gitleaks.toml"], root, {"gitleaks.toml": gitleaks_config()})
    data = _json(out.stdout, [])
    return (
        gitleaks_normalizer.normalize(data, default_platform),
        gitleaks_normalizer.engine_info(runner.version(spec), runner.how(spec) or ""),
        data,
    )


def run_osv(
    runner: ToolRunner, root: Path, default_platform: str, *, offline: bool = False
) -> tuple[list[Finding], dict, Any]:
    spec = TOOLS["osv-scanner"]
    args = ["scan", "source", "--recursive", "--format", "json", "--verbosity", "error"]
    for name in EXCLUDES:
        args += ["--x-exclude", name]
    if offline:
        # Download whole vulnerability databases instead of sending the package list to osv.dev.
        args += ["--offline-vulnerabilities", "--download-offline-databases"]
    out = runner.run(spec, [*args, "."], root)
    data = _json(out.stdout, {"results": []}) if out.returncode != 128 else {"results": []}
    return (
        osv_normalizer.normalize(data, str(root.resolve()), default_platform)
        + npm_lockfile_findings(root, default_platform)
        + nuget_lockfile_findings(root, default_platform),
        osv_normalizer.engine_info(runner.version(spec), runner.how(spec) or "", offline=offline),
        data,
    )


ENGINE_STEPS = {
    "mobsfscan": "mobsfscan: native code (Kotlin, Java, Swift, Objective-C)",
    "opengrep": "Opengrep: Zazil rules (Dart, JS/TS, C#, KMP, app config)",
    "gitleaks": "Gitleaks: hardcoded secrets",
    "osv-scanner": "OSV-Scanner: vulnerable dependencies",
}


def plan_source_steps(progress: Progress, engines: list[str] | None) -> None:
    progress.add("detect", "Detect framework and app details")
    for name in engines or list(ENGINES):
        progress.add(f"engine:{name}", ENGINE_STEPS[name])


def scan_folder(
    root: Path,
    output_dir: Path,
    *,
    engines: list[str] | None = None,
    runner: ToolRunner | None = None,
    offline_deps: bool = False,
    log: Callable[[str], None] = lambda _msg: None,
    progress: Progress | None = None,
) -> SourceScan:
    runner = runner or ToolRunner()
    progress = progress or Progress()
    plan_source_steps(progress, engines)
    progress.start("detect")
    result = SourceScan(root=root, detected=detect.detect(root))
    frameworks = [detect.FRAMEWORKS[f] for f in result.detected["frameworks"]]
    platforms = ", ".join(result.detected["platforms"]) or "unknown"
    detected_text = f"{', '.join(frameworks) or 'no known mobile framework'} (platforms: {platforms})"
    log(f"Detected: {detected_text}")
    progress.done("detect", detected_text)
    default_platform = project_platform(result.detected["platforms"])

    def _opengrep_job() -> tuple[list[Finding], dict, Any]:
        items, info, raw, protections = run_opengrep(runner, root, default_platform)
        result.protections = protections
        return items, info, raw

    jobs: dict[str, tuple[str, Callable[[], tuple[list[Finding], dict, Any]]]] = {
        "mobsfscan": (
            "Scanning code with mobsfscan...",
            lambda: run_mobsfscan(runner, root, default_platform),
        ),
        "opengrep": (
            "Running Zazil rules (Dart, JS/TS, C#, Kotlin Multiplatform, app config) with Opengrep...",
            lambda: _opengrep_job(),
        ),
        "gitleaks": (
            "Looking for secrets with Gitleaks...",
            lambda: run_gitleaks(runner, root, default_platform),
        ),
        "osv-scanner": (
            "Checking dependencies with OSV-Scanner...",
            lambda: run_osv(runner, root, default_platform, offline=offline_deps),
        ),
    }
    for name in engines or list(ENGINES):
        message, job = jobs[name]
        log(message)
        step = f"engine:{name}"
        progress.start(step, message.rstrip("."))
        try:
            items, info, raw = job()
        except (ToolError, ValueError) as exc:
            log(f"  skipped: {exc}")
            progress.skip(step, str(exc))
            result.skipped[name] = str(exc)
            spec = TOOLS[name]
            result.engines.append(
                {"name": name, "display_name": spec.display_name, "url": spec.url, "status": "skipped", "error": str(exc)}
            )
            continue
        (output_dir / RAW_FILES[name]).write_text(json.dumps(raw, indent=2, ensure_ascii=False), encoding="utf-8")
        log(f"  {len(items)} finding(s)")
        progress.done(step, f"{len(items)} finding(s)", findings=len(items))
        if info.get("errors"):
            log(
                f"  warning: {info['display_name']} reported {info['errors']} error(s); results may be "
                f"incomplete (see {RAW_FILES[name]})"
            )
        result.findings += items
        result.engines.append({**info, "status": "ok", "findings": len(items)})

    dropped = suppress_answered_protections(result.findings, result.protections)
    if dropped:
        log(f"Protections found in the app code answer mobsfscan's {', '.join(dropped)}; not reported as missing")
        for info in result.engines:
            if info["name"] == "mobsfscan" and info.get("status") == "ok":
                info["suppressed"] = dropped
                info["findings"] = sum(1 for f in result.findings if f.engine == "mobsfscan")
    return result
