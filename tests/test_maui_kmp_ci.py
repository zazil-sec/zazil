"""F4: .NET MAUI / Xamarin and Kotlin Multiplatform support, and the CI exports."""

import json
from pathlib import Path

import pytest

from tests.test_sources import FakeRunner, make_source, outputs
from zazil import cli, detect
from zazil.export import to_codequality, to_gitlab_sast
from zazil.findings import Finding, Location, findings_document, to_sarif
from zazil.normalizers import opengrep
from zazil.normalizers._source import platform_of_path
from zazil.scan import run_scan
from zazil.sources import OPENGREP_EXCLUDES, nuget_lockfile_findings, parse_engines


def test_detect_maui(tmp_path: Path) -> None:
    app = tmp_path / "MauiApp"
    app.mkdir()
    (app / "MauiApp.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net9.0-android;net9.0-ios'
        "</TargetFrameworks><UseMaui>true</UseMaui></PropertyGroup></Project>"
    )
    (app / "obj" / "Debug").mkdir(parents=True)
    assert detect.detect(tmp_path)["frameworks"] == ["maui"]


@pytest.mark.parametrize(
    "script",
    [
        'plugins {\n    kotlin("multiplatform")\n}\n',
        "plugins {\n    alias(libs.plugins.kotlinMultiplatform)\n}\n",
        "plugins {\n    alias(libs.plugins.kotlin.multiplatform)\n}\n",
        'plugins { id("org.jetbrains.kotlin.multiplatform") version "2.2.0" }\n',
    ],
)
def test_detect_kmp(tmp_path: Path, script: str) -> None:
    (tmp_path / "shared").mkdir()
    (tmp_path / "shared" / "build.gradle.kts").write_text(script)
    (tmp_path / "iosApp" / "iosApp.xcodeproj").mkdir(parents=True)
    found = detect.detect(tmp_path)
    assert found["frameworks"] == ["kmp"] and found["platforms"] == ["android", "ios"]


def test_plain_android_kotlin_is_not_kmp(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "build.gradle.kts").write_text('plugins { id("com.android.application"); kotlin("android") }\n')
    assert detect.detect(tmp_path)["frameworks"] == ["android"]


@pytest.mark.parametrize(
    ("path", "platform"),
    [
        ("shared/src/commonMain/kotlin/Api.kt", ""),
        ("shared/src/iosMain/kotlin/Keychain.kt", "ios"),
        ("shared/src/iosArm64Main/kotlin/X.kt", "ios"),
        ("shared/src/appleMain/kotlin/X.kt", "ios"),
        ("shared/src/androidMain/kotlin/X.kt", "android"),
        ("composeApp/src/commonTest/kotlin/X.kt", ""),
        ("app/src/main/java/com/demo/Main.kt", "android"),
        ("MauiApp/Platforms/Android/MainApplication.cs", "android"),
        ("MauiApp/Platforms/iOS/AppDelegate.cs", "ios"),
        ("MauiApp/Platforms/MacCatalyst/AppDelegate.cs", "ios"),
        ("MauiApp/Services/ApiClient.cs", ""),
    ],
)
def test_platform_of_kmp_source_sets_and_maui_folders(path: str, platform: str) -> None:
    assert platform_of_path(path) == platform


def test_opengrep_kotlin_and_csharp_findings_are_code_with_their_platform() -> None:
    meta = {
        "title": "Hardcoded cleartext HTTP URL", "severity": "medium", "cwe": ["CWE-319"],
        "masvs": ["MASVS-NETWORK-1"], "mastg": {"android": ["MASTG-TEST-0233"], "ios": ["MASTG-TEST-0321"]},
        "references": ["https://example.org"], "fix": "Use https", "fix-example": "x",
    }
    output = {"results": [
        {"check_id": "zazil.kotlin.cleartext-http-url", "path": "shared/src/iosMain/kotlin/Api.kt",
         "start": {"line": 3}, "end": {"line": 3}, "extra": {"metadata": meta, "message": "m", "severity": "WARNING"}},
        {"check_id": "zazil.csharp.cleartext-http-url", "path": "MauiApp/Services/Api.cs",
         "start": {"line": 8}, "end": {"line": 8}, "extra": {"metadata": meta, "message": "m", "severity": "WARNING"}},
    ]}
    items, _ = opengrep.normalize(output)
    kt, cs = sorted(items, key=lambda f: f.rule_id, reverse=True)
    assert kt.section == "code" and kt.platform == "ios" and kt.mastg == ["MASTG-TEST-0321"]
    assert cs.section == "code" and cs.platform == "" and cs.mastg == ["MASTG-TEST-0233", "MASTG-TEST-0321"]


def test_csproj_without_lockfile_is_reported(tmp_path: Path) -> None:
    locked, unlocked, empty = tmp_path / "Locked", tmp_path / "App", tmp_path / "NoPackages"
    for folder in (locked, unlocked, empty):
        folder.mkdir()
    ref = '<Project><ItemGroup><PackageReference Include="sqlite-net-pcl" Version="1.9.*" /></ItemGroup></Project>'
    (locked / "Locked.csproj").write_text(ref)
    (locked / "packages.lock.json").write_text("{}")
    (unlocked / "App.csproj").write_text(ref)
    (empty / "NoPackages.csproj").write_text("<Project />")
    (finding,) = nuget_lockfile_findings(tmp_path)
    assert finding.location.path == "App/App.csproj" and finding.masvs == ["MASVS-CODE-3"]
    assert "RestorePackagesWithLockFile" in finding.remediation_code


def test_generated_csharp_is_skipped() -> None:
    assert {"*.g.cs", "*.Designer.cs"} <= set(OPENGREP_EXCLUDES)


def test_engine_aliases() -> None:
    assert parse_engines("csharp,kotlin") == ["opengrep"]
    assert parse_engines("maui,kmp,gitleaks") == ["opengrep", "gitleaks"]


def _items() -> list[Finding]:
    return [
        Finding("opengrep", "opengrep/zazil.csharp.sql-injection", "SQL injection", "high",
                location=Location("Data/Repo.cs", "SOURCE", [12, 13]), cwe=["CWE-89"], masvs=["MASVS-CODE-4"],
                remediation="Use parameters", references=["https://example.org/sql"]),
        Finding("opengrep", "opengrep/zazil.kotlin.weak-hash", "Weak hash", "medium",
                location=Location("shared/src/commonMain/kotlin/H.kt", "SOURCE", [4]), cwe=["CWE-327"]),
        Finding("mobsfscan", "mobsfscan/android_ssl_pinning", "No pinning", "info"),
        Finding("mobsf", "mobsf/x", "Decompiled", "low", location=Location("com/a/B.java", "DECOMPILED", [1])),
    ]


def test_sarif_source_base_points_to_the_scanned_folder(tmp_path: Path) -> None:
    engines = [{"name": "opengrep", "display_name": "Opengrep", "status": "ok"}]
    sarif = to_sarif(_items(), target_name="demo", engines=engines, source_root=str(tmp_path))
    base = sarif["runs"][0]["originalUriBaseIds"]["SOURCE"]
    assert base["uri"] == tmp_path.resolve().as_uri() + "/"
    without = to_sarif(_items(), target_name="demo", engines=engines)
    assert "uri" not in without["runs"][0]["originalUriBaseIds"]["SOURCE"]


def test_source_scan_sarif_has_source_uri(tmp_path: Path) -> None:
    result = run_scan(None, make_source(tmp_path), tmp_path / "out", runner=FakeRunner(outputs()))
    sarif = json.loads(result.sarif_path.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["originalUriBaseIds"]["SOURCE"]["uri"].endswith("/InjuredAndroid/")


def test_gitlab_sast_report() -> None:
    doc = findings_document(_items(), target={"kind": "source"}, engines=[])
    report = to_gitlab_sast(doc, path_prefix="apps/mobile/")
    assert report["version"].startswith("15.") and report["scan"]["type"] == "sast"
    assert report["scan"]["status"] == "success" and "T" in report["scan"]["start_time"]
    vulns = report["vulnerabilities"]
    assert len(vulns) == 2  # only findings on the scanned source
    sql = vulns[0]
    assert sql["severity"] == "High" and sql["location"] == {
        "file": "apps/mobile/Data/Repo.cs", "start_line": 12, "end_line": 13,
    }
    assert {"type": "cwe", "name": "CWE-89", "value": "89", "url": "https://cwe.mitre.org/data/definitions/89.html"} in sql["identifiers"]
    assert any(i["type"] == "owasp_masvs" for i in sql["identifiers"]) and sql["solution"] == "Use parameters"
    assert len({v["id"] for v in vulns}) == 2


def test_codequality_report() -> None:
    doc = findings_document(_items(), target={"kind": "source"}, engines=[])
    issues = to_codequality(doc)
    assert [i["severity"] for i in issues] == ["critical", "major"]
    assert issues[0]["location"] == {"path": "Data/Repo.cs", "lines": {"begin": 12}}
    assert "MASVS-CODE-4" in issues[0]["description"] and len(issues[0]["fingerprint"]) == 32


def test_cli_fail_on_and_export(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    monkeypatch.setattr(cli, "ToolRunner", lambda mode=None: FakeRunner(outputs()))
    monkeypatch.delenv("MOBSF_API_KEY", raising=False)
    source, out = make_source(tmp_path), tmp_path / "out"
    assert cli.main(["scan", str(source), "-o", str(out), "--fail-on", "high"]) == 3
    assert "--fail-on" in capsys.readouterr().err
    assert cli.main(["scan", str(source), "-o", str(out), "--engines", "osv", "--fail-on", "high"]) == 3
    assert cli.main(["scan", str(source), "-o", str(out), "--engines", "osv"]) == 0
    (report,) = [p for p in out.iterdir() if p.is_dir()]
    target = tmp_path / "gl-sast-report.json"
    assert cli.main(["export", str(report), "--format", "gitlab-sast", "-o", str(target)]) == 0
    assert json.loads(target.read_text(encoding="utf-8"))["scan"]["type"] == "sast"
    capsys.readouterr()
    assert cli.main(["export", str(report), "--format", "codequality"]) == 0
    assert isinstance(json.loads(capsys.readouterr().out), list)
    assert cli.main(["export", str(tmp_path / "missing"), "--format", "codequality"]) == 2


def test_ci_files_are_valid() -> None:
    import yaml

    root = Path(__file__).parent.parent
    action = yaml.safe_load((root / "action.yml").read_text(encoding="utf-8"))
    assert action["runs"]["using"] == "composite" and {"path", "fail-on", "upload-sarif"} <= set(action["inputs"])
    gitlab = yaml.safe_load((root / "ci" / "gitlab" / "zazil.gitlab-ci.yml").read_text(encoding="utf-8"))
    assert gitlab["zazil"]["artifacts"]["reports"] == {"sast": "gl-sast-report.json", "codequality": "gl-code-quality-report.json"}
    assert (root / "src" / "zazil" / "ci" / "install-engines.sh").is_file()
