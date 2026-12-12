import json
from pathlib import Path

import httpx
import pytest

from tests.test_mobsf import FakeMobSF, make_client
from zazil import cli, detect
from zazil.findings import Finding, Location, merge_across_engines
from zazil.normalizers import gitleaks, mobsfscan, osv
from zazil.scan import run_scan
from zazil.sources import parse_engines
from zazil.tools import TOOLS, ToolRun, ToolRunner, ToolSpec

FIXTURES = Path(__file__).parent / "fixtures" / "sources"


def load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class FakeRunner(ToolRunner):
    """Answers each tool with a recorded output instead of starting a process."""

    def __init__(self, outputs: dict[str, tuple[int, object]], missing: tuple[str, ...] = ()) -> None:
        super().__init__("auto")
        self.outputs = outputs
        self.missing = missing
        self.calls: list[tuple[str, list[str]]] = []

    def how(self, spec: ToolSpec) -> str | None:
        return None if spec.name in self.missing else "local"

    def run(self, spec: ToolSpec, args: list[str], folder: Path | None = None, files: dict | None = None) -> ToolRun:
        self.files = files
        self.calls.append((spec.name, args))
        if spec.name in self.missing:
            from zazil.tools import ToolError

            raise ToolError(f"{spec.display_name} is not available")
        code, data = self.outputs[spec.name]
        return ToolRun(code, json.dumps(data), "")

    def version(self, spec: ToolSpec) -> str:
        return "9.9.9"


def outputs() -> dict[str, tuple[int, object]]:
    return {
        "mobsfscan": (0, load("mobsfscan-insecurebankv2.json")),
        "opengrep": (0, load("opengrep-flutter.json")),
        "gitleaks": (0, load("gitleaks-injuredandroid.json")),
        "osv-scanner": (1, load("osv-lodash.json")),
    }


# --- normalizers ---------------------------------------------------------------


def test_mobsfscan_maps_rules_to_masvs_and_source_lines() -> None:
    items = mobsfscan.normalize(load("mobsfscan-insecurebankv2.json"), "android")
    by_rule = {}
    for f in items:
        by_rule.setdefault(f.rule_id, []).append(f)
    cbc = by_rule["mobsfscan/cbc_padding_oracle"][0]
    assert cbc.severity == "high"
    assert cbc.location.base == "SOURCE"
    assert cbc.location.path == "InsecureBankv2/app/src/main/java/com/android/insecurebankv2/CryptoClass.java"
    assert cbc.location.lines == [55, 77]
    assert cbc.cwe == ["CWE-649"]
    assert cbc.masvs == ["MASVS-CRYPTO-1"]
    assert cbc.mastg and all(t.startswith("MASTG-TEST-") for t in cbc.mastg)
    # "storage-5" style ids are understood too.
    assert by_rule["mobsfscan/android_layout_sensitive_input_keyboard_cache"][0].masvs == ["MASVS-STORAGE-2"]
    # Missing protections have no location and are informational.
    pinning = by_rule["mobsfscan/android_certificate_pinning"][0]
    assert pinning.location is None and pinning.severity == "info"
    assert pinning.masvs == ["MASVS-NETWORK-2"]
    assert all(f.masvs for f in items)


def test_mobsfscan_does_not_copy_matched_code() -> None:
    data = {
        "results": {
            "hardcoded_api_key": {
                "files": [{"file_path": "./app/Key.java", "match_lines": [3, 4], "match_string": 'key = "s3cr3t"'}],
                "metadata": {"severity": "WARNING", "masvs": "storage-14", "cwe": "CWE-798: x", "description": "Hardcoded key."},
            }
        }
    }
    (f,) = mobsfscan.normalize(data, "")
    assert "s3cr3t" not in json.dumps(f.as_dict())
    assert f.location.path == "app/Key.java" and f.location.lines == [3, 4]
    assert f.platform == "android" and f.masvs == ["MASVS-CRYPTO-2"]


def test_gitleaks_findings_are_redacted_and_mapped() -> None:
    (f,) = gitleaks.normalize(load("gitleaks-injuredandroid.json"), "android")
    assert f.rule_id == "gitleaks/gcp-api-key"
    assert f.severity == "high"
    assert f.location.path == "InjuredAndroid/app/google-services.json"
    assert f.location.lines == [24]
    assert f.cwe == ["CWE-798"] and f.masvs == ["MASVS-CRYPTO-2"]
    assert f.mastg == ["MASTG-TEST-0212"]
    (g,) = gitleaks.normalize(load("gitleaks-dvia.json"))
    assert g.severity == "medium"  # generic rule
    assert g.platform == "ios" and g.mastg == ["MASTG-TEST-0213", "MASTG-TEST-0214"]
    leak = {"RuleID": "aws-access-token", "File": "lib/main.dart", "StartLine": 3, "Secret": "AKIAXXXX", "Match": "AKIAXXXX"}
    (h,) = gitleaks.normalize([leak])
    assert "AKIA" not in json.dumps(h.as_dict())
    assert h.platform == "" and set(h.mastg) == {"MASTG-TEST-0212", "MASTG-TEST-0213", "MASTG-TEST-0214"}


def test_osv_one_finding_per_advisory_group() -> None:
    items = osv.normalize(load("osv-lodash.json"), "/work/rnlock")
    assert len(items) == 2
    top = max(items, key=lambda f: f.cvss or 0)
    assert top.rule_id == "osv-scanner/GHSA-jf85-cpcp-j695"
    assert top.severity == "high" and top.cvss == 9.1
    assert top.location.path == "package-lock.json" and top.location.base == "SOURCE"
    assert top.components == ["npm:lodash@4.17.11"]
    assert top.cwe[0] == "CWE-1395" and "CWE-1321" in top.cwe
    assert top.masvs == ["MASVS-CODE-3"]
    assert {"MASTG-TEST-0272", "MASTG-TEST-0273"} <= set(top.mastg)
    assert "CVE-2019-10744" in top.description and "Fixed in: 4.17.12" in top.description
    assert top.references[0] == "https://osv.dev/vulnerability/GHSA-jf85-cpcp-j695"


def test_osv_paths_from_docker_are_relative() -> None:
    data = {"results": [{"source": {"path": "/src/android/app/gradle.lockfile"}, "packages": []}]}
    assert osv.normalize(data) == []
    assert osv._relative("/src/android/app/gradle.lockfile", "C:/code/app") == "android/app/gradle.lockfile"
    assert osv._relative("C:\\code\\app\\pubspec.lock", "C:\\code\\app") == "pubspec.lock"


def test_merge_across_engines_keeps_most_severe() -> None:
    a = Finding("mobsfscan", "mobsfscan/hardcoded_api_key", "Key", "medium", cwe=["CWE-798"],
                location=Location("app/Key.java", "SOURCE", [3]), masvs=["MASVS-CRYPTO-2"])
    b = Finding("gitleaks", "gitleaks/aws-access-token", "AWS", "high", cwe=["CWE-798"],
                location=Location("app/Key.java", "SOURCE", [3]), masvs=["MASVS-CRYPTO-2"], mastg=["MASTG-TEST-0212"])
    c = Finding("gitleaks", "gitleaks/other", "Other", "high", cwe=["CWE-798"],
                location=Location("app/Key.java", "SOURCE", [9]))
    merged = merge_across_engines([a, b, c])
    assert [f.id for f in merged] == [b.id, c.id]
    assert b.related == [a.id]


def test_parse_engines() -> None:
    assert parse_engines(None) == ["mobsfscan", "opengrep", "gitleaks", "osv-scanner"]
    assert parse_engines("osv, secrets") == ["osv-scanner", "gitleaks"]
    assert parse_engines("dart") == ["opengrep"]
    assert parse_engines("js,deps") == ["opengrep", "osv-scanner"]
    with pytest.raises(ValueError):
        parse_engines("semgrep")


# --- detection -------------------------------------------------------------------


def test_detect_frameworks(tmp_path: Path) -> None:
    (tmp_path / "pubspec.yaml").write_text("name: demo\n")
    (tmp_path / "android" / "app").mkdir(parents=True)
    (tmp_path / "android" / "app" / "build.gradle").write_text("")
    (tmp_path / "ios" / "Runner.xcodeproj").mkdir(parents=True)
    rn = tmp_path / "rn"
    rn.mkdir()
    (rn / "package.json").write_text(json.dumps({"dependencies": {"react-native": "0.72.0"}}))
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "pubspec.yaml").write_text("")
    found = detect.detect(tmp_path)
    assert found["frameworks"] == ["flutter", "react-native"]
    assert found["platforms"] == ["android", "ios"]


def test_detect_native_android(tmp_path: Path) -> None:
    (tmp_path / "app" / "src" / "main").mkdir(parents=True)
    (tmp_path / "app" / "src" / "main" / "AndroidManifest.xml").write_text("<manifest/>")
    assert detect.detect(tmp_path) == {"frameworks": ["android"], "platforms": ["android"]}


# --- pipeline --------------------------------------------------------------------


def make_source(tmp_path: Path) -> Path:
    src = tmp_path / "InjuredAndroid"
    (src / "app" / "src" / "main").mkdir(parents=True)
    (src / "app" / "src" / "main" / "AndroidManifest.xml").write_text("<manifest/>")
    return src


def test_source_scan_writes_merged_report(tmp_path: Path) -> None:
    runner = FakeRunner(outputs())
    result = run_scan(None, make_source(tmp_path), tmp_path / "out", runner=runner)
    assert result.output_dir.name.startswith("InjuredAndroid-src-")
    doc = json.loads(result.findings_path.read_text(encoding="utf-8"))
    assert doc["target"]["kind"] == "source" and doc["target"]["platform"] == "android"
    assert [e["name"] for e in doc["engines"]] == ["mobsfscan", "opengrep", "gitleaks", "osv-scanner"]
    by_engine = doc["summary"]["by_engine"]
    assert by_engine["gitleaks"] == 1 and by_engine["osv-scanner"] == 2 and by_engine["mobsfscan"] > 10
    assert by_engine["opengrep"] > 20
    sarif = json.loads(result.sarif_path.read_text(encoding="utf-8"))
    names = [run["tool"]["driver"]["name"] for run in sarif["runs"]]
    assert names == ["mobsfscan", "Opengrep", "Gitleaks", "OSV-Scanner"]
    for name in ("mobsfscan-report.json", "opengrep-report.json", "gitleaks-report.json", "osv-scanner-report.json"):
        assert (result.output_dir / name).is_file()
    osv_args = dict(runner.calls)["osv-scanner"]
    assert "--offline-vulnerabilities" not in osv_args and osv_args[-1] == "."


def test_missing_engine_is_skipped_not_fatal(tmp_path: Path) -> None:
    runner = FakeRunner(outputs(), missing=("osv-scanner",))
    result = run_scan(None, make_source(tmp_path), tmp_path / "out", runner=runner, offline_deps=True)
    status = {e["name"]: e["status"] for e in result.engines}
    assert status == {"mobsfscan": "ok", "opengrep": "ok", "gitleaks": "ok", "osv-scanner": "skipped"}
    sarif = json.loads(result.sarif_path.read_text(encoding="utf-8"))
    assert len(sarif["runs"]) == 3


def test_offline_deps_flag(tmp_path: Path) -> None:
    runner = FakeRunner(outputs())
    run_scan(None, make_source(tmp_path), tmp_path / "out", runner=runner, engines=["osv-scanner"], offline_deps=True)
    assert "--offline-vulnerabilities" in dict(runner.calls)["osv-scanner"]


def test_binary_and_source_merge(tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04fake")
    runner = FakeRunner(outputs())
    with make_client(FakeMobSF()) as client:
        result = run_scan(client, apk, tmp_path / "out", source=make_source(tmp_path), runner=runner)
    doc = json.loads(result.findings_path.read_text(encoding="utf-8"))
    assert doc["target"]["identifier"] == "com.demo"
    assert doc["target"]["source"]["kind"] == "source"
    assert doc["summary"]["by_engine"]["mobsf"] == 1
    assert {e["name"] for e in doc["engines"]} == {"mobsf", "mobsfscan", "opengrep", "gitleaks", "osv-scanner"}


def test_cli_scans_a_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    monkeypatch.setattr(cli, "ToolRunner", lambda mode=None: FakeRunner(outputs()))
    monkeypatch.delenv("MOBSF_API_KEY", raising=False)
    code = cli.main(["scan", str(make_source(tmp_path)), "-o", str(tmp_path / "out")])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "OSV-Scanner:    2 finding(s)" in out
    assert "Security score" not in out


def test_cli_fails_when_no_engine_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "ToolRunner", lambda mode=None: FakeRunner({}, missing=tuple(TOOLS)))
    assert cli.main(["scan", str(make_source(tmp_path)), "-o", str(tmp_path / "out")]) == 1


# --- tool runner -----------------------------------------------------------------


def test_docker_command_mounts_folder_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("zazil.tools.shutil.which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setenv("ZAZIL_GITLEAKS_IMAGE", "example/gitleaks:8")
    runner = ToolRunner("auto")
    cmd = runner.command(TOOLS["gitleaks"], ["dir", "."], tmp_path)
    assert cmd[:3] == ["docker", "run", "--rm"]
    assert f"{tmp_path.resolve()}:/src:ro" in cmd
    assert "example/gitleaks:8" in cmd and cmd[-2:] == ["dir", "."]
    assert ToolRunner("local").how(TOOLS["gitleaks"]) is None


def test_engines_skip_third_party_code_unless_project_configures_them(tmp_path: Path) -> None:
    runner = FakeRunner(outputs())
    src = make_source(tmp_path)
    run_scan(None, src, tmp_path / "out", runner=runner, engines=["gitleaks"])
    assert "--config" in dict(runner.calls)["gitleaks"]
    assert "node_modules|Pods" in runner.files["gitleaks.toml"]
    (src / ".gitleaks.toml").write_text("[extend]\nuseDefault = true\n")
    runner = FakeRunner(outputs())
    run_scan(None, src, tmp_path / "out", runner=runner, engines=["gitleaks", "mobsfscan"])
    calls = dict(runner.calls)
    assert "--config" not in calls["gitleaks"] and "-c" in calls["mobsfscan"]
    assert "  - Pods/" in runner.files["mobsf.yaml"]


def test_local_command_fills_config_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("zazil.tools.shutil.which", lambda name: f"/usr/bin/{name}")
    runner = ToolRunner("local")
    cmd = runner.command(TOOLS["gitleaks"], ["--config", "{files}/g.toml"], tmp_path, tmp_path / "cfg")
    assert cmd == ["/usr/bin/gitleaks", "--config", f"{tmp_path / 'cfg'}/g.toml"]
    docker = ToolRunner("docker").command(TOOLS["gitleaks"], ["--config", "{files}/g.toml"], tmp_path, tmp_path / "cfg")
    assert docker[-2:] == ["--config", "/zazil/g.toml"] and f"{(tmp_path / 'cfg').resolve()}:/zazil:ro" in docker


# --- F3: hybrid apps -------------------------------------------------------------


def test_generated_web_dirs(tmp_path: Path) -> None:
    from zazil.sources import generated_web_dirs

    ionic = tmp_path / "apps" / "ionic"
    (ionic / "src").mkdir(parents=True)
    (ionic / "capacitor.config.ts").write_text("const config = { appId: 'x', webDir: 'dist' };\n")
    cordova = tmp_path / "cordova"
    (cordova / "www" / "lib").mkdir(parents=True)
    (cordova / "www" / "js").mkdir()
    (cordova / "config.xml").write_text("<widget/>")
    assert generated_web_dirs(tmp_path) == [
        "apps/ionic/android/app/src/main/assets/public",
        "apps/ionic/dist",
        "apps/ionic/ios/App/App/public",
        "cordova/platforms",
        "cordova/plugins",
        "cordova/www/lib",
    ]
    # A plain Cordova app's www/ is its source: only its library folders are skipped.
    assert "cordova/www" not in generated_web_dirs(tmp_path)


def test_opengrep_skips_tests_bundles_and_generated_web_app(tmp_path: Path) -> None:
    from zazil.sources import run_opengrep

    (tmp_path / "src").mkdir()
    (tmp_path / "capacitor.config.json").write_text('{"webDir": "www"}')
    runner = FakeRunner(outputs())
    run_opengrep(runner, tmp_path, "")
    (_, args), = runner.calls
    excluded = {args[i + 1] for i, arg in enumerate(args) if arg == "--exclude"}
    assert {"node_modules", "__tests__", "*.test.*", "*.min.js", "*.jsbundle", "vendor"} <= excluded
    assert {"www", "android/app/src/main/assets/public", "ios/App/App/public"} <= excluded
    configs = [args[i + 1] for i, arg in enumerate(args) if arg == "--config"]
    assert "{files}/js-webview.yaml" in configs and "{files}/hybrid-capacitor.yaml" in configs


def test_package_json_without_lockfile_is_reported(tmp_path: Path) -> None:
    from zazil.sources import npm_lockfile_findings

    deps = json.dumps({"dependencies": {"react-native": "0.76.0"}})
    (tmp_path / "package.json").write_text(deps)
    (tmp_path / "packages" / "app").mkdir(parents=True)
    (tmp_path / "packages" / "app" / "package.json").write_text(deps)
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "package.json").write_text(json.dumps({"name": "no-deps"}))
    (tmp_path / "node_modules" / "lodash").mkdir(parents=True)
    (tmp_path / "node_modules" / "lodash" / "package.json").write_text(deps)
    found = npm_lockfile_findings(tmp_path, "")
    assert sorted(f.location.path for f in found) == ["package.json", "packages/app/package.json"]
    f = found[0]
    assert f.engine == "osv-scanner" and f.severity == "low" and f.section == "dependencies"
    assert f.masvs == ["MASVS-CODE-3"] and f.cwe == ["CWE-1357"]
    assert {"MASTG-TEST-0272", "MASTG-TEST-0273"} <= set(f.mastg)
    # A lockfile at the root (workspaces) covers every package below it.
    (tmp_path / "yarn.lock").write_text("")
    assert npm_lockfile_findings(tmp_path, "") == []


def test_detect_react_native_and_capacitor(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"expo": "52.0.0"}}))
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "package.json").write_text(json.dumps({"dependencies": {"@capacitor/core": "6.0.0"}}))
    assert detect.detect(tmp_path)["frameworks"] == ["react-native", "capacitor"]


def test_mobsfscan_skips_vendored_and_generated_js(tmp_path: Path) -> None:
    import yaml

    from zazil.sources import mobsfscan_config

    app = tmp_path / "app"
    (app / "www" / "resources").mkdir(parents=True)
    (app / "config.xml").write_text("<widget/>")
    (conf,) = yaml.safe_load(mobsfscan_config(tmp_path))
    assert {"node_modules/", "vendor/", "app/www/resources/", "app/platforms/"} <= set(conf["ignore-paths"])
    assert "app/www/" not in conf["ignore-paths"]
    assert {"*.min.js", "*-dbg.js"} <= set(conf["ignore-filenames"])
    (plain,) = yaml.safe_load(mobsfscan_config())
    assert "app/www/resources/" not in plain["ignore-paths"]
