"""Zazil's own Opengrep rules (src/zazil/rules), their normalizer and the Opengrep runner."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from zazil import masvs as mas
from zazil import ruleset
from zazil.findings import SEVERITIES, Finding, to_sarif
from zazil.normalizers import opengrep
from zazil.sources import suppress_answered_protections
from zazil.tools import TOOLS, ToolRunner

HERE = Path(__file__).parent
RULE_CASES = HERE / "fixtures" / "rules"
OUTPUT = json.loads((HERE / "fixtures" / "sources" / "opengrep-flutter.json").read_text(encoding="utf-8"))


def all_rules() -> list[dict]:
    rules = []
    for path in ruleset.rule_files():
        for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]:
            rules.append({**rule, "_file": path})
    return rules


# --- rule catalog ------------------------------------------------------------------


def test_rule_ids_are_unique_and_namespaced() -> None:
    rules = all_rules()
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids)) == len(ruleset.rule_ids())
    for rule in rules:
        assert rule["id"].startswith(f"zazil.{rule['_file'].parent.name}."), rule["id"]


@pytest.mark.parametrize("rule", [r for r in all_rules() if r.get("metadata", {}).get("kind") != "protection"], ids=lambda r: r["id"])
def test_every_finding_rule_is_mapped_and_has_a_fix(rule: dict) -> None:
    meta = rule["metadata"]
    assert meta["title"] and meta["severity"] in SEVERITIES
    assert meta["cwe"] and all(re.fullmatch(r"CWE-\d+", c) for c in meta["cwe"])
    assert meta["masvs"] and all(mas.is_control(c) for c in meta["masvs"])
    known_tests = mas.tests()
    for platform, tests in meta["mastg"].items():
        assert platform in ("android", "ios")
        for test in tests:
            assert test in known_tests and known_tests[test]["platform"] == platform, test
    assert meta["references"] and meta["fix"] and meta["fix-example"]
    assert meta.get("platform", "android") in ("android", "ios")


def test_protection_rules_answer_mobsfscan_checks() -> None:
    provided = {r["metadata"]["provides"] for r in all_rules() if r.get("metadata", {}).get("kind") == "protection"}
    assert provided == set(ruleset.PROTECTION_SUPPRESSES)


def test_rule_ids_are_resolved_from_prefixed_check_ids() -> None:
    assert ruleset.resolve_rule_id("tmp.zazil-tool-x.zazil.dart.weak-hash") == "zazil.dart.weak-hash"
    assert ruleset.resolve_rule_id("zazil.dart.protection.root-detection") == "zazil.dart.protection.root-detection"
    assert ruleset.resolve_rule_id("something.else") == "something.else"
    assert set(ruleset.config_files()) >= {"dart-network.yaml", "ios-info-plist.yaml", "android-gradle.yaml"}


# --- rules against the annotated test cases (needs opengrep on PATH) ---------------

ANNOTATION = re.compile(r"(ruleid|ok):\s*([\w., -]+?)\s*(-->|\*/\}?)?\s*$")


@pytest.mark.skipif(shutil.which("opengrep") is None, reason="opengrep is not installed")
def test_rules_match_annotated_cases(tmp_path: Path) -> None:
    # Copied out of tests/: Opengrep skips test folders by default.
    cases = tmp_path / "cases"
    shutil.copytree(RULE_CASES, cases)
    args = ["opengrep", "scan", "--json", "--quiet"]
    for path in ruleset.rule_files():
        args += ["--config", str(path)]
    proc = subprocess.run([*args, "."], cwd=cases, capture_output=True, text=True, encoding="utf-8")
    data = json.loads(proc.stdout)
    assert not data["errors"], data["errors"]
    starts, spans = set(), set()
    for r in data["results"]:
        rule_id = ruleset.resolve_rule_id(r["check_id"])
        starts.add((r["path"], r["start"]["line"], rule_id))
        spans |= {(r["path"], line, rule_id) for line in range(r["start"]["line"], r["end"]["line"] + 1)}
    wrong = []
    for path in cases.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(cases).as_posix()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            match = ANNOTATION.search(line)
            if not match:
                continue
            for rule_id in (x.strip() for x in match.group(2).split(",")):
                key = (rel, number + 1, rule_id)
                expected = match.group(1) == "ruleid"
                if expected != (key in (starts if expected else spans)):
                    wrong.append(f"{match.group(1)} {rule_id} at {rel}:{number + 1}")
    assert not wrong, wrong


# --- normalizer ----------------------------------------------------------------------


def test_normalizer_maps_metadata_and_keeps_protections_apart() -> None:
    items, protections = opengrep.normalize(OUTPUT, "")
    by_rule = {}
    for f in items:
        by_rule.setdefault(f.rule_id, []).append(f)
    (tls,) = by_rule["opengrep/zazil.dart.tls-trust-all-certificates"]
    assert tls.severity == "high" and tls.cwe == ["CWE-295"] and tls.masvs == ["MASVS-NETWORK-1"]
    assert tls.mastg == ["MASTG-TEST-0282", "MASTG-TEST-0396"]  # Dart is shared: both platforms
    assert tls.location.path == "dart/network.dart" and tls.location.base == "SOURCE"
    assert 9 in tls.location.lines and tls.section == "code" and tls.platform == ""
    assert "SecurityContext" in tls.remediation_code and tls.remediation.startswith("Remove the callback")
    (ats,) = by_rule["opengrep/zazil.ios.ats-insecure-http-exception"]
    assert ats.platform == "ios" and ats.mastg == ["MASTG-TEST-0322"] and ats.section == "config"
    assert by_rule["opengrep/zazil.dart.webview-javascript-enabled"][0].severity == "info"
    assert set(protections) == {"certificate-pinning", "screenshot-prevention", "root-detection"}
    assert protections["root-detection"] == ["dart/protections.dart:17"]
    assert not any("protection" in f.rule_id for f in items)
    # The matched code is never copied.
    assert "DVMA_hardcoded16" not in json.dumps([f.as_dict() for f in items])


def test_platform_specific_rule_on_shared_dart_keeps_its_platform() -> None:
    items, _ = opengrep.normalize(OUTPUT, "")
    (ext,) = [f for f in items if f.rule_id.endswith("external-storage")]
    assert ext.platform == "android" and ext.mastg == ["MASTG-TEST-0200", "MASTG-TEST-0202"]


def test_sarif_rule_carries_the_fix() -> None:
    items, _ = opengrep.normalize(OUTPUT, "")
    engines = [opengrep.engine_info(OUTPUT, "2.1.0", "local") | {"status": "ok"}]
    sarif = to_sarif(items, target_name="app", engines=engines)
    rules = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    help_ = rules["opengrep/zazil.dart.sql-injection"]["help"]
    assert "whereArgs" in help_["text"] and "```" in help_["markdown"]
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "Opengrep"


def test_dart_protections_answer_mobsfscan_missing_checks() -> None:
    missing = Finding("mobsfscan", "mobsfscan/android_ssl_pinning", "No pinning", "info")
    screenshot = Finding("mobsfscan", "mobsfscan/android_prevent_screenshot", "No FLAG_SECURE", "info")
    other = Finding("mobsfscan", "mobsfscan/android_tapjacking", "Tapjacking", "info")
    findings = [missing, screenshot, other]
    dropped = suppress_answered_protections(findings, {"certificate-pinning": ["lib/net.dart:3"]})
    assert dropped == ["android_ssl_pinning"]
    assert findings == [screenshot, other]
    assert suppress_answered_protections(findings, {}) == []


# --- runner ----------------------------------------------------------------------------


def test_opengrep_image_is_built_when_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("zazil.tools.shutil.which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.delenv("ZAZIL_OPENGREP_IMAGE", raising=False)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 1 if cmd[1:3] == ["image", "inspect"] else 0, "", "")

    monkeypatch.setattr("zazil.tools.subprocess.run", fake_run)
    cmd = ToolRunner("auto").command(TOOLS["opengrep"], ["scan", "."], tmp_path)
    assert calls[0][:3] == ["docker", "image", "inspect"]
    build = calls[1]
    assert build[:4] == ["docker", "build", "-t", "zazil/opengrep:2.1.0"]
    assert "OPENGREP_VERSION=v2.1.0" in build and Path(build[-1]).joinpath("Dockerfile").is_file()
    assert cmd[:3] == ["docker", "run", "--rm"] and "zazil/opengrep:2.1.0" in cmd

    # An image given by the user is used as is.
    calls.clear()
    monkeypatch.setenv("ZAZIL_OPENGREP_IMAGE", "example/opengrep:1")
    cmd = ToolRunner("docker").command(TOOLS["opengrep"], ["scan", "."], tmp_path)
    assert calls == [] and "example/opengrep:1" in cmd


def test_timed_out_container_is_removed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from zazil.tools import ToolError

    monkeypatch.setattr("zazil.tools.shutil.which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setenv("ZAZIL_OPENGREP_IMAGE", "example/opengrep:1")
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs.get("timeout")))
        if cmd[:2] == ["docker", "run"]:
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("zazil.tools.subprocess.run", fake_run)
    with pytest.raises(ToolError, match="timed out after 600 s"):
        ToolRunner("docker").run(TOOLS["opengrep"], ["scan", "."], tmp_path)
    run_cmd, limit = calls[0]
    name = run_cmd[run_cmd.index("--name") + 1]
    assert limit == 600 and name.startswith("zazil-opengrep-")
    assert calls[1][0] == ["docker", "rm", "-f", name]


# --- F3: JavaScript / TypeScript and hybrid app config ---------------------------------

HYBRID = json.loads((HERE / "fixtures" / "sources" / "opengrep-hybrid.json").read_text(encoding="utf-8"))


def test_js_and_hybrid_rules_are_loaded() -> None:
    files = set(ruleset.config_files())
    assert {"js-storage.yaml", "js-webview.yaml", "js-deeplinks.yaml", "hybrid-capacitor.yaml"} <= files
    assert ruleset.resolve_rule_id("zazil.zazil.hybrid.capacitor-cleartext") == "zazil.hybrid.capacitor-cleartext"


def test_js_findings_are_mapped() -> None:
    items, protections = opengrep.normalize(HYBRID, "")
    by_rule = {}
    for f in items:
        by_rule.setdefault(f.rule_id.removeprefix("opengrep/"), []).append(f)
    (storage,) = by_rule["zazil.js.async-storage-sensitive-data"]
    assert storage.location.path == "js/storage.tsx" and storage.section == "code"
    assert storage.location.lines[:4] == [9, 11, 13, 15]
    assert storage.cwe == ["CWE-312", "CWE-922"] and storage.masvs == ["MASVS-STORAGE-1"]
    assert storage.mastg == ["MASTG-TEST-0207", "MASTG-TEST-0300"]  # shared JS: both platforms
    assert "react-native-keychain" in storage.remediation_code
    (deeplink,) = by_rule["zazil.js.deeplink-url-to-sensitive-sink"]
    assert deeplink.masvs == ["MASVS-PLATFORM-1", "MASVS-CODE-4"] and "MASTG-TEST-0394" in deeplink.mastg
    (mixed,) = by_rule["zazil.js.webview-mixed-content"]
    assert mixed.platform == "android" and mixed.mastg == ["MASTG-TEST-0237"]
    (cleartext,) = by_rule["zazil.hybrid.capacitor-cleartext"]
    assert cleartext.section == "config" and cleartext.platform == "android"
    assert cleartext.location.path == "hybrid/capacitor/capacitor.config.ts"
    (ats,) = by_rule["zazil.hybrid.expo-ats-arbitrary-loads"]
    assert ats.platform == "ios" and ats.section == "config"
    (csp,) = by_rule["zazil.hybrid.weak-content-security-policy"]
    assert csp.location.path == "hybrid/cordova/www/index.html"
    # The safe capacitor.config.json (local live-reload URL, no wildcard) is not flagged.
    assert not any(f.location.path.endswith("capacitor.config.json") for f in items)
    # The Capacitor server.url is reported once, by the Capacitor rule.
    assert "zazil.js.cleartext-http-url" not in {
        f.rule_id.removeprefix("opengrep/") for f in items if f.location.path.endswith("capacitor.config.ts")
    }
    assert set(protections) == {"certificate-pinning", "screenshot-prevention", "root-detection"}
    assert "js/protections.js:12" in protections["root-detection"]
    for f in items:
        assert f.severity in SEVERITIES and f.masvs and f.cwe and f.remediation


def test_js_protections_answer_mobsfscan_missing_checks() -> None:
    _, protections = opengrep.normalize(HYBRID, "")
    findings = [
        Finding("mobsfscan", "mobsfscan/android_root_detection", "No root detection", "info"),
        Finding("mobsfscan", "mobsfscan/ios_jailbreak_detect", "No jailbreak detection", "info"),
        Finding("mobsfscan", "mobsfscan/android_safetynet", "No SafetyNet", "info"),
    ]
    dropped = suppress_answered_protections(findings, protections)
    assert dropped == ["android_root_detection", "ios_jailbreak_detect"]
    assert [f.rule_id for f in findings] == ["mobsfscan/android_safetynet"]



