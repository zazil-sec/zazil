import json
from pathlib import Path

import pytest

from zazil import masvs as mas
from zazil.findings import SEVERITIES, summarize
from zazil.normalizers import mobsf

FIXTURES = Path(__file__).parent / "fixtures" / "mobsf"
# MobSF scorecard level -> our severity, for comparing totals.
LEVEL = {"high": "high", "warning": "medium", "info": "low", "hotspot": "info"}


def load(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", ["insecurebankv2-apk", "uncrackable1-ipa"])
def test_counts_match_mobsf_scorecard(name: str) -> None:
    """Without code findings (one per file) every scorecard item becomes exactly one finding."""
    report = load(name)
    summary = summarize(mobsf.normalize(report))
    for level, sev in LEVEL.items():
        assert summary["by_severity"][sev] == report["_scorecard_counts"][level], level


def test_insecurebank_manifest_mapping() -> None:
    findings = mobsf.normalize(load("insecurebankv2-apk"), "InsecureBankv2.apk")
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    debuggable = by_rule["mobsf/manifest/app_is_debuggable"][0]
    assert debuggable.severity == "high"
    assert debuggable.masvs == ["MASVS-RESILIENCE-4"]
    assert debuggable.cwe == ["CWE-489"]
    assert "MASTG-TEST-0039" in debuggable.mastg  # Testing whether the app is debuggable
    assert debuggable.location is not None and debuggable.location.path == "AndroidManifest.xml"

    backup = by_rule["mobsf/manifest/app_allowbackup"][0]
    assert backup.masvs == ["MASVS-STORAGE-2"]

    exported = by_rule["mobsf/manifest/explicitly_exported"]
    assert len(exported) == 6  # one per component, not merged
    assert len({f.id for f in exported}) == 6
    assert all(f.masvs == ["MASVS-PLATFORM-1"] and f.cwe == ["CWE-926"] for f in exported)

    secrets = by_rule["mobsf/secrets/hardcoded_secrets"][0]
    assert secrets.masvs == ["MASVS-CRYPTO-2"]
    assert "redacted" not in secrets.description  # secret values stay out of the findings

    assert all(f.platform == "android" for f in findings)
    assert summarize(findings)["unmapped"] == 0


def test_code_findings_keep_file_and_lines() -> None:
    findings = mobsf.normalize(load("uncrackable1-apk"))
    ecb = next(f for f in findings if f.rule_id == "mobsf/code/android_aws_ecb_default")
    assert ecb.severity == "high"
    assert ecb.location is not None
    assert (ecb.location.path, ecb.location.base, ecb.location.lines) == ("sg/vantagepoint/a/a.java", "DECOMPILED", [13])
    assert ecb.masvs_v1 == ["MSTG-CRYPTO-2"]
    assert ecb.masvs == ["MASVS-CRYPTO-1"]
    assert ecb.cwe == ["CWE-327"]
    assert ecb.cvss == 5.9
    assert "MASTG-TEST-0014" in ecb.mastg


def test_ios_binary_and_macho() -> None:
    findings = mobsf.normalize(load("uncrackable1-ipa"))
    assert {f.platform for f in findings} == {"ios"}
    rpath = next(f for f in findings if f.rule_id == "mobsf/macho/rpath")
    assert rpath.masvs == ["MASVS-CODE-4"]
    insecure_api = next(f for f in findings if "insecure_api" in f.rule_id)
    assert insecure_api.cwe == ["CWE-676"]
    assert insecure_api.masvs == ["MASVS-CODE-4"]
    assert all(t in mas.tests() and mas.tests()[t]["platform"] == "ios" for f in findings for t in f.mastg)


def test_secure_and_good_results_are_dropped() -> None:
    report = {
        "package_name": "com.demo",
        "code_analysis": {
            "findings": {
                "good_rule": {"files": {"a/B.java": "1"}, "metadata": {"severity": "good", "description": "ok"}},
                "bad_rule": {"files": {"a/B.java": "3,4,5"}, "metadata": {"severity": "info", "masvs": "storage-3"}},
            }
        },
    }
    findings = mobsf.normalize(report)
    assert [f.rule_id for f in findings] == ["mobsf/code/bad_rule"]
    assert findings[0].severity == "low"
    assert findings[0].location.lines == [3, 4, 5]  # type: ignore[union-attr]
    assert findings[0].masvs_v1 == ["MSTG-STORAGE-3"]  # short MobSF form is normalized


def test_every_mapped_control_exists() -> None:
    for key, rule in mobsf.RULES.items():
        controls = list(rule.masvs) or [c for v in rule.v1 for c in mas.v1_to_v2(v)]
        assert controls, f"{key} maps to no MASVS v2 control"
        assert all(mas.is_control(c) for c in controls), key


def test_severities_are_known() -> None:
    assert set(mobsf.SEVERITY.values()) <= set(SEVERITIES)
