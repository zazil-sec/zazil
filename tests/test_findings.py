import json
from pathlib import Path

from zazil import masvs as mas
from zazil.findings import (
    SCHEMA,
    Finding,
    Location,
    deduplicate,
    findings_document,
    findings_from_document,
    to_sarif,
)
from zazil.normalizers import mobsf

FIXTURES = Path(__file__).parent / "fixtures" / "mobsf"


def finding(**kw) -> Finding:
    base = dict(engine="mobsf", rule_id="mobsf/code/x", title="X", severity="medium")
    return Finding(**{**base, **kw})


def test_fingerprint_is_stable_and_location_sensitive() -> None:
    a = finding(location=Location("a/B.java", "DECOMPILED", [3]))
    b = finding(location=Location("a/B.java", "DECOMPILED", [9]))
    c = finding(location=Location("a/C.java", "DECOMPILED", [3]))
    assert a.id == b.id  # lines move between builds; the finding is the same
    assert a.id != c.id
    assert len(a.id) == 16


def test_deduplicate_merges_lines_and_keeps_worst_severity() -> None:
    a = finding(location=Location("a/B.java", lines=[3]), masvs=["MASVS-CRYPTO-1"])
    b = finding(location=Location("a/B.java", lines=[7]), severity="high", cwe=["CWE-327"])
    (merged,) = deduplicate([a, b])
    assert merged.location.lines == [3, 7]  # type: ignore[union-attr]
    assert merged.severity == "high"
    assert merged.cwe == ["CWE-327"] and merged.masvs == ["MASVS-CRYPTO-1"]


def test_document_round_trip() -> None:
    items = [finding(location=Location("a/B.java", lines=[1]), masvs=["MASVS-CRYPTO-1"]), finding(rule_id="r2")]
    doc = findings_document(items, target={"file_name": "app.apk"}, engines=[{"name": "mobsf"}])
    assert doc["schema"] == SCHEMA
    assert doc["summary"]["by_masvs_group"] == {"MASVS-CRYPTO": 1}
    assert doc["summary"]["unmapped"] == 1
    back = findings_from_document(json.loads(json.dumps(doc)))
    assert {f.id for f in back} == {f.id for f in items}


def test_sarif_structure() -> None:
    report = json.loads((FIXTURES / "uncrackable1-apk.json").read_text(encoding="utf-8"))
    items = mobsf.normalize(report)
    sarif = to_sarif(items, target_name="UnCrackable-Level1.apk", engines=[mobsf.engine_info(report)])
    assert sarif["version"] == "2.1.0"
    (run,) = sarif["runs"]
    assert run["tool"]["driver"]["name"] == "MobSF"
    assert len(run["results"]) == len(items)
    rules = run["tool"]["driver"]["rules"]
    taxa = run["taxonomies"][0]["taxa"]
    assert len(taxa) == len(mas.controls())
    for result in run["results"]:
        rule = rules[result["ruleIndex"]]
        assert rule["id"] == result["ruleId"]
        assert result["level"] in {"error", "warning", "note"}
        assert result["partialFingerprints"]["zazilFindingId/v1"]
        for rel in rule.get("relationships", []):
            assert taxa[rel["target"]["index"]]["id"] == rel["target"]["id"]
    ecb = next(r for r in run["results"] if r["ruleId"].endswith("android_aws_ecb_default"))
    loc = ecb["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"] == {"uri": "sg/vantagepoint/a/a.java", "uriBaseId": "DECOMPILED"}
    assert loc["region"] == {"startLine": 13, "endLine": 13}
    assert "external/cwe/cwe-327" in rules[ecb["ruleIndex"]]["properties"]["tags"]


def test_sarif_groups_contiguous_lines() -> None:
    f = finding(location=Location("x.java", lines=[3, 4, 5, 9]))
    sarif = to_sarif([f], target_name="app.apk", engines=[{"name": "mobsf"}])
    regions = [loc["physicalLocation"]["region"] for loc in sarif["runs"][0]["results"][0]["locations"]]
    assert regions == [{"startLine": 3, "endLine": 5}, {"startLine": 9, "endLine": 9}]


def test_masvs_lookups() -> None:
    assert mas.normalize_v1("crypto-2") == "MSTG-CRYPTO-2"
    assert mas.normalize_v1("MSTG-STORAGE-14") == "MSTG-STORAGE-14"
    assert mas.normalize_v1("MASVS-STORAGE-1") is None
    assert mas.v1_to_v2("MSTG-STORAGE-2") == ["MASVS-STORAGE-1"]
    assert mas.v1_to_v2("MSTG-STORAGE-14") == ["MASVS-CRYPTO-2"]
    assert mas.v1_to_v2("MSTG-ARCH-1") == []
    tests = mas.tests_for("android", v1_ids=["MSTG-STORAGE-2"])
    assert "MASTG-TEST-0001" in tests and "MASTG-TEST-0200" in tests
    assert all(mas.tests()[t]["platform"] == "android" for t in tests)
