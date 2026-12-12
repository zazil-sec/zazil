"""Normalize Gitleaks JSON reports (``gitleaks dir --report-format json``) into Zazil findings.

Any secret shipped inside a mobile app can be extracted from the package, so
every leak maps to MASVS-CRYPTO-2 (key management; MASVS v1 MSTG-STORAGE-14)
and CWE-798. Gitleaks runs with ``--redact`` and the secret value is never
copied: a finding only keeps the rule, file, line and entropy.
"""

from __future__ import annotations

from typing import Any

from zazil.findings import Finding, Location, deduplicate
from zazil.normalizers._source import platform_of_path

ENGINE = "gitleaks"
MASVS_V1 = ["MSTG-STORAGE-14"]
MASVS = ["MASVS-CRYPTO-2"]
CWE_BY_RULE_PREFIX = (("private-key", "CWE-321"),)


def _title(rule_id: str) -> str:
    name = rule_id.replace("-", " ").strip()
    return f"Hardcoded secret: {name}"


def normalize(report: list[dict[str, Any]] | None, default_platform: str = "") -> list[Finding]:
    findings: list[Finding] = []
    for leak in report or []:
        rule_id = str(leak.get("RuleID") or "secret")
        path = str(leak.get("File") or "").replace("\\", "/").removeprefix("./").removeprefix("/src/")
        start = int(leak.get("StartLine") or 0)
        end = int(leak.get("EndLine") or start)
        lines = list(range(start, max(start, end) + 1)) if start else []
        cwe = ["CWE-798"]
        for prefix, extra in CWE_BY_RULE_PREFIX:
            if rule_id.startswith(prefix):
                cwe.append(extra)
        platform = platform_of_path(path, default_platform)
        description = str(leak.get("Description") or "").strip()
        entropy = leak.get("Entropy")
        if isinstance(entropy, (int, float)):
            description += f"\nEntropy: {entropy:.2f}. The value is redacted; open the file to review it."
        findings.append(
            Finding(
                engine=ENGINE,
                rule_id=f"{ENGINE}/{rule_id}",
                title=_title(rule_id),
                # Generic rules are noisier (UI strings, test values); named providers are high.
                severity="medium" if rule_id.startswith("generic") else "high",
                description=description.strip(),
                section="secrets",
                platform=platform,
                location=Location(path, "SOURCE", lines),
                cwe=cwe,
                masvs=list(MASVS),
                masvs_v1=list(MASVS_V1),
                mastg=_hardcoded_tests(platform),
                references=["https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-2/"],
            )
        )
    return deduplicate(findings)


def _hardcoded_tests(platform: str) -> list[str]:
    """MASTG tests about hardcoded keys; both platforms when the file is shared (Dart, JS)."""
    tests = {"android": ["MASTG-TEST-0212"], "ios": ["MASTG-TEST-0213", "MASTG-TEST-0214"]}
    return tests.get(platform) or [t for group in tests.values() for t in group]


def engine_info(version: str = "", how: str = "") -> dict[str, Any]:
    return {
        "name": ENGINE,
        "display_name": "Gitleaks",
        "version": version,
        "url": "https://github.com/gitleaks/gitleaks",
        "runner": how,
    }
