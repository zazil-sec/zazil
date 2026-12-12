"""Normalize mobsfscan JSON output (``mobsfscan --json``) into Zazil findings.

mobsfscan scans Android (Java, Kotlin, XML) and iOS (Swift, Objective-C)
source code. Each rule carries a MASVS v1 id, a CWE and the OWASP Mobile Top 10
category, so the MASTG catalog gives the v2 controls and tests. The rule text is
not copied here; only mobsfscan's output is read (it runs as its own process).

Rules without matched files are "missing protection" checks (no certificate
pinning, no root detection...); they become ``info`` findings without location.
The matched code (``match_string``) is not copied, since it may hold secrets.
"""

from __future__ import annotations

from typing import Any

from zazil import masvs as mas
from zazil.findings import Finding, Location, deduplicate
from zazil.normalizers._source import mastg_tests, platform_of_path
from zazil.normalizers.mobsf import _cwes

ENGINE = "mobsfscan"
SEVERITY = {"error": "high", "warning": "medium", "info": "low"}


def platform_of(rule_id: str, path: str, default: str) -> str:
    if rule_id.startswith("android_"):
        return "android"
    if rule_id.startswith("ios_"):
        return "ios"
    return platform_of_path(path, default)


def _lines(match_lines: Any) -> list[int]:
    if isinstance(match_lines, (list, tuple)) and match_lines:
        try:
            start, end = int(match_lines[0]), int(match_lines[-1])
        except (TypeError, ValueError):
            return []
        return list(range(start, max(start, end) + 1))[:50]
    return []


def normalize(output: dict[str, Any], default_platform: str = "") -> list[Finding]:
    findings: list[Finding] = []
    for rule_id, item in (output.get("results") or {}).items():
        meta = item.get("metadata") or {}
        files = item.get("files") or []
        raw_sev = str(meta.get("severity", "")).lower()
        severity = SEVERITY.get(raw_sev, "low")
        if not files and severity == "low":
            severity = "info"
        v1 = [v for v in [mas.normalize_v1(str(meta.get("masvs", "")))] if v]
        description = str(meta.get("description", "")).strip()
        title = description.split(". ")[0].rstrip(".") if description else rule_id
        targets = files or [None]
        for match in targets:
            path = str(match.get("file_path", "")).replace("\\", "/").removeprefix("./") if match else ""
            platform = platform_of(rule_id, path, default_platform)
            controls = sorted({c for x in v1 for c in mas.v1_to_v2(x)})
            findings.append(
                Finding(
                    engine=ENGINE,
                    rule_id=f"{ENGINE}/{rule_id}",
                    title=title[:200],
                    severity=severity,
                    description=description,
                    section="code",
                    platform=platform,
                    location=Location(path, "SOURCE", _lines(match.get("match_lines"))) if match else None,
                    cwe=_cwes(meta.get("cwe")),
                    masvs=controls,
                    masvs_v1=v1,
                    mastg=mastg_tests(platform, v1_ids=v1, controls=controls),
                    owasp_mobile=str(meta.get("owasp-mobile", "")),
                    references=[r for r in [str(meta.get("reference", ""))] if r],
                )
            )
    return deduplicate(findings)


def engine_info(output: dict[str, Any], how: str = "") -> dict[str, Any]:
    return {
        "name": ENGINE,
        "display_name": "mobsfscan",
        "version": str(output.get("mobsfscan_version") or ""),
        "url": "https://github.com/MobSF/mobsfscan",
        "runner": how,
        # Parse warnings (code semgrep could not parse) are not failures.
        "errors": sum(1 for e in output.get("errors") or [] if not (isinstance(e, dict) and e.get("level") == "warn")),
        "warnings": sum(1 for e in output.get("errors") or [] if isinstance(e, dict) and e.get("level") == "warn"),
    }
