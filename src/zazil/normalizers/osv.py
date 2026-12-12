"""Normalize OSV-Scanner JSON output (``osv-scanner scan source --format json``) into Zazil findings.

One finding per vulnerable package and advisory group (OSV groups aliases such
as a GHSA and its CVE). All of them map to MASVS-CODE-3 (no components with
known vulnerabilities; MASVS v1 MSTG-CODE-5) and CWE-1395, plus the CWEs the
advisory names. The location is the lockfile or manifest, relative to the
scanned folder.
"""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Any

from zazil.findings import Finding, Location, deduplicate
from zazil.normalizers._source import mastg_tests, platform_of_path

ENGINE = "osv-scanner"
MASVS_V1 = ["MSTG-CODE-5"]
MASVS = ["MASVS-CODE-3"]
BASE_CWE = "CWE-1395"  # Dependency on Vulnerable Third-Party Component
ECOSYSTEM_PLATFORM = {"Maven": "android", "CocoaPods": "ios", "SwiftURL": "ios"}
# Dart, JS and .NET packages are shared by both platforms of a hybrid app.
SHARED_ECOSYSTEMS = {"npm", "Pub", "NuGet"}
LABEL_SEVERITY = {"critical": "high", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}


def _relative(path: str, root: str) -> str:
    path = path.replace("\\", "/")
    root = root.replace("\\", "/").rstrip("/")
    for prefix in (root + "/", "/src/"):
        if prefix != "/" and path.startswith(prefix):
            return path[len(prefix) :]
    return PurePosixPath(path).name if PurePosixPath(path).is_absolute() else path.removeprefix("./")


def _severity(group: dict[str, Any], vulns: list[dict[str, Any]]) -> tuple[str, float | None]:
    try:
        score = float(group.get("max_severity") or "")
    except ValueError:
        score = None
    if score is not None:
        if score >= 7.0:
            return "high", score
        if score >= 4.0:
            return "medium", score
        return ("low" if score > 0 else "info"), score
    for vuln in vulns:
        label = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
        if label in LABEL_SEVERITY:
            return LABEL_SEVERITY[label], None
    return "medium", None  # unknown: a known vulnerability still needs a look


def _fixed_versions(vulns: list[dict[str, Any]], name: str) -> list[str]:
    fixed: list[str] = []
    for vuln in vulns:
        for affected in vuln.get("affected") or []:
            if (affected.get("package") or {}).get("name") != name:
                continue
            for rng in affected.get("ranges") or []:
                for event in rng.get("events") or []:
                    if "fixed" in event and event["fixed"] not in fixed:
                        fixed.append(str(event["fixed"]))
    return fixed


def normalize(output: dict[str, Any], root: str = "", default_platform: str = "") -> list[Finding]:
    findings: list[Finding] = []
    for result in output.get("results") or []:
        path = _relative(str((result.get("source") or {}).get("path", "")), root)
        for pkg in result.get("packages") or []:
            info = pkg.get("package") or {}
            name, version, ecosystem = info.get("name", ""), info.get("version", ""), info.get("ecosystem", "")
            by_id = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            groups = pkg.get("groups") or [{"ids": [vid]} for vid in by_id]
            for group in groups:
                ids = [i for i in group.get("ids") or [] if i]
                vulns = [by_id[i] for i in ids if i in by_id]
                if not ids:
                    continue
                main = next((i for i in ids if i.startswith("GHSA-")), ids[0])
                aliases = sorted({*ids, *(group.get("aliases") or [])} - {main})
                summary = next((str(v.get("summary") or "") for v in vulns if v.get("summary")), "")
                severity, score = _severity(group, vulns)
                fixed = _fixed_versions(vulns, name)
                cwes = [BASE_CWE]
                for vuln in vulns:
                    for cwe in (vuln.get("database_specific") or {}).get("cwe_ids") or []:
                        if cwe not in cwes:
                            cwes.append(str(cwe))
                platform = ECOSYSTEM_PLATFORM.get(ecosystem) or platform_of_path(
                    path, "" if ecosystem in SHARED_ECOSYSTEMS else default_platform
                )
                details = next((str(v.get("details") or "") for v in vulns if v.get("details")), "")
                lines = [
                    f"{ecosystem} package {name} {version} is affected by {main}"
                    + (f" ({', '.join(aliases)})" if aliases else "")
                    + ".",
                    f"Fixed in: {', '.join(fixed)}." if fixed else "No fixed version is published yet.",
                ]
                if details:
                    lines.append(details[:1500] + ("..." if len(details) > 1500 else ""))
                refs = [f"https://osv.dev/vulnerability/{main}"]
                for vuln in vulns:
                    for ref in vuln.get("references") or []:
                        url = ref.get("url") if isinstance(ref, dict) else None
                        if url and url not in refs and len(refs) < 6:
                            refs.append(url)
                findings.append(
                    Finding(
                        engine=ENGINE,
                        rule_id=f"{ENGINE}/{main}",
                        title=f"{name} {version}: {summary or main}"[:200],
                        severity=severity,
                        description="\n".join(lines),
                        section="dependencies",
                        platform=platform,
                        location=Location(path, "SOURCE"),
                        components=[f"{ecosystem}:{name}@{version}"],
                        cwe=cwes,
                        masvs=list(MASVS),
                        masvs_v1=list(MASVS_V1),
                        mastg=mastg_tests(platform, controls=MASVS),
                        cvss=score,
                        references=refs,
                    )
                )
    return deduplicate(findings)


def engine_info(version: str = "", how: str = "", *, offline: bool = False) -> dict[str, Any]:
    return {
        "name": ENGINE,
        "display_name": "OSV-Scanner",
        "version": version,
        "url": "https://github.com/google/osv-scanner",
        "runner": how,
        "offline": offline,
    }
