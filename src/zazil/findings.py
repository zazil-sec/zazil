"""Common finding schema shared by every scan engine, and its SARIF export.

Every engine (MobSF for binaries; mobsfscan, Opengrep, Gitleaks and OSV-Scanner
for source folders) is normalized into :class:`Finding`. A finding knows where it is (file and
lines), which rule raised it, how severe it is, and which CWE weaknesses, OWASP
MASVS v2 controls and MASTG tests it relates to.

Two files are written per scan:

* ``zazil-findings.json``: the native document (``schema: zazil.findings/1``).
* ``zazil-report.sarif``: SARIF 2.1.0, one run per engine, with MASVS as a
  taxonomy so tools such as GitHub code scanning can show it.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from zazil import __version__
from zazil import masvs as mas

SCHEMA = "zazil.findings/1"
SEVERITIES = ("high", "medium", "low", "info")

# SARIF level and GitHub "security-severity" score for each severity.
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"high": "8.0", "medium": "5.0", "low": "2.0", "info": "0.0"}

# Where a location's path is rooted. Paths are always relative and use "/".
BASE_DESCRIPTIONS = {
    "PACKAGE": "Contents of the scanned app package (APK or IPA).",
    "DECOMPILED": "Sources decompiled from the app package by the engine (for example jadx in MobSF).",
    "SOURCE": "The scanned source folder.",
}


@dataclass
class Location:
    path: str
    base: str = "PACKAGE"
    lines: list[int] = field(default_factory=list)

    @property
    def start_line(self) -> int | None:
        return self.lines[0] if self.lines else None

    def __str__(self) -> str:
        return f"{self.path}:{self.start_line}" if self.lines else self.path


@dataclass
class Finding:
    engine: str
    rule_id: str
    title: str
    severity: str
    description: str = ""
    section: str = ""
    platform: str = ""
    location: Location | None = None
    components: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    masvs: list[str] = field(default_factory=list)
    masvs_v1: list[str] = field(default_factory=list)
    mastg: list[str] = field(default_factory=list)
    owasp_mobile: str = ""
    cvss: float | None = None
    references: list[str] = field(default_factory=list)
    # Ids of findings from other engines that report the same issue at the same place.
    related: list[str] = field(default_factory=list)
    # How to fix it (plain text) and an example patch in the finding's language, when
    # the rule provides them (Zazil's own Opengrep rules do). The patch agent starts here.
    remediation: str = ""
    remediation_code: str = ""
    id: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"Unknown severity {self.severity!r}")
        if not self.id:
            self.id = self.fingerprint()

    def fingerprint(self) -> str:
        """Stable id: same engine, rule, place and subject give the same id across scans."""
        where = self.location.path if self.location else ""
        parts = [self.engine, self.rule_id, where, *sorted(self.components)]
        if not self.location and not self.components:
            parts.append(self.title)
        return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:16]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        data = dict(data)
        loc = data.pop("location", None)
        return cls(location=Location(**loc) if loc else None, **data)


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Merge findings with the same id: keep the first, union lines and mappings."""
    merged: dict[str, Finding] = {}
    for f in findings:
        seen = merged.get(f.id)
        if seen is None:
            merged[f.id] = f
            continue
        if seen.location and f.location:
            seen.location.lines = sorted(set(seen.location.lines) | set(f.location.lines))
        for attr in ("cwe", "masvs", "masvs_v1", "mastg", "references", "components"):
            values = getattr(seen, attr) + [v for v in getattr(f, attr) if v not in getattr(seen, attr)]
            setattr(seen, attr, values)
        if SEVERITIES.index(f.severity) < SEVERITIES.index(seen.severity):
            seen.severity = f.severity
    return list(merged.values())


def merge_across_engines(findings: list[Finding]) -> list[Finding]:
    """Collapse findings that different engines raise for the same issue at the same line.

    Two findings are the same issue when they come from different engines, point to the
    same file and start line (same base) and share a CWE. The most severe one stays
    (ties keep the first); it lists the others' ids in ``related`` and gains their mappings.
    """
    kept: list[Finding] = []
    by_place: dict[tuple[str, str, int], list[Finding]] = {}
    for f in findings:
        if f.location is None or f.location.start_line is None:
            kept.append(f)
            continue
        key = (f.location.base, f.location.path, f.location.start_line)
        match = next(
            (k for k in by_place.get(key, []) if k.engine != f.engine and set(k.cwe) & set(f.cwe)),
            None,
        )
        if match is None:
            by_place.setdefault(key, []).append(f)
            kept.append(f)
            continue
        if SEVERITIES.index(f.severity) < SEVERITIES.index(match.severity):
            # The newcomer is more severe: it takes the place of the kept one.
            kept[kept.index(match)] = f
            by_place[key][by_place[key].index(match)] = f
            f, match = match, f
        match.related += [i for i in [f.id, *f.related] if i not in match.related]
        for attr in ("cwe", "masvs", "masvs_v1", "mastg"):
            values = getattr(match, attr) + [v for v in getattr(f, attr) if v not in getattr(match, attr)]
            setattr(match, attr, values)
        if not match.remediation and f.remediation:
            match.remediation, match.remediation_code = f.remediation, f.remediation_code
    return kept


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            SEVERITIES.index(f.severity),
            f.masvs[0] if f.masvs else "~",
            f.location.path if f.location else "",
            f.title,
        ),
    )


def summarize(findings: list[Finding]) -> dict[str, Any]:
    by_severity = Counter(f.severity for f in findings)
    by_engine = Counter(f.engine for f in findings)
    by_group: Counter[str] = Counter()
    by_control: Counter[str] = Counter()
    for f in findings:
        for group in {mas.group_of(c) for c in f.masvs}:
            by_group[group] += 1
        for control in f.masvs:
            by_control[control] += 1
    return {
        "total": len(findings),
        "by_severity": {s: by_severity.get(s, 0) for s in SEVERITIES},
        "by_masvs_group": dict(sorted(by_group.items())),
        "by_masvs_control": dict(sorted(by_control.items())),
        "by_engine": dict(sorted(by_engine.items())),
        "unmapped": sum(1 for f in findings if not f.masvs),
    }


def findings_document(
    findings: list[Finding],
    *,
    target: dict[str, Any],
    engines: list[dict[str, Any]],
) -> dict[str, Any]:
    findings = sort_findings(findings)
    return {
        "schema": SCHEMA,
        "generator": {"name": "zazil", "version": __version__},
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": target,
        "engines": engines,
        "masvs_version": mas.MASVS_VERSION,
        "summary": summarize(findings),
        "findings": [f.as_dict() for f in findings],
    }


def source_root_of(target: dict[str, Any]) -> str | None:
    """The scanned source folder recorded in a findings document's target, if any."""
    if target.get("kind") == "source":
        return target.get("path") or None
    return (target.get("source") or {}).get("path") or None


def findings_from_document(doc: dict[str, Any]) -> list[Finding]:
    if doc.get("schema") != SCHEMA:
        raise ValueError(f"Not a {SCHEMA} document")
    return [Finding.from_dict(item) for item in doc.get("findings", [])]


# --- SARIF -------------------------------------------------------------------


def _line_groups(lines: list[int]) -> list[tuple[int, int]]:
    """[3, 4, 5, 9] -> [(3, 5), (9, 9)]"""
    groups: list[tuple[int, int]] = []
    for line in sorted(set(lines)):
        if groups and line == groups[-1][1] + 1:
            groups[-1] = (groups[-1][0], line)
        else:
            groups.append((line, line))
    return groups


def _sarif_locations(f: Finding, target_name: str) -> list[dict[str, Any]]:
    if f.location is None:
        return [{"physicalLocation": {"artifactLocation": {"uri": target_name}}}]
    artifact = {"uri": f.location.path, "uriBaseId": f.location.base}
    groups = _line_groups(f.location.lines)
    if not groups:
        return [{"physicalLocation": {"artifactLocation": artifact}}]
    return [
        {"physicalLocation": {"artifactLocation": artifact, "region": {"startLine": start, "endLine": end}}}
        for start, end in groups
    ]


def _sarif_rule(f: Finding, taxa_index: dict[str, int]) -> dict[str, Any]:
    tags = ["security", *f.masvs, *[f"external/cwe/{c.lower()}" for c in f.cwe]]
    rule: dict[str, Any] = {
        "id": f.rule_id,
        "name": f.rule_id.rsplit("/", 1)[-1],
        "shortDescription": {"text": f.title[:1000]},
        "defaultConfiguration": {"level": SARIF_LEVEL[f.severity]},
        "properties": {
            "tags": tags,
            "security-severity": SECURITY_SEVERITY[f.severity],
            "cwe": f.cwe,
            "masvs": f.masvs,
            "mastg": f.mastg,
        },
    }
    if f.references:
        rule["helpUri"] = f.references[0]
    if f.remediation:
        markdown = f.remediation
        if f.remediation_code:
            markdown += "\n\n```\n" + f.remediation_code.rstrip() + "\n```"
        rule["help"] = {"text": f.remediation, "markdown": markdown}
    if f.masvs:
        rule["relationships"] = [
            {
                "target": {"id": c, "index": taxa_index[c], "toolComponent": {"name": "MASVS"}},
                "kinds": ["relevant"],
            }
            for c in f.masvs
            if c in taxa_index
        ]
    return rule


def to_sarif(
    findings: list[Finding],
    *,
    target_name: str,
    engines: list[dict[str, Any]],
    source_root: str | None = None,
) -> dict[str, Any]:
    """SARIF 2.1.0 log with one run per engine.

    With ``source_root`` (the scanned folder), the ``SOURCE`` base gets its absolute
    ``file:`` URI, so viewers such as GitHub code scanning can map each result to the
    repository file even when the scanned folder is a subfolder of the checkout.
    """
    base_ids: dict[str, Any] = {
        base: {"description": {"text": text}} for base, text in BASE_DESCRIPTIONS.items()
    }
    if source_root:
        uri = Path(source_root).resolve().as_uri()
        base_ids["SOURCE"]["uri"] = uri if uri.endswith("/") else uri + "/"
    controls = mas.controls()
    taxa_ids = sorted(controls)
    taxa_index = {cid: i for i, cid in enumerate(taxa_ids)}
    taxonomy = {
        "name": "MASVS",
        "version": mas.MASVS_VERSION,
        "organization": "OWASP",
        "informationUri": "https://mas.owasp.org/MASVS/",
        "shortDescription": {"text": "OWASP Mobile Application Security Verification Standard"},
        "taxa": [
            {
                "id": cid,
                "name": cid,
                "shortDescription": {"text": controls[cid]["statement"]},
                "helpUri": controls[cid]["url"],
            }
            for cid in taxa_ids
        ],
    }

    runs = []
    for engine in engines:
        if engine.get("status") == "skipped":
            continue
        mine = sort_findings([f for f in findings if f.engine == engine["name"]])
        rules: list[dict[str, Any]] = []
        rule_index: dict[str, int] = {}
        results = []
        for f in mine:
            if f.rule_id not in rule_index:
                rule_index[f.rule_id] = len(rules)
                rules.append(_sarif_rule(f, taxa_index))
            message = f.title
            if f.components:
                message += f" ({', '.join(f.components)})"
            results.append(
                {
                    "ruleId": f.rule_id,
                    "ruleIndex": rule_index[f.rule_id],
                    "level": SARIF_LEVEL[f.severity],
                    "message": {"text": message},
                    "locations": _sarif_locations(f, target_name),
                    "partialFingerprints": {"zazilFindingId/v1": f.id},
                    "properties": {
                        "severity": f.severity,
                        "section": f.section,
                        "platform": f.platform,
                        "description": f.description,
                        "cwe": f.cwe,
                        "masvs": f.masvs,
                        "mastg": f.mastg,
                        **({"cvss": f.cvss} if f.cvss is not None else {}),
                        **({"owasp-mobile": f.owasp_mobile} if f.owasp_mobile else {}),
                        **({"components": f.components} if f.components else {}),
                        **({"relatedFindingIds": f.related} if f.related else {}),
                    },
                }
            )
        runs.append(
            {
                "tool": {
                    "driver": {
                        "name": engine.get("display_name", engine["name"]),
                        "version": str(engine.get("version") or "unknown"),
                        "informationUri": engine.get("url", ""),
                        "rules": rules,
                    },
                    "extensions": [
                        {
                            "name": "zazil",
                            "fullName": "Zazil Mobile Sec",
                            "version": __version__,
                            "informationUri": "https://github.com/zazil-sec/zazil",
                        }
                    ],
                },
                "taxonomies": [taxonomy],
                "originalUriBaseIds": base_ids,
                "artifacts": [{"location": {"uri": target_name}, "roles": ["analysisTarget"]}],
                "results": results,
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    }
