"""Export a findings document to the formats CI systems read.

* ``gitlab-sast``: GitLab's SAST report (``gl-sast-report.json``, schema 15.x), shown in
  merge requests and the vulnerability report (GitLab Ultimate).
* ``codequality``: GitLab's Code Quality report (Code Climate JSON), shown in merge
  requests on every GitLab tier.

SARIF (``zazil-report.sarif``) is written by every scan already; GitHub code scanning
reads it directly.

Only findings on the scanned source (``uriBaseId: SOURCE``) have a file in the
repository, so findings without one (missing protections, app-wide settings, findings
in a decompiled APK) are left out of both reports; they stay in the SARIF and JSON.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from zazil import __version__
from zazil.findings import Finding, findings_from_document, sort_findings

FORMATS = ("gitlab-sast", "codequality")
GITLAB_SAST_VERSION = "15.2.1"
GITLAB_SEVERITY = {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
CODEQUALITY_SEVERITY = {"high": "critical", "medium": "major", "low": "minor", "info": "info"}
VENDOR = {"name": "Zazil"}


def _located(findings: list[Finding]) -> list[Finding]:
    return [f for f in sort_findings(findings) if f.location is not None and f.location.base == "SOURCE"]


def _path(f: Finding, prefix: str) -> str:
    assert f.location is not None
    prefix = prefix.replace("\\", "/").strip("/")
    return f"{prefix}/{f.location.path}" if prefix else f.location.path


def _time(value: str | None) -> str:
    """GitLab wants ``YYYY-MM-DDTHH:MM:SS`` (no time zone)."""
    try:
        moment = datetime.fromisoformat(value) if value else datetime.now(timezone.utc)
    except ValueError:
        moment = datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _identifiers(f: Finding) -> list[dict[str, str]]:
    rule = f.rule_id.split("/", 1)[-1]
    ids = [{"type": f"zazil_{f.engine.replace('-', '_')}", "name": f.rule_id, "value": rule}]
    for cwe in f.cwe:
        number = cwe.removeprefix("CWE-")
        ids.append({
            "type": "cwe", "name": cwe, "value": number,
            "url": f"https://cwe.mitre.org/data/definitions/{number}.html",
        })
    for control in f.masvs:
        ids.append({
            "type": "owasp_masvs", "name": control, "value": control,
            "url": f"https://mas.owasp.org/MASVS/controls/{control}/",
        })
    return ids


def to_gitlab_sast(doc: dict[str, Any], *, path_prefix: str = "") -> dict[str, Any]:
    items = _located(findings_from_document(doc))
    stamp = _time(doc.get("generated_at"))
    vulnerabilities = []
    for f in items:
        assert f.location is not None
        location: dict[str, Any] = {"file": _path(f, path_prefix)}
        if f.location.lines:
            location["start_line"] = f.location.lines[0]
            location["end_line"] = f.location.lines[-1]
        description = f.description or f.title
        if f.remediation:
            description += "\n\nHow to fix: " + f.remediation
        vulnerabilities.append({
            "id": hashlib.sha256(f"{f.id}:{location['file']}".encode()).hexdigest(),
            "name": f.title[:255],
            "description": description[:15000],
            "severity": GITLAB_SEVERITY[f.severity],
            "solution": f.remediation[:7000] if f.remediation else None,
            "identifiers": _identifiers(f),
            "links": [{"url": url} for url in f.references[:5]],
            "location": location,
        })
        if vulnerabilities[-1]["solution"] is None:
            del vulnerabilities[-1]["solution"]
    tool = {"id": "zazil", "name": "Zazil Mobile Sec", "version": __version__, "vendor": VENDOR,
            "url": "https://github.com/zazil-sec/zazil"}
    return {
        "version": GITLAB_SAST_VERSION,
        "scan": {
            "analyzer": dict(tool),
            "scanner": dict(tool),
            "type": "sast",
            "start_time": stamp,
            "end_time": stamp,
            "status": "success",
        },
        "vulnerabilities": vulnerabilities,
    }


def to_codequality(doc: dict[str, Any], *, path_prefix: str = "") -> list[dict[str, Any]]:
    issues = []
    for f in _located(findings_from_document(doc)):
        assert f.location is not None
        path = _path(f, path_prefix)
        issues.append({
            "type": "issue",
            "check_name": f.rule_id,
            "description": f"{f.title} [{', '.join(f.masvs + f.cwe)}]" if f.masvs or f.cwe else f.title,
            "categories": ["Security"],
            "severity": CODEQUALITY_SEVERITY[f.severity],
            "fingerprint": hashlib.md5(f"{f.id}:{path}".encode(), usedforsecurity=False).hexdigest(),
            "location": {"path": path, "lines": {"begin": f.location.start_line or 1}},
        })
    return issues


def export(doc: dict[str, Any], fmt: str, *, path_prefix: str = "") -> Any:
    if fmt == "gitlab-sast":
        return to_gitlab_sast(doc, path_prefix=path_prefix)
    if fmt == "codequality":
        return to_codequality(doc, path_prefix=path_prefix)
    raise ValueError(f"Unknown format {fmt!r}. Choose from {', '.join(FORMATS)}")
