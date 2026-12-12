"""Normalize Opengrep JSON output (``opengrep scan --json``) run with Zazil's own rules.

Every rule in ``src/zazil/rules`` carries its mapping in ``metadata`` (CWE, MASVS
v2 controls, MASTG tests per platform, the fix and an example), so this module
only reads the output. The matched code is not copied into the report (it may
hold secrets); the location (file and lines) is enough to find it.

Results of ``metadata.kind: protection`` rules are not findings: they are
returned apart as the protections the code implements.
"""

from __future__ import annotations

from typing import Any

from zazil import masvs as mas
from zazil import ruleset
from zazil.findings import SEVERITIES, Finding, Location, deduplicate
from zazil.normalizers._source import mastg_tests, platform_of_path
from zazil.normalizers.mobsf import _cwes

ENGINE = "opengrep"
CODE_SUFFIXES = (".dart", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".cs", ".kt")
CONFIG_NAMES = ("capacitor.config.", "app.config.")
SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
MAX_LINES = 50


def _severity(meta: dict[str, Any], raw: str) -> str:
    wanted = str(meta.get("severity", "")).lower()
    return wanted if wanted in SEVERITIES else SEVERITY.get(raw.upper(), "low")


def _list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v]
    return []


def _mastg(meta: dict[str, Any], platform: str, controls: list[str]) -> list[str]:
    given = meta.get("mastg")
    if isinstance(given, dict):
        platforms = [platform] if platform else ["android", "ios"]
        tests = [t for p in platforms for t in _list(given.get(p))]
        known = mas.tests()
        return sorted({t for t in tests if t in known})
    if given:
        return sorted(set(_list(given)))
    return mastg_tests(platform, controls=controls)


def _section(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    if name.startswith(CONFIG_NAMES) or not name.endswith(CODE_SUFFIXES):
        return "config"
    return "code"


def _path(result: dict[str, Any]) -> str:
    return str(result.get("path", "")).replace("\\", "/").removeprefix("./").removeprefix("/src/")


def normalize(output: dict[str, Any], default_platform: str = "") -> tuple[list[Finding], dict[str, list[str]]]:
    """(findings, protections): protections maps a protection name to the places that implement it."""
    findings: list[Finding] = []
    protections: dict[str, list[str]] = {}
    for result in output.get("results") or []:
        extra = result.get("extra") or {}
        meta = extra.get("metadata") or {}
        rule_id = ruleset.resolve_rule_id(str(result.get("check_id", "")))
        path = _path(result)
        start = int((result.get("start") or {}).get("line") or 0)
        end = int((result.get("end") or {}).get("line") or start)
        if meta.get("kind") == "protection":
            where = f"{path}:{start}" if start else path
            protections.setdefault(str(meta.get("provides") or rule_id), []).append(where)
            continue
        platform = str(meta.get("platform") or "") or platform_of_path(path, default_platform)
        controls = [c for c in _list(meta.get("masvs")) if mas.is_control(c)]
        lines = list(range(start, max(start, end) + 1))[:MAX_LINES] if start else []
        message = " ".join(str(extra.get("message", "")).split())
        findings.append(
            Finding(
                engine=ENGINE,
                rule_id=f"{ENGINE}/{rule_id}",
                title=str(meta.get("title") or message.split(". ")[0] or rule_id)[:200],
                severity=_severity(meta, str(extra.get("severity", ""))),
                description=message,
                section=_section(path),
                platform=platform,
                location=Location(path, "SOURCE", lines),
                cwe=_cwes(_list(meta.get("cwe"))),
                masvs=controls,
                mastg=_mastg(meta, platform, controls),
                references=_list(meta.get("references")),
                remediation=" ".join(str(meta.get("fix") or "").split()),
                remediation_code=str(meta.get("fix-example") or "").rstrip(),
            )
        )
    for places in protections.values():
        places.sort()
    return deduplicate(findings), protections


def engine_info(output: dict[str, Any], version: str = "", how: str = "") -> dict[str, Any]:
    errors = [e for e in output.get("errors") or [] if isinstance(e, dict)]
    # Files Opengrep could not fully parse are warnings, not failures.
    fatal = [e for e in errors if str(e.get("level", "error")) == "error" and "Syntax error" not in str(e.get("type"))]
    return {
        "name": ENGINE,
        "display_name": "Opengrep",
        "version": version or str(output.get("version") or ""),
        "url": "https://github.com/opengrep/opengrep",
        "runner": how,
        "rules": "zazil",
        "errors": len(fatal),
        "warnings": len(errors) - len(fatal),
    }
