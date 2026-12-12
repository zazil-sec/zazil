"""Normalize a MobSF static-analysis report (``report_json``) into Zazil findings.

MobSF labels its code rules with MASVS v1 ids and CWE, but most other sections
(manifest, certificate, network security, ATS, Mach-O checks...) carry no
standard ids. ``RULES`` below is our own table that fills that gap: for each
MobSF rule it names the MASVS v1 requirement (so the MASTG catalog yields the v2
control and tests), or the v2 control directly, plus the CWE.

The table and this module are written from MobSF's documented JSON output; no
MobSF code is used (MobSF is GPL-3.0 and only runs as a separate service).

What becomes a finding mirrors MobSF's own AppSec scorecard: "secure"/"good"
results are dropped, and "info" results of the manifest and certificate
sections are skipped as MobSF does.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

from zazil import masvs as mas
from zazil.findings import Finding, Location, deduplicate

ENGINE = "mobsf"
SEVERITY = {"high": "high", "warning": "medium", "info": "low", "hotspot": "info"}
_CWE = re.compile(r"CWE-(\d+)", re.I)
_TAG = re.compile(r"<[^>]+>")


@dataclass(frozen=True)
class Rule:
    """How one MobSF rule maps to standards. Give ``v1`` when a MASVS v1 id fits
    (it also yields MASTG tests); give ``masvs`` to name v2 controls directly."""

    v1: tuple[str, ...] = ()
    masvs: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()


def _r(v1: str = "", masvs: str = "", cwe: str = "") -> Rule:
    split = lambda s: tuple(x for x in s.split() if x)  # noqa: E731
    return Rule(v1=split(v1), masvs=split(masvs), cwe=split(cwe))


EXPORTED = _r("MSTG-PLATFORM-4", cwe="CWE-926")
TASK_HIJACK = _r(masvs="MASVS-PLATFORM-3", cwe="CWE-1021")

# Rule keys are "<section>/<rule>". For sections without stable rule ids MobSF
# gives only a title, so those keys are matched by keywords (see _keyword_rule).
RULES: dict[str, Rule] = {
    # AndroidManifest.xml
    "manifest/clear_text_traffic": _r("MSTG-NETWORK-2", cwe="CWE-319"),
    "manifest/has_network_security": _r("MSTG-NETWORK-2"),
    "manifest/vulnerable_os_version": _r(masvs="MASVS-CODE-1", cwe="CWE-1104"),
    "manifest/vulnerable_os_version2": _r(masvs="MASVS-CODE-1", cwe="CWE-1104"),
    "manifest/app_is_debuggable": _r("MSTG-CODE-2", cwe="CWE-489"),
    "manifest/app_in_test_mode": _r("MSTG-CODE-2", cwe="CWE-489"),
    "manifest/app_allowbackup": _r("MSTG-STORAGE-8", cwe="CWE-530"),
    "manifest/allowbackup_not_set": _r("MSTG-STORAGE-8", cwe="CWE-530"),
    "manifest/direct_boot_aware": _r("MSTG-STORAGE-2", cwe="CWE-312"),
    "manifest/task_affinity_set": TASK_HIJACK,
    "manifest/non_standard_launchmode": TASK_HIJACK,
    "manifest/task_hijacking": TASK_HIJACK,
    "manifest/task_hijacking2": TASK_HIJACK,
    "manifest/improper_provider_permission": EXPORTED,
    "manifest/dialer_code_found": EXPORTED,
    "manifest/sms_receiver_port_found": EXPORTED,
    "manifest/high_intent_priority_found": _r("MSTG-PLATFORM-4", cwe="CWE-927"),
    "manifest/high_action_priority_found": _r("MSTG-PLATFORM-4", cwe="CWE-927"),
    "manifest/well_known_assetlinks": _r("MSTG-PLATFORM-3", cwe="CWE-939"),
    "manifest/explicitly_exported": EXPORTED,
    "manifest/exported_intent_filter_exists": EXPORTED,
    # Signing certificate
    "certificate/janus": _r("MSTG-CODE-1", cwe="CWE-347"),
    "certificate/debug": _r("MSTG-CODE-1", cwe="CWE-489"),
    "certificate/weak_hash": _r("MSTG-CODE-1", cwe="CWE-328"),
    "certificate/other": _r("MSTG-CODE-1"),
    # network_security_config.xml (Android) and App Transport Security (iOS)
    "network/cleartext": _r("MSTG-NETWORK-2", cwe="CWE-319"),
    "network/user_certs": _r("MSTG-NETWORK-3", cwe="CWE-295"),
    "network/pinning": _r("MSTG-NETWORK-4", cwe="CWE-295"),
    "network/tls": _r("MSTG-NETWORK-2", cwe="CWE-326"),
    "network/other": _r("MSTG-NETWORK-1"),
    # iOS Mach-O hardening
    "macho/nx": _r("MSTG-CODE-9", cwe="CWE-693"),
    "macho/pie": _r("MSTG-CODE-9", cwe="CWE-693"),
    "macho/stack_canary": _r("MSTG-CODE-9", cwe="CWE-121"),
    "macho/arc": _r("MSTG-CODE-9", cwe="CWE-401"),
    "macho/rpath": _r("MSTG-CODE-9", cwe="CWE-426"),
    "macho/symbol": _r("MSTG-CODE-3", cwe="CWE-215"),
    # Whole-app checks
    "secrets/hardcoded_secrets": _r("MSTG-STORAGE-14", cwe="CWE-798"),
    "files/certificate_files": _r("MSTG-STORAGE-14", cwe="CWE-321"),
    "permissions/dangerous_permissions": _r(masvs="MASVS-PRIVACY-1", cwe="CWE-250"),
    "trackers/privacy_trackers": _r(masvs="MASVS-PRIVACY-1", cwe="CWE-359"),
}
_PREFIX_RULES = (("manifest/exported_", EXPORTED),)

_KEYWORDS: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    "certificate": (
        ("janus", ("janus",)),
        ("debug", ("debug",)),
        ("weak_hash", ("sha1", "sha-1", "md5")),
    ),
    "network": (
        ("pinning", ("pin",)),
        ("user_certs", ("user installed", "user certificate", "trust user", "system certificates")),
        ("tls", ("tls version", "tlsversion", "forward secrecy", "forwardsecrecy")),
        ("cleartext", ("cleartext", "clear text", "arbitrary", "insecure http", "insecurehttp")),
    ),
}


def lookup(section: str, rule: str) -> Rule:
    key = f"{section}/{rule}"
    if key in RULES:
        return RULES[key]
    for prefix, mapped in _PREFIX_RULES:
        if key.startswith(prefix):
            return mapped
    return Rule()


def _keyword_rule(section: str, text: str) -> str:
    lowered = text.lower()
    for rule, words in _KEYWORDS.get(section, ()):
        if any(w in lowered for w in words):
            return rule
    return "other"


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:60] or "finding"


def _clean(text: Any) -> str:
    text = str(text or "")
    text = text.replace("<br>", "\n").replace("</br>", "\n").replace("<br/>", "\n")
    return _TAG.sub("", text).strip()


def _cwes(*values: Any) -> list[str]:
    out: list[str] = []
    for value in values:
        for match in _CWE.finditer(str(value or "")):
            cwe = f"CWE-{int(match.group(1))}"
            if cwe not in out:
                out.append(cwe)
    return out


def _lines(spec: Any) -> list[int]:
    return sorted({int(x) for x in re.findall(r"\d+", str(spec or ""))})


def _float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


class _Builder:
    def __init__(self, platform: str, target_name: str) -> None:
        self.platform = platform
        self.target_name = target_name
        self.findings: list[Finding] = []

    def add(
        self,
        *,
        section: str,
        rule: str,
        mobsf_severity: str,
        title: str,
        description: str = "",
        location: Location | None = None,
        components: Iterable[str] = (),
        masvs_v1: Iterable[str] = (),
        cwe: Iterable[str] = (),
        owasp_mobile: str = "",
        cvss: float | None = None,
        references: Iterable[str] = (),
        mapping: Rule | None = None,
    ) -> None:
        severity = SEVERITY.get(str(mobsf_severity).lower())
        if severity is None:  # "secure", "good" and unknown levels are not issues
            return
        mapping = mapping or lookup(section, rule)
        v1 = [v for v in (mas.normalize_v1(x) for x in [*masvs_v1, *mapping.v1]) if v]
        v1 = list(dict.fromkeys(v1))
        controls = list(mapping.masvs) or sorted({c for x in v1 for c in mas.v1_to_v2(x)})
        cwes = list(dict.fromkeys([*cwe, *mapping.cwe]))
        self.findings.append(
            Finding(
                engine=ENGINE,
                rule_id=f"{ENGINE}/{section}/{rule}",
                title=_clean(title) or rule,
                severity=severity,
                description=_clean(description),
                section=section,
                platform=self.platform,
                location=location,
                components=[str(c) for c in components if str(c)],
                cwe=cwes,
                masvs=controls,
                masvs_v1=v1,
                mastg=mas.tests_for(self.platform, v1_ids=v1, controls_v2=controls),
                owasp_mobile=owasp_mobile or "",
                cvss=cvss if cvss else None,
                references=[r for r in references if r],
            )
        )


def detect_platform(report: dict[str, Any]) -> str:
    if report.get("bundle_id") is not None or "ats_analysis" in report or "macho_analysis" in report:
        return "ios"
    return "android"


def _code(b: _Builder, findings: dict[str, Any], prefix: str) -> None:
    for rule_id, item in (findings or {}).items():
        meta = item.get("metadata", {})
        files = item.get("files") or {}
        common = dict(
            section="code",
            rule=f"{prefix}{rule_id}",
            mobsf_severity=meta.get("severity", ""),
            title=meta.get("description", rule_id),
            description=meta.get("description", ""),
            masvs_v1=[meta.get("masvs", "")],
            cwe=_cwes(meta.get("cwe")),
            owasp_mobile=meta.get("owasp-mobile", ""),
            cvss=_float(meta.get("cvss")),
            references=[meta.get("ref", "")],
        )
        if not files:
            b.add(**common)
        for path, lines in files.items():
            b.add(location=Location(path.lstrip("/"), "DECOMPILED", _lines(lines)), **common)


def _android(b: _Builder, report: dict[str, Any]) -> None:
    for sev, description, title in (report.get("certificate_analysis") or {}).get("certificate_findings", []):
        if sev == "info":
            continue
        b.add(
            section="certificate",
            rule=_keyword_rule("certificate", f"{title} {description}"),
            mobsf_severity=sev,
            title=title,
            description=description,
            location=Location("META-INF/"),
        )

    for item in (report.get("network_security") or {}).get("network_findings", []):
        text = str(item.get("description", ""))
        title, _, rest = text.partition(".")
        b.add(
            section="network",
            rule=_keyword_rule("network", text),
            mobsf_severity=item.get("severity", ""),
            title=title or text,
            description=rest.strip(),
            location=Location("res/xml/"),
            components=item.get("scope") or [],
        )

    for item in (report.get("manifest_analysis") or {}).get("manifest_findings", []):
        if item.get("severity") == "info":
            continue
        rule = str(item.get("rule") or _slug(str(item.get("title", ""))))
        b.add(
            section="manifest",
            rule=rule,
            mobsf_severity=item.get("severity", ""),
            title=item.get("title", ""),
            description=item.get("description", ""),
            location=Location("AndroidManifest.xml"),
            # Keep the component names so each exported activity stays its own finding.
            components=[_clean(item.get("title", ""))] if item.get("component") else [],
        )


def _ios(b: _Builder, report: dict[str, Any]) -> None:
    for item in (report.get("ats_analysis") or {}).get("ats_findings", []):
        issue = str(item.get("issue", ""))
        b.add(
            section="network",
            rule=_keyword_rule("network", f"{issue} {item.get('description', '')}"),
            mobsf_severity=item.get("severity", ""),
            title=issue,
            description=item.get("description", ""),
            location=Location("Info.plist"),
            components=[issue],
        )

    binary = (report.get("binary_analysis") or {})
    for title, item in (binary.get("findings", {}) if isinstance(binary, dict) else {}).items():
        b.add(
            section="binary",
            rule=_slug(title),
            mobsf_severity=item.get("severity", ""),
            title=title,
            description=item.get("detailed_desc", ""),
            masvs_v1=[item.get("masvs", "")],
            cwe=_cwes(item.get("cwe")),
            owasp_mobile=item.get("owasp-mobile", ""),
            cvss=_float(item.get("cvss")),
        )

    macho = report.get("macho_analysis") or {}
    titles = {
        "nx": "NX bit is not set for the app binary",
        "pie": "App binary is not built as PIE",
        "stack_canary": "App binary has no stack canary",
        "arc": "App binary is not compiled with ARC",
        "rpath": "App binary has @rpath set",
        "symbol": "App binary symbols are not stripped",
    }
    for key, title in titles.items():
        check = macho.get(key)
        if isinstance(check, dict) and check.get("severity") in {"high", "warning"}:
            b.add(
                section="macho",
                rule=key,
                mobsf_severity=check["severity"],
                title=title,
                description=check.get("description", ""),
            )


def _common(b: _Builder, report: dict[str, Any]) -> None:
    _code(b, (report.get("code_analysis") or {}).get("findings", {}), "")
    _code(b, (report.get("js_analysis") or {}).get("findings", {}), "js_")

    dangerous = sorted(
        name
        for name, meta in (report.get("permissions") or {}).items()
        if isinstance(meta, dict) and meta.get("status") == "dangerous"
    )
    if dangerous:
        b.add(
            section="permissions",
            rule="dangerous_permissions",
            mobsf_severity="hotspot",
            title=f"App requests {len(dangerous)} dangerous permission(s)",
            description="Check that each permission is needed:\n" + "\n".join(dangerous),
        )

    cert_files: list[str] = []
    for item in report.get("file_analysis") or []:
        if not isinstance(item, dict):
            continue
        label = str(item.get("finding") or item.get("issue") or "")
        if "cert" in label.lower():
            for f in item.get("files") or []:
                cert_files.append(f["file_path"] if isinstance(f, dict) else str(f))
    for path in cert_files:
        b.add(
            section="files",
            rule="certificate_files",
            mobsf_severity="hotspot",
            title="Certificate or key file bundled in the app",
            description="Make sure this file holds no private key or other secret material.",
            location=Location(str(path).lstrip("/")),
        )

    for item in report.get("firebase_urls") or []:
        if isinstance(item, dict):
            b.add(
                section="firebase",
                rule=_slug(str(item.get("title", "firebase"))),
                mobsf_severity=item.get("severity", ""),
                title=item.get("title", ""),
                description=item.get("description", ""),
            )

    for domain, meta in (report.get("domains") or {}).items():
        if isinstance(meta, dict) and meta.get("bad") == "yes":
            b.add(
                section="domains",
                rule="malicious_domain",
                mobsf_severity="high",
                title=f"App contacts a domain flagged as malicious: {domain}",
                components=[domain],
            )

    trackers = report.get("trackers") or {}
    count = len(trackers.get("trackers") or []) if isinstance(trackers, dict) else 0
    if count:
        names = [t.get("name", "") for t in trackers.get("trackers", []) if isinstance(t, dict)]
        b.add(
            section="trackers",
            rule="privacy_trackers",
            mobsf_severity="high" if count > 4 else "warning",
            title=f"App includes {count} privacy tracker(s)",
            description="\n".join(n for n in names if n),
        )

    secrets = report.get("secrets") or []
    if len(secrets) > 1:
        # The values stay in mobsf-report.json; they are not copied into SARIF.
        b.add(
            section="secrets",
            rule="hardcoded_secrets",
            mobsf_severity="warning",
            title=f"App may contain {len(secrets)} hardcoded secret(s)",
            description=(
                "MobSF found strings that look like keys, tokens or passwords. "
                "Review the 'secrets' list in mobsf-report.json."
            ),
        )


def normalize(report: dict[str, Any], target_name: str = "") -> list[Finding]:
    """All findings in a MobSF report, deduplicated."""
    platform = detect_platform(report)
    b = _Builder(platform, target_name or str(report.get("file_name", "")))
    if platform == "android":
        _android(b, report)
    else:
        _ios(b, report)
    _common(b, report)
    return deduplicate(b.findings)


def engine_info(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": ENGINE,
        "display_name": "MobSF",
        "version": str(report.get("version") or ""),
        "url": "https://github.com/MobSF/Mobile-Security-Framework-MobSF",
    }


def target_info(report: dict[str, Any], file_name: str = "") -> dict[str, Any]:
    return {
        "file_name": file_name or report.get("file_name", ""),
        "platform": detect_platform(report),
        "app_name": report.get("app_name", ""),
        "identifier": report.get("package_name") or report.get("bundle_id") or "",
        "version": report.get("version_name") or report.get("app_version") or "",
        "sha256": report.get("sha256", ""),
    }
