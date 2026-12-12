"""End-to-end scan pipeline.

* An APK or IPA goes through MobSF (binary analysis).
* A source folder goes through mobsfscan, Gitleaks and OSV-Scanner (:mod:`zazil.sources`).
* Both together (``zazil scan app.apk --source ./app``) give one merged report.

Every engine's findings are normalized into one ``zazil-findings.json`` and SARIF file.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from zazil import appinfo, sources
from zazil import findings as zf
from zazil.mobsf import SUPPORTED_SUFFIXES, MobSFClient
from zazil.normalizers import mobsf as mobsf_normalizer
from zazil.normalizers._source import project_platform
from zazil.progress import Progress
from zazil.tools import ToolRunner

FINDINGS_FILE = "zazil-findings.json"
SARIF_FILE = "zazil-report.sarif"


class ScanTargetError(Exception):
    """The scan target cannot be handled yet."""


@dataclass
class ScanResult:
    target: Path
    file_hash: str
    output_dir: Path
    report_path: Path | None
    pdf_path: Path | None
    findings_path: Path | None = None
    sarif_path: Path | None = None
    summary: dict[str, Any] = field(default_factory=dict)
    findings: dict[str, Any] = field(default_factory=dict)
    source: Path | None = None
    engines: list[dict[str, Any]] = field(default_factory=list)
    app: dict[str, Any] = field(default_factory=dict)


def validate_target(target: Path, source: Path | None = None) -> None:
    if not target.exists():
        raise ScanTargetError(f"{target} does not exist")
    if target.is_dir():
        if source is not None:
            raise ScanTargetError("--source goes with an .apk or .ipa; to scan only a folder, pass it as the target")
        return
    if target.suffix.lower() not in SUPPORTED_SUFFIXES:
        supported = ", ".join(sorted(SUPPORTED_SUFFIXES))
        raise ScanTargetError(f"Unsupported file type {target.suffix!r}. Supported: {supported} or a source folder")
    if source is not None and not source.is_dir():
        raise ScanTargetError(f"--source {source} is not a folder")


def is_binary(target: Path) -> bool:
    return target.is_file()


def source_dir_name(folder: Path) -> str:
    resolved = folder.resolve()
    digest = hashlib.sha256(str(resolved).encode("utf-8")).hexdigest()[:12]
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", resolved.name or "source").strip("-.") or "source"
    return f"{name}-src-{digest}"


def source_target_info(scan: sources.SourceScan) -> dict[str, Any]:
    root = scan.root.resolve()
    info = {
        "kind": "source",
        "file_name": root.name,
        "path": str(root),
        "platform": project_platform(scan.detected.get("platforms", [])),
        "platforms": scan.detected.get("platforms", []),
        "frameworks": scan.detected.get("frameworks", []),
    }
    app = appinfo.source_app_info(root, scan.detected)
    if app:
        info["app"] = app
    return info


class _MobSFLogWatcher:
    """Polls MobSF's scan log while the (blocking) scan call runs, to show its current step."""

    def __init__(self, client: MobSFClient, file_hash: str, progress: Progress, step: str, interval: float = 2.0):
        self.client, self.file_hash, self.progress, self.step, self.interval = client, file_hash, progress, step, interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                logs = self.client.scan_logs(self.file_hash)
            except Exception:  # noqa: BLE001 - the log is a nicety; never break the scan
                continue
            if logs and isinstance(logs[-1], dict) and logs[-1].get("status"):
                self.progress.update(self.step, f"MobSF: {logs[-1]['status']}")

    def __enter__(self) -> "_MobSFLogWatcher":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        self._thread.join(timeout=5)


def summarize(scorecard: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    """Pull the headline numbers out of MobSF's scorecard and report."""

    def count(key: str) -> int:
        value = scorecard.get(key)
        return len(value) if isinstance(value, list) else 0

    return {
        "app_name": report.get("app_name") or scorecard.get("app_name") or "",
        "identifier": report.get("package_name") or report.get("bundle_id") or "",
        "version": report.get("version_name") or report.get("app_version") or "",
        "security_score": scorecard.get("security_score"),
        "high": count("high"),
        "warning": count("warning"),
        "info": count("info"),
        "secure": count("secure"),
        "hotspot": count("hotspot"),
    }


def write_documents(
    items: list[zf.Finding],
    output_dir: Path,
    *,
    target: dict[str, Any],
    target_name: str,
    engines: list[dict[str, Any]],
) -> dict[str, Any]:
    """Write zazil-findings.json and zazil-report.sarif for already normalized findings."""
    items = zf.merge_across_engines(items)
    doc = zf.findings_document(items, target=target, engines=engines)
    sarif = zf.to_sarif(items, target_name=target_name, engines=engines, source_root=zf.source_root_of(target))
    (output_dir / FINDINGS_FILE).write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
    (output_dir / SARIF_FILE).write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    return doc


def write_findings(report: dict[str, Any], output_dir: Path, target_name: str) -> dict[str, Any]:
    """Normalize a MobSF report and write zazil-findings.json and zazil-report.sarif."""
    return write_documents(
        mobsf_normalizer.normalize(report, target_name),
        output_dir,
        target=mobsf_normalizer.target_info(report, target_name),
        target_name=target_name,
        engines=[mobsf_normalizer.engine_info(report)],
    )


def load_findings(output_dir: Path) -> dict[str, Any] | None:
    """The findings document of a report folder, built from mobsf-report.json if missing or stale."""
    path = output_dir / FINDINGS_FILE
    if path.is_file():
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            if doc.get("schema") == zf.SCHEMA:
                return doc
        except ValueError:
            pass
    report_path = output_dir / "mobsf-report.json"
    if not report_path.is_file():
        return None
    report = json.loads(report_path.read_text(encoding="utf-8"))
    return write_findings(report, output_dir, str(report.get("file_name") or output_dir.name))


def run_scan(
    client: MobSFClient | None,
    target: Path,
    output_root: Path,
    *,
    source: Path | None = None,
    pdf: bool = False,
    rescan: bool = False,
    engines: list[str] | None = None,
    runner: ToolRunner | None = None,
    offline_deps: bool = False,
    log: Callable[[str], None] = lambda _msg: None,
    progress: Progress | None = None,
    output_dir: Path | None = None,
) -> ScanResult:
    """Scan an APK/IPA (MobSF), a source folder (mobsfscan, Gitleaks, OSV-Scanner) or both.

    ``progress`` receives every step as it starts and ends (the UI's live view).
    ``output_dir`` overrides the report folder (by default one per app hash or
    source path under ``output_root``, so a new scan replaces the previous one).
    """
    validate_target(target, source)
    binary = target if is_binary(target) else None
    folder = source if binary else target
    progress = progress or Progress()
    plan_steps(progress, binary=binary, folder=folder, pdf=pdf, engines=engines)

    items: list[zf.Finding] = []
    engine_infos: list[dict[str, Any]] = []
    target_meta: dict[str, Any] = {}
    summary: dict[str, Any] = {}
    file_hash = ""
    report_path: Path | None = None
    pdf_path: Path | None = None

    if binary is not None:
        if client is None:
            raise ScanTargetError("Scanning an APK or IPA needs MobSF (no client given)")
        log("Waiting for MobSF...")
        progress.start("mobsf-ready")
        client.wait_until_ready()
        progress.done("mobsf-ready")

        log(f"Uploading {binary.name}...")
        progress.start("mobsf-upload", f"{binary.stat().st_size / 1048576:.1f} MB")
        upload = client.upload(binary)
        file_hash = upload.hash
        progress.done("mobsf-upload", f"hash {upload.hash}")

        log(f"Scanning (hash {upload.hash}). This can take a few minutes...")
        progress.start("mobsf-scan", "Decompiling and analyzing. This can take a few minutes")
        with _MobSFLogWatcher(client, upload.hash, progress, "mobsf-scan"):
            client.scan(upload.hash, rescan=rescan)
        progress.done("mobsf-scan", "Analysis finished")

        log("Fetching report...")
        progress.start("mobsf-report")
        report = client.report_json(upload.hash)
        scorecard = client.scorecard(upload.hash)

        output_dir = output_dir or output_root / f"{binary.stem}-{upload.hash[:12]}"
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "mobsf-report.json"
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        (output_dir / "mobsf-scorecard.json").write_text(
            json.dumps(scorecard, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        mobsf_items = mobsf_normalizer.normalize(report, binary.name)
        items += mobsf_items
        engine_infos.append({**mobsf_normalizer.engine_info(report), "status": "ok"})
        target_meta = mobsf_normalizer.target_info(report, binary.name)
        target_meta["app"] = appinfo.binary_app_info(report)
        summary = summarize(scorecard, report)
        progress.done(
            "mobsf-report",
            f"{len(mobsf_items)} finding(s), security score {summary.get('security_score', 'n/a')}",
            findings=len(mobsf_items),
        )
        if pdf:
            log("Downloading PDF report...")
            progress.start("mobsf-pdf")
            pdf_path = output_dir / "mobsf-report.pdf"
            pdf_path.write_bytes(client.download_pdf(upload.hash))
            progress.done("mobsf-pdf")
    else:
        assert folder is not None
        output_dir = output_dir or output_root / source_dir_name(folder)
        output_dir.mkdir(parents=True, exist_ok=True)

    if folder is not None:
        log(f"Scanning source folder {folder}...")
        scan = sources.scan_folder(
            folder, output_dir, engines=engines, runner=runner, offline_deps=offline_deps, log=log, progress=progress
        )
        items += scan.findings
        engine_infos += scan.engines
        source_meta = source_target_info(scan)
        if binary is None:
            target_meta = source_meta
            app = source_meta.get("app", {})
            summary = {
                "app_name": app.get("name") or source_meta["file_name"],
                "identifier": app.get("identifier", ""),
                "version": app.get("version", ""),
                "security_score": None,
            }
        else:
            target_meta = {**target_meta, "source": source_meta}
            target_meta["app"] = appinfo.merge(target_meta.get("app", {}), source_meta.get("app", {}))

    log("Mapping findings to MASVS/MASTG...")
    progress.start("normalize")
    target_name = binary.name if binary else str(target_meta.get("file_name") or "source")
    doc = write_documents(items, output_dir, target=target_meta, target_name=target_name, engines=engine_infos)
    total = doc["summary"]["total"]
    progress.done("normalize", f"{total} finding(s) after merging duplicates", findings=total)

    return ScanResult(
        target=target,
        file_hash=file_hash,
        output_dir=output_dir,
        report_path=report_path,
        pdf_path=pdf_path,
        findings_path=output_dir / FINDINGS_FILE,
        sarif_path=output_dir / SARIF_FILE,
        summary=summary,
        findings=doc["summary"],
        source=folder,
        engines=engine_infos,
        app=target_meta.get("app", {}),
    )


def plan_steps(
    progress: Progress, *, binary: Path | None, folder: Path | None, pdf: bool, engines: list[str] | None
) -> None:
    """Every step run_scan will take, in order, so the UI can show what is still to come."""
    if binary is not None:
        progress.add("mobsf-ready", "Connect to MobSF")
        progress.add("mobsf-upload", f"Upload {binary.name} to MobSF")
        progress.add("mobsf-scan", "MobSF binary analysis")
        progress.add("mobsf-report", "Fetch MobSF report and app details")
        if pdf:
            progress.add("mobsf-pdf", "Download MobSF PDF report")
    if folder is not None:
        sources.plan_source_steps(progress, engines)
    progress.add("normalize", "Map findings to MASVS/MASTG and merge duplicates")
