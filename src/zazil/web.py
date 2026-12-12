"""Local web UI for Zazil (`zazil ui`).

A small FastAPI app served on 127.0.0.1. It reuses the same scan pipeline as
the CLI. The start page lists projects (:mod:`zazil.projects`); a project scans
an uploaded APK or IPA (MobSF), the path of a source folder on this machine
(mobsfscan, Opengrep, Gitleaks, OSV-Scanner), or both. While a scan runs, the
page polls its step-by-step progress (:mod:`zazil.progress`); afterwards it
browses or downloads the reports saved under the output folder.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from zazil import __version__, appinfo
from zazil import masvs as mas
from zazil.config import ConfigError, Settings
from zazil.mobsf import SUPPORTED_SUFFIXES, MobSFClient, MobSFError
from zazil.progress import Progress
from zazil.projects import ProjectStore, slug
from zazil.scan import FINDINGS_FILE, ScanTargetError, load_findings, run_scan
from zazil.sources import RAW_FILES, parse_engines
from zazil.tools import TOOLS, ToolError, ToolRunner

# Files a report folder may serve, mapped to their media type.
REPORT_FILES = {
    "mobsf-report.json": "application/json",
    "mobsf-scorecard.json": "application/json",
    "mobsf-report.pdf": "application/pdf",
    "zazil-findings.json": "application/json",
    "zazil-report.sarif": "application/sarif+json",
    **{name: "application/json" for name in RAW_FILES.values()},
}
REPORT_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
# Header the page sends on every POST. Browsers cannot add it cross-origin
# without a CORS preflight, which this server never grants.
CSRF_HEADER = "x-zazil"

ClientFactory = Callable[[Settings], MobSFClient]


@dataclass
class Job:
    id: str
    file_name: str
    project_id: str = ""
    status: str = "queued"  # queued | running | done | error
    log: list[str] = field(default_factory=list)
    error: str | None = None
    report: str | None = None
    summary: dict[str, Any] | None = None
    started: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    progress: Progress = field(default_factory=Progress)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "file_name": self.file_name,
            "project_id": self.project_id,
            "status": self.status,
            "log": list(self.log),
            "error": self.error,
            "report": self.report,
            "summary": self.summary,
            "started": self.started,
            "progress": self.progress.snapshot(),
        }


def mas_refs(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Titles and links for the MASVS controls and MASTG tests these findings cite."""
    controls, tests = mas.controls(), mas.tests()
    used_controls = sorted({c for f in findings for c in f.get("masvs", [])})
    used_tests = sorted({t for f in findings for t in f.get("mastg", [])})
    return {
        "masvs": {c: {"statement": controls[c]["statement"], "url": controls[c]["url"]} for c in used_controls if c in controls},
        "mastg": {
            t: {"title": tests[t]["title"], "url": tests[t]["url"], "status": tests[t]["status"]}
            for t in used_tests
            if t in tests
        },
    }


def is_report(path: Path) -> bool:
    return (path / "mobsf-report.json").is_file() or (path / FINDINGS_FILE).is_file()


def _findings_target_kinds(path: Path) -> set[str]:
    target = (_read_json(path / FINDINGS_FILE).get("target") or {}) if (path / FINDINGS_FILE).is_file() else {}
    kinds = {target.get("kind", "")}
    if target.get("source"):
        kinds.add("source")
    return kinds


def report_kind(path: Path) -> str:
    """binary, source or binary+source."""
    binary = (path / "mobsf-report.json").is_file()
    # The raw engine files are missing when every source engine was skipped: ask the findings file.
    source = any((path / f).is_file() for f in RAW_FILES.values()) or "source" in _findings_target_kinds(path)
    return "binary+source" if binary and source else "source" if source else "binary"


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    except (ValueError, OSError):
        return {}
    return data if isinstance(data, dict) else {}


def report_item(path: Path) -> dict[str, Any]:
    """The summary of one report folder shown in lists (projects, history)."""
    report = path / FINDINGS_FILE if (path / FINDINGS_FILE).is_file() else path / "mobsf-report.json"
    meta = _read_json(path / "zazil-meta.json")
    doc = _read_json(path / FINDINGS_FILE)
    target = doc.get("target") or {}
    if not meta and doc:
        # Scanned from the CLI: no UI metadata, but the findings file names the app.
        meta = {
            "file_name": target.get("file_name"),
            "summary": {"app_name": target.get("app_name") or target.get("file_name"), "security_score": None},
            "findings": doc.get("summary"),
        }
    app = target.get("app") or {}
    return {
        "name": path.name,
        "file_name": meta.get("file_name") or path.name,
        "scanned_at": meta.get("scanned_at")
        or datetime.fromtimestamp(report.stat().st_mtime, timezone.utc).isoformat(),
        "summary": meta.get("summary"),
        "findings": meta.get("findings") or doc.get("summary"),
        "has_pdf": (path / "mobsf-report.pdf").is_file(),
        "kind": report_kind(path),
        "app": app,
    }


def _default_client(settings: Settings) -> MobSFClient:
    return MobSFClient(settings.mobsf_url, settings.mobsf_api_key)


def create_app(
    output_root: Path = Path("zazil-out"),
    *,
    env_file: Path | None = None,
    client_factory: ClientFactory = _default_client,
    runner: ToolRunner | None = None,
    run_in_thread: bool = True,
) -> FastAPI:
    app = FastAPI(title="Zazil Mobile Sec", version=__version__, docs_url=None, redoc_url=None)
    # Reject requests whose Host is not local (protects against DNS rebinding).
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "[::1]", "testserver"])

    output_root = output_root.resolve()
    jobs: dict[str, Job] = {}
    lock = threading.Lock()
    store = ProjectStore(output_root, is_report)

    def check_csrf(request: Request) -> None:
        if request.headers.get(CSRF_HEADER) != "1":
            raise HTTPException(status_code=403, detail="Missing X-Zazil header")

    def report_dir(name: str) -> Path:
        if not REPORT_NAME.match(name) or name in {".", ".."}:
            raise HTTPException(status_code=404, detail="Report not found")
        path = output_root / name
        if not is_report(path):
            raise HTTPException(status_code=404, detail="Report not found")
        return path

    def run_job(
        job: Job,
        upload_path: Path | None,
        source: Path | None,
        pdf: bool,
        rescan: bool,
        engines: list[str],
        offline_deps: bool,
    ) -> None:
        def log(msg: str) -> None:
            with lock:
                job.log.append(msg)

        job.status = "running"
        project = store.get(job.project_id) if job.project_id else None
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        output_dir = output_root / f"{slug(project['name'] if project else job.file_name)}-{stamp}-{job.id[:6]}"
        try:
            options = dict(
                pdf=pdf, rescan=rescan, engines=engines, runner=runner or ToolRunner(),
                offline_deps=offline_deps, log=log, progress=job.progress, output_dir=output_dir,
            )
            if upload_path is not None:
                settings = Settings.load(env_file)
                with client_factory(settings) as client:
                    result = run_scan(client, upload_path, output_root, source=source, **options)
            else:
                assert source is not None
                result = run_scan(None, source, output_root, **options)
            meta = {
                "file_name": job.file_name,
                "scanned_at": job.started,
                "summary": result.summary,
                "findings": result.findings,
            }
            (result.output_dir / "zazil-meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
            job.report = result.output_dir.name
            job.summary = result.summary
            if job.project_id:
                store.add_report(job.project_id, job.report)
            log("Done.")
            job.status = "done"
        except (ConfigError, ScanTargetError, MobSFError, ToolError) as exc:
            job.error = str(exc)
            job.progress.fail_running(job.error)
            job.status = "error"
        except Exception as exc:  # noqa: BLE001 - surface anything unexpected in the UI
            job.error = f"Unexpected error: {exc}"
            job.progress.fail_running(job.error)
            job.status = "error"
        finally:
            if upload_path is not None:
                shutil.rmtree(upload_path.parent, ignore_errors=True)

    # Read the page once, so it always matches the API code this process runs
    # (an editable install would otherwise serve a newer page to an older server).
    page = resources.files("zazil").joinpath("static/index.html").read_text(encoding="utf-8")

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return page

    @app.get("/api/status")
    def status() -> dict[str, Any]:
        tool_runner = runner or ToolRunner()
        info: dict[str, Any] = {
            "version": __version__,
            "output": str(output_root),
            "tools": {
                name: {"display_name": spec.display_name, "runner": tool_runner.how(spec)}
                for name, spec in TOOLS.items()
            },
        }
        try:
            settings = Settings.load(env_file)
        except ConfigError as exc:
            return {**info, "mobsf": "config_error", "message": str(exc)}
        info["mobsf_url"] = settings.mobsf_url
        try:
            with client_factory(settings) as client:
                client.wait_until_ready(timeout=0, interval=0)
        except MobSFError as exc:
            return {**info, "mobsf": "down", "message": str(exc)}
        return {**info, "mobsf": "up"}

    @app.post("/api/scans", status_code=202)
    def start_scan(
        request: Request,
        file: UploadFile | None = File(None),
        source: str = Form(""),
        pdf: bool = Form(True),
        rescan: bool = Form(False),
        engines: str = Form(""),
        offline_deps: bool = Form(False),
        project_id: str = Form(""),
        project_name: str = Form(""),
    ) -> dict[str, Any]:
        """Scan an uploaded APK/IPA, a source folder on this machine (by path), or both.

        The scan belongs to ``project_id``; without one, a new project is created
        (named ``project_name``, or after the app once the scan finds its name).
        """
        check_csrf(request)
        project: dict[str, Any] | None = None
        if project_id:
            project = store.get(project_id)
            if project is None:
                raise HTTPException(status_code=404, detail="Project not found")
            if any(j.project_id == project_id and j.status in ("queued", "running") for j in jobs.values()):
                raise HTTPException(status_code=409, detail="A scan of this project is already running")
        source_path: Path | None = None
        if source.strip():
            source_path = Path(source.strip().strip('"')).expanduser()
            if not source_path.is_dir():
                raise HTTPException(status_code=400, detail=f"Source folder not found: {source_path}")
        try:
            engine_list = parse_engines(engines or None)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        upload_path: Path | None = None
        name = ""
        if file is not None and file.filename:
            name = Path(file.filename).name
            if Path(name).suffix.lower() not in SUPPORTED_SUFFIXES:
                supported = ", ".join(sorted(SUPPORTED_SUFFIXES))
                raise HTTPException(status_code=400, detail=f"Unsupported file type. Supported: {supported}")
            tmp_dir = Path(tempfile.mkdtemp(prefix="zazil-upload-"))
            upload_path = tmp_dir / name
            with upload_path.open("wb") as fh:
                shutil.copyfileobj(file.file, fh)
        elif source_path is None:
            raise HTTPException(status_code=400, detail="Choose an APK/IPA, a source folder, or both")
        binary_name = name
        if source_path is not None:
            label = source_path.resolve().name
            name = f"{name} + {label}" if name else label
        if project is None:
            given = project_name.strip()
            project = store.create(
                given or Path(binary_name).stem or (source_path.resolve().name if source_path else "Project"),
                source_path=str(source_path.resolve()) if source_path else "",
                binary_name=binary_name,
                auto_name=not given,
            )
        else:
            changes: dict[str, Any] = {}
            if source_path is not None:
                changes["source_path"] = str(source_path.resolve())
            if binary_name:
                changes["binary_name"] = binary_name
            if changes:
                store.update(project["id"], **changes)
        job = Job(id=uuid.uuid4().hex, file_name=name, project_id=project["id"])
        with lock:
            jobs[job.id] = job
        args = (job, upload_path, source_path, pdf, rescan, engine_list, offline_deps)
        if run_in_thread:
            threading.Thread(target=run_job, args=args, daemon=True).start()
        else:
            run_job(*args)
        return job.as_dict()

    @app.get("/api/scans/{job_id}")
    def get_scan(job_id: str) -> dict[str, Any]:
        job = jobs.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        with lock:
            return job.as_dict()

    @app.get("/api/reports")
    def list_reports() -> list[dict[str, Any]]:
        if not output_root.is_dir():
            return []
        items = [report_item(path) for path in output_root.iterdir() if is_report(path)]
        items.sort(key=lambda item: item["scanned_at"], reverse=True)
        return items

    def active_job(project_id: str) -> dict[str, Any] | None:
        with lock:
            running = [j for j in jobs.values() if j.project_id == project_id]
        running.sort(key=lambda j: j.started, reverse=True)
        if not running or running[0].status not in ("queued", "running", "error"):
            return None
        job = running[0]
        return {"id": job.id, "status": job.status, "error": job.error, "progress": job.progress.snapshot()}

    def project_view(project: dict[str, Any], *, full: bool = False) -> dict[str, Any]:
        reports = [report_item(output_root / name) for name in project.get("reports", []) if is_report(output_root / name)]
        reports.sort(key=lambda item: item["scanned_at"], reverse=True)
        latest = reports[0] if reports else None
        if latest and not latest.get("app") and (output_root / latest["name"] / "mobsf-report.json").is_file():
            # Reports from before app details existed: read them from MobSF's report.
            latest["app"] = appinfo.binary_app_info(_read_json(output_root / latest["name"] / "mobsf-report.json"))
        app_details = appinfo.describe(latest["app"]) if latest and latest.get("app") else []
        view = {
            **{k: v for k, v in project.items() if k != "reports"},
            "scans": len(reports),
            "latest": latest,
            "app": latest.get("app") if latest else {},
            "app_details": app_details,
            "job": active_job(project["id"]),
        }
        if full:
            view["reports"] = reports
        return view

    @app.get("/api/projects")
    def list_projects() -> list[dict[str, Any]]:
        return [project_view(p) for p in store.list()]

    @app.get("/api/projects/{project_id}")
    def get_project(project_id: str) -> dict[str, Any]:
        project = store.get(project_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        return project_view(project, full=True)

    @app.patch("/api/projects/{project_id}")
    async def rename_project(project_id: str, request: Request) -> dict[str, Any]:
        check_csrf(request)
        body = await request.json()
        name = str(body.get("name", "")).strip() if isinstance(body, dict) else ""
        if not name:
            raise HTTPException(status_code=400, detail="Give the project a name")
        project = store.update(project_id, name=name[:120]) if store.get(project_id) else None
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        return project_view(project)

    @app.delete("/api/projects/{project_id}")
    def delete_project(project_id: str, request: Request) -> dict[str, Any]:
        check_csrf(request)
        if active_job(project_id) and active_job(project_id)["status"] in ("queued", "running"):  # type: ignore[index]
            raise HTTPException(status_code=409, detail="Wait for the running scan to finish")
        if store.get(project_id) is None or not store.delete(project_id):
            raise HTTPException(status_code=404, detail="Project not found")
        return {"deleted": project_id}

    @app.get("/api/reports/{name}")
    def get_report(name: str) -> dict[str, Any]:
        """Normalized findings (with MASVS/MASTG), MobSF's scorecard and a summary, for the results view."""
        path = report_dir(name)
        scorecard_path = path / "mobsf-scorecard.json"
        scorecard = json.loads(scorecard_path.read_text(encoding="utf-8")) if scorecard_path.is_file() else {}
        meta_path = path / "zazil-meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
        findings = {
            level: scorecard.get(level) if isinstance(scorecard.get(level), list) else []
            for level in ("high", "warning", "info", "hotspot", "secure")
        }
        try:
            doc = load_findings(path)
        except (ValueError, KeyError, TypeError, OSError) as exc:
            doc = {"error": f"Could not normalize this report: {exc}"}
        if doc and "findings" in doc:
            doc = {**doc, "refs": mas_refs(doc["findings"])}
        app_info = ((doc or {}).get("target") or {}).get("app") or {}
        if not app_info and (path / "mobsf-report.json").is_file():
            # Reports from before app details existed: read them from MobSF's report.
            app_info = appinfo.binary_app_info(_read_json(path / "mobsf-report.json"))
        return {
            "app": app_info,
            "app_details": appinfo.describe(app_info),
            "name": name,
            "file_name": meta.get("file_name") or name,
            "normalized": doc,
            "summary": meta.get("summary"),
            "security_score": scorecard.get("security_score"),
            "findings": findings,
            "has_pdf": (path / "mobsf-report.pdf").is_file(),
            "has_mobsf": (path / "mobsf-report.json").is_file(),
            "raw_files": [f for f in RAW_FILES.values() if (path / f).is_file()],
            "kind": report_kind(path),
            "folder": str(path),
        }

    @app.get("/api/reports/{name}/files/{file_name}")
    def get_report_file(name: str, file_name: str, download: bool = False) -> FileResponse:
        media_type = REPORT_FILES.get(file_name)
        if media_type is None:
            raise HTTPException(status_code=404, detail="File not found")
        path = report_dir(name) / file_name
        if not path.is_file():
            raise HTTPException(status_code=404, detail="File not found")
        disposition = "attachment" if download else "inline"
        return FileResponse(
            path,
            media_type=media_type,
            filename=f"{name}-{file_name}",
            content_disposition_type=disposition,
        )

    @app.exception_handler(HTTPException)
    def http_error(_request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)

    return app


def serve(host: str, port: int, output_root: Path, env_file: Path | None, open_browser: bool) -> None:
    import uvicorn

    url = f"http://{host}:{port}"
    print(f"Zazil UI running at {url}  (Ctrl+C to stop)")
    if open_browser:
        import webbrowser

        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    uvicorn.run(create_app(output_root, env_file=env_file), host=host, port=port, log_level="warning")
