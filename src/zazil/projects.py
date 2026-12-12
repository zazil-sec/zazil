"""Projects for the web UI.

A project is an app the user works on: a name, the source folder (if any),
the last APK/IPA name, and the report folders of its scans, newest first. The
projects live in one JSON file in the output folder (``zazil-projects.json``);
report folders keep their usual layout, so the CLI and the UI share them.

Report folders that no project lists yet (scans from before projects existed,
or from ``zazil scan`` in a terminal) are adopted on the next listing: into the
project of the same app (package / bundle id) or source folder, else into a new
project.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

STORE_FILE = "zazil-projects.json"
PROJECT_ID = re.compile(r"^[a-f0-9]{12}$")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.")[:40] or "project"


def report_identity(folder: Path) -> dict[str, Any]:
    """App name, identifier, source path and scan time of a report folder (from its findings file)."""
    out: dict[str, Any] = {"name": "", "identifier": "", "source_path": "", "file_name": "", "scanned_at": ""}
    meta_path = folder / "zazil-meta.json"
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
    except ValueError:
        meta = {}
    out["scanned_at"] = meta.get("scanned_at", "")
    out["file_name"] = meta.get("file_name", "")
    target: dict[str, Any] = {}
    for name in ("zazil-findings.json", "mobsf-report.json"):
        path = folder / name
        if not path.is_file():
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if name == "zazil-findings.json":
            target = doc.get("target") or {}
            out["scanned_at"] = out["scanned_at"] or doc.get("generated_at", "")
        else:
            target = {
                "app_name": doc.get("app_name"),
                "identifier": doc.get("package_name") or doc.get("bundle_id"),
                "file_name": doc.get("file_name"),
            }
        break
    app = target.get("app") or {}
    source = target if target.get("kind") == "source" else target.get("source") or {}
    out["name"] = app.get("name") or target.get("app_name") or ""
    out["identifier"] = app.get("identifier") or target.get("identifier") or ""
    out["source_path"] = source.get("path") or ""
    out["file_name"] = out["file_name"] or target.get("file_name") or folder.name
    if not out["scanned_at"]:
        try:
            mtime = max(p.stat().st_mtime for p in folder.iterdir())
            out["scanned_at"] = datetime.fromtimestamp(mtime, timezone.utc).isoformat(timespec="seconds")
        except ValueError:
            out["scanned_at"] = now()
    return out


class ProjectStore:
    def __init__(self, root: Path, is_report: Any) -> None:
        self.root = root
        self.path = root / STORE_FILE
        self.is_report = is_report
        self._lock = threading.RLock()

    # -- file -------------------------------------------------------------------

    def _load(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except ValueError:
            # Keep the broken file for the user and start over (the reports are untouched).
            self.path.replace(self.path.with_suffix(".broken.json"))
            return []
        projects = data.get("projects") if isinstance(data, dict) else None
        return [p for p in projects or [] if isinstance(p, dict) and PROJECT_ID.match(str(p.get("id", "")))]

    def _save(self, projects: list[dict[str, Any]]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps({"version": 1, "projects": projects}, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.path)

    # -- queries ----------------------------------------------------------------

    def _report_folders(self) -> list[Path]:
        if not self.root.is_dir():
            return []
        return [p for p in self.root.iterdir() if p.is_dir() and self.is_report(p)]

    def sync(self) -> list[dict[str, Any]]:
        """Projects, after dropping deleted report folders and adopting unlisted ones."""
        with self._lock:
            projects = self._load()
            existing = {p.name for p in self._report_folders()}
            changed = False
            for project in projects:
                kept = [r for r in project.get("reports", []) if r in existing]
                if kept != project.get("reports", []):
                    project["reports"], changed = kept, True
            listed = {r for p in projects for r in p.get("reports", [])}
            orphans = sorted(
                ((name, report_identity(self.root / name)) for name in existing - listed),
                key=lambda item: item[1]["scanned_at"],
            )
            for name, ident in orphans:
                project = self._match(projects, ident)
                if project is None:
                    project = self._new(ident["name"] or Path(ident["file_name"]).stem or name)
                    project["created_at"] = ident["scanned_at"]
                    project["auto_name"] = not ident["name"]
                    projects.append(project)
                self._attach(project, name, ident)
                changed = True
            if changed:
                self._save(projects)
            return projects

    @staticmethod
    def _match(projects: list[dict[str, Any]], ident: dict[str, Any]) -> dict[str, Any] | None:
        for project in projects:
            if ident["identifier"] and project.get("identifier") == ident["identifier"]:
                return project
            if ident["source_path"] and project.get("source_path") == ident["source_path"]:
                return project
        return None

    @staticmethod
    def _new(name: str) -> dict[str, Any]:
        stamp = now()
        return {
            "id": uuid.uuid4().hex[:12],
            "name": name.strip() or "Untitled project",
            "auto_name": False,
            "created_at": stamp,
            "updated_at": stamp,
            "identifier": "",
            "source_path": "",
            "binary_name": "",
            "reports": [],
        }

    @staticmethod
    def _attach(project: dict[str, Any], report: str, ident: dict[str, Any]) -> None:
        reports = [r for r in project.get("reports", []) if r != report]
        project["reports"] = [report, *reports]
        project["identifier"] = ident.get("identifier") or project.get("identifier", "")
        project["source_path"] = ident.get("source_path") or project.get("source_path", "")
        file_name = ident.get("file_name", "")
        if Path(file_name.split(" + ")[0]).suffix.lower() in (".apk", ".ipa", ".aab", ".xapk", ".apks", ".appx", ".zip"):
            project["binary_name"] = file_name.split(" + ")[0]
        project["updated_at"] = max(project.get("updated_at", ""), ident.get("scanned_at") or now())
        if project.get("auto_name") and ident.get("name"):
            project["name"], project["auto_name"] = ident["name"], False

    def list(self) -> list[dict[str, Any]]:
        projects = self.sync()
        return sorted(projects, key=lambda p: p.get("updated_at", ""), reverse=True)

    def get(self, project_id: str) -> dict[str, Any] | None:
        if not PROJECT_ID.match(project_id):
            return None
        return next((p for p in self.sync() if p["id"] == project_id), None)

    # -- changes ----------------------------------------------------------------

    def create(self, name: str, *, source_path: str = "", binary_name: str = "", auto_name: bool = False) -> dict[str, Any]:
        with self._lock:
            projects = self._load()
            project = self._new(name)
            project.update(source_path=source_path, binary_name=binary_name, auto_name=auto_name)
            projects.append(project)
            self._save(projects)
            return project

    def update(self, project_id: str, **fields: Any) -> dict[str, Any] | None:
        with self._lock:
            projects = self._load()
            project = next((p for p in projects if p["id"] == project_id), None)
            if project is None:
                return None
            if "name" in fields:
                fields["auto_name"] = False
            project.update(fields)
            self._save(projects)
            return project

    def add_report(self, project_id: str, report: str) -> dict[str, Any] | None:
        """Record a finished scan in its project (newest first)."""
        with self._lock:
            projects = self._load()
            project = next((p for p in projects if p["id"] == project_id), None)
            if project is None:
                return None
            # A report folder belongs to one project only.
            for other in projects:
                if other is not project and report in other.get("reports", []):
                    other["reports"].remove(report)
            ident = report_identity(self.root / report)
            ident["scanned_at"] = now()
            self._attach(project, report, ident)
            self._save(projects)
            return project

    def delete(self, project_id: str) -> bool:
        """Remove a project and its report folders."""
        with self._lock:
            projects = self._load()
            project = next((p for p in projects if p["id"] == project_id), None)
            if project is None:
                return False
            for report in project.get("reports", []):
                folder = (self.root / report).resolve()
                if folder.parent == self.root.resolve() and self.is_report(folder):
                    shutil.rmtree(folder, ignore_errors=True)
            projects.remove(project)
            self._save(projects)
            return True
