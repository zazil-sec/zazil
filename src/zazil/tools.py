"""Run the external source scanners (mobsfscan, Opengrep, Gitleaks, OSV-Scanner).

Each tool runs as its own process and is never imported: either a binary on
PATH, or its official Docker image with the scanned folder mounted read-only.
``ZAZIL_TOOLS`` picks the strategy:

* ``auto`` (default): the local binary if it is on PATH, otherwise Docker.
* ``local``: only local binaries.
* ``docker``: always Docker (handy on Windows, where nothing else is needed).

``ZAZIL_<TOOL>_IMAGE`` (for example ``ZAZIL_GITLEAKS_IMAGE``) overrides an image.
A tool without an official image (Opengrep) has a Dockerfile in ``zazil/docker``;
its image is built locally the first time it is needed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path

MODES = ("auto", "local", "docker")
WORKDIR = "/src"
FILES_DIR = "/zazil"  # where Docker mounts the config files Zazil writes for a tool
FILES = "{files}"  # placeholder in arguments for that folder


@dataclass(frozen=True)
class ToolSpec:
    name: str
    display_name: str
    binary: str
    image: str
    url: str
    # Arguments that print the version, and the exit codes that mean "ran fine".
    version_args: tuple[str, ...] = ("--version",)
    ok_codes: tuple[int, ...] = (0,)
    # Folder under zazil/docker with a Dockerfile, for tools without an official image.
    build: str | None = None
    build_args: tuple[str, ...] = ()
    # Wall-clock limit for one run, below the runner's own (seconds).
    max_seconds: float | None = None


DOCKER_DIR = Path(__file__).parent / "docker"
OPENGREP_VERSION = "2.1.0"


TOOLS: dict[str, ToolSpec] = {
    "mobsfscan": ToolSpec(
        name="mobsfscan",
        display_name="mobsfscan",
        binary="mobsfscan",
        image="opensecurity/mobsfscan:latest",
        url="https://github.com/MobSF/mobsfscan",
        ok_codes=(0, 1),  # 1 means findings
    ),
    "opengrep": ToolSpec(
        name="opengrep",
        display_name="Opengrep",
        binary="opengrep",
        image=f"zazil/opengrep:{OPENGREP_VERSION}",
        url="https://github.com/opengrep/opengrep",
        ok_codes=(0, 1),
        build="opengrep",
        build_args=(f"OPENGREP_VERSION=v{OPENGREP_VERSION}",),
        max_seconds=600,
    ),
    "gitleaks": ToolSpec(
        name="gitleaks",
        display_name="Gitleaks",
        binary="gitleaks",
        image="zricethezav/gitleaks:latest",
        url="https://github.com/gitleaks/gitleaks",
        version_args=("version",),
    ),
    "osv-scanner": ToolSpec(
        name="osv-scanner",
        display_name="OSV-Scanner",
        binary="osv-scanner",
        image="ghcr.io/google/osv-scanner:latest",
        url="https://github.com/google/osv-scanner",
        ok_codes=(0, 1, 128),  # 1: vulnerabilities found, 128: no lockfiles found
    ),
}


class ToolError(Exception):
    """A tool is missing or failed."""


@dataclass
class ToolRun:
    returncode: int
    stdout: str
    stderr: str


class ToolRunner:
    def __init__(self, mode: str | None = None, *, timeout: float = 1800) -> None:
        mode = (mode or os.environ.get("ZAZIL_TOOLS") or "auto").lower()
        if mode not in MODES:
            raise ToolError(f"ZAZIL_TOOLS must be one of {', '.join(MODES)}, not {mode!r}")
        self.mode = mode
        self.timeout = timeout

    def image(self, spec: ToolSpec) -> str:
        key = "ZAZIL_" + spec.name.upper().replace("-", "_") + "_IMAGE"
        return os.environ.get(key) or spec.image

    def ensure_image(self, spec: ToolSpec) -> None:
        """Build a tool's image from its bundled Dockerfile if it is not there yet."""
        key = "ZAZIL_" + spec.name.upper().replace("-", "_") + "_IMAGE"
        if spec.build is None or os.environ.get(key):
            return
        image = self.image(spec)
        inspect = subprocess.run(["docker", "image", "inspect", image], capture_output=True)
        if inspect.returncode == 0:
            return
        context = DOCKER_DIR / spec.build
        cmd = ["docker", "build", "-t", image]
        for arg in spec.build_args:
            cmd += ["--build-arg", arg]
        cmd.append(str(context))
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=self.timeout
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ToolError(f"Could not build the {spec.display_name} image: {exc}") from exc
        if proc.returncode != 0:
            tail = " | ".join((proc.stderr or proc.stdout).strip().splitlines()[-3:])[:400]
            raise ToolError(f"Could not build the {spec.display_name} image {image}: {tail}")

    def how(self, spec: ToolSpec) -> str | None:
        """'local', 'docker' or None when the tool cannot run here."""
        if self.mode in ("auto", "local") and shutil.which(spec.binary):
            return "local"
        if self.mode in ("auto", "docker") and shutil.which("docker"):
            return "docker"
        return None

    def command(
        self, spec: ToolSpec, args: list[str], folder: Path | None, files_dir: Path | None = None
    ) -> list[str]:
        how = self.how(spec)
        if how is None:
            hint = "install it or Docker" if self.mode == "auto" else f"ZAZIL_TOOLS={self.mode}"
            raise ToolError(f"{spec.display_name} is not available ({hint})")
        if how == "local":
            local_args = [a.replace(FILES, str(files_dir)) for a in args] if files_dir else args
            return [shutil.which(spec.binary) or spec.binary, *local_args]
        self.ensure_image(spec)
        # A name, so a run that times out can be stopped: killing `docker run` leaves the container running.
        cmd = ["docker", "run", "--rm", "--name", f"zazil-{spec.name}-{uuid.uuid4().hex[:10]}"]
        if folder is not None:
            cmd += ["-v", f"{folder.resolve()}:{WORKDIR}:ro", "-w", WORKDIR]
        if files_dir is not None:
            cmd += ["-v", f"{files_dir.resolve()}:{FILES_DIR}:ro"]
            args = [a.replace(FILES, FILES_DIR) for a in args]
        return [*cmd, self.image(spec), *args]

    def run(
        self,
        spec: ToolSpec,
        args: list[str],
        folder: Path | None = None,
        files: dict[str, str] | None = None,
    ) -> ToolRun:
        """Run a tool. With a folder, local tools run inside it and Docker mounts it at /src.

        Arguments should name the folder as ``.`` so both ways report the same relative paths.
        ``files`` are config files written to a temporary folder that arguments reach as
        ``{files}/<name>`` (mounted read-only at /zazil under Docker).
        """
        if files:
            with tempfile.TemporaryDirectory(prefix="zazil-tool-") as tmp:
                for name, content in files.items():
                    (Path(tmp) / name).write_text(content, encoding="utf-8")
                return self._run(spec, self.command(spec, args, folder, Path(tmp)), folder)
        return self._run(spec, self.command(spec, args, folder), folder)

    def _limit(self, spec: ToolSpec) -> float:
        return min(self.timeout, spec.max_seconds) if spec.max_seconds else self.timeout

    def _run(self, spec: ToolSpec, cmd: list[str], folder: Path | None) -> ToolRun:
        env = None
        if cmd[0] != "docker":
            # A tool installed in its own venv or with pipx (mobsfscan) finds its helpers
            # (semgrep) next to its real executable.
            real_dir = str(Path(os.path.realpath(cmd[0])).parent)
            env = {**os.environ, "PATH": real_dir + os.pathsep + os.environ.get("PATH", "")}
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(folder) if folder is not None and cmd[0] != "docker" else None,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self._limit(spec),
            )
        except subprocess.TimeoutExpired as exc:
            if cmd[0] == "docker" and "--name" in cmd:
                name = cmd[cmd.index("--name") + 1]
                subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            raise ToolError(f"{spec.display_name} timed out after {int(self._limit(spec))} s") from exc
        except OSError as exc:
            raise ToolError(f"Could not start {spec.display_name}: {exc}") from exc
        if proc.returncode not in spec.ok_codes:
            tail = " | ".join((proc.stderr or proc.stdout).strip().splitlines()[-5:])
            if len(tail) > 400:
                tail = tail[:400] + "..."
            raise ToolError(f"{spec.display_name} failed (exit {proc.returncode}): {tail}")
        return ToolRun(proc.returncode, proc.stdout, proc.stderr)

    def version(self, spec: ToolSpec) -> str:
        try:
            out = self.run(spec, list(spec.version_args))
        except ToolError:
            return ""
        text = (out.stdout or out.stderr).strip()
        for word in text.replace("|", " ").split():
            stripped = word.lstrip("v")
            if stripped[:1].isdigit() and "." in stripped:
                return stripped
        return ""

    def availability(self) -> dict[str, str | None]:
        return {name: self.how(spec) for name, spec in TOOLS.items()}
