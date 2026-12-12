"""Step-by-step progress of a scan, for the live view of the UI.

``run_scan`` plans the steps it will take (MobSF upload, analysis, each source
engine, mapping...) and marks each one as it starts, finishes, is skipped or
fails. The web UI polls a snapshot of the steps; the CLI ignores them and keeps
printing its log lines.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

PENDING, RUNNING, DONE, SKIPPED, ERROR = "pending", "running", "done", "skipped", "error"


@dataclass
class Step:
    id: str
    label: str
    state: str = PENDING
    detail: str = ""
    started: float | None = None
    ended: float | None = None
    findings: int | None = None

    def as_dict(self, now: float) -> dict[str, Any]:
        elapsed = None
        if self.started is not None:
            elapsed = round((self.ended or now) - self.started, 1)
        return {
            "id": self.id,
            "label": self.label,
            "state": self.state,
            "detail": self.detail,
            "elapsed": elapsed,
            "findings": self.findings,
        }


@dataclass
class Progress:
    steps: list[Step] = field(default_factory=list)
    started: float = field(default_factory=time.monotonic)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def _get(self, step_id: str) -> Step | None:
        return next((s for s in self.steps if s.id == step_id), None)

    def add(self, step_id: str, label: str) -> None:
        """Plan a step (kept in the order it was added). Adding it again updates the label."""
        with self._lock:
            step = self._get(step_id)
            if step is None:
                self.steps.append(Step(step_id, label))
            else:
                step.label = label

    def start(self, step_id: str, detail: str = "", label: str | None = None) -> None:
        with self._lock:
            step = self._get(step_id)
            if step is None:
                step = Step(step_id, label or step_id)
                self.steps.append(step)
            elif label:
                step.label = label
            step.state, step.detail, step.started, step.ended = RUNNING, detail, time.monotonic(), None

    def update(self, step_id: str, detail: str) -> None:
        with self._lock:
            step = self._get(step_id)
            if step is not None and step.state == RUNNING:
                step.detail = detail

    def _end(self, step_id: str, state: str, detail: str | None, findings: int | None = None) -> None:
        with self._lock:
            step = self._get(step_id)
            if step is None:
                return
            now = time.monotonic()
            step.state = state
            if detail is not None:
                step.detail = detail
            if step.started is None and state != SKIPPED:
                step.started = now
            step.ended = now if step.started is not None else None
            if findings is not None:
                step.findings = findings

    def done(self, step_id: str, detail: str | None = None, findings: int | None = None) -> None:
        self._end(step_id, DONE, detail, findings)

    def skip(self, step_id: str, reason: str) -> None:
        self._end(step_id, SKIPPED, reason)

    def fail(self, step_id: str, error: str) -> None:
        self._end(step_id, ERROR, error)

    def fail_running(self, error: str) -> None:
        """Mark whatever step was running as failed (an exception stopped the scan)."""
        with self._lock:
            running = [s.id for s in self.steps if s.state == RUNNING]
        for step_id in running:
            self.fail(step_id, error)

    def snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            steps = [s.as_dict(now) for s in self.steps]
        finished = sum(1 for s in steps if s["state"] in (DONE, SKIPPED, ERROR))
        current = next((s for s in steps if s["state"] == RUNNING), None)
        return {
            "steps": steps,
            "finished": finished,
            "total": len(steps),
            "current": current["label"] if current else None,
            "elapsed": round(now - self.started, 1),
        }
