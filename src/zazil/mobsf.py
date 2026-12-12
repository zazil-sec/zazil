"""Client for the MobSF REST API.

MobSF (GPL-3.0) runs as a separate service. This module only speaks HTTP to it
and never imports MobSF code.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

# Static analysis of a large APK can take several minutes.
SCAN_TIMEOUT = httpx.Timeout(900.0, connect=10.0)
DEFAULT_TIMEOUT = httpx.Timeout(120.0, connect=10.0)

SUPPORTED_SUFFIXES = {".apk", ".xapk", ".apks", ".aab", ".ipa", ".appx", ".zip"}


class MobSFError(Exception):
    """Any failure talking to MobSF."""


class MobSFAuthError(MobSFError):
    """MobSF rejected the API key."""


class MobSFUnavailableError(MobSFError):
    """MobSF could not be reached."""


@dataclass(frozen=True)
class UploadResult:
    hash: str
    file_name: str
    scan_type: str


class MobSFClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={"X-Mobsf-Api-Key": api_key},
            timeout=DEFAULT_TIMEOUT,
            transport=transport,
        )

    def __enter__(self) -> "MobSFClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    # -- low level -----------------------------------------------------------

    def _post(self, path: str, *, timeout: httpx.Timeout | None = None, **kwargs: Any) -> httpx.Response:
        try:
            response = self._client.post(path, timeout=timeout or DEFAULT_TIMEOUT, **kwargs)
        except httpx.TimeoutException as exc:
            raise MobSFError(f"MobSF timed out on {path}") from exc
        except httpx.TransportError as exc:
            raise MobSFUnavailableError(
                f"Cannot reach MobSF at {self._client.base_url}. Is `docker compose up -d` running?"
            ) from exc
        if response.status_code in (401, 403):
            raise MobSFAuthError("MobSF rejected the API key. Check MOBSF_API_KEY matches the container's.")
        if response.status_code >= 400:
            raise MobSFError(f"MobSF {path} failed with HTTP {response.status_code}: {_error_text(response)}")
        return response

    def _post_json(self, path: str, **kwargs: Any) -> dict[str, Any]:
        response = self._post(path, **kwargs)
        try:
            data = response.json()
        except ValueError as exc:
            raise MobSFError(f"MobSF {path} returned non-JSON content") from exc
        if isinstance(data, dict) and "error" in data and len(data) <= 2:
            raise MobSFError(f"MobSF {path}: {data['error']}")
        return data

    # -- API -----------------------------------------------------------------

    def wait_until_ready(self, timeout: float = 120.0, interval: float = 3.0) -> None:
        """Block until MobSF answers authenticated API calls."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                # Listing recent scans is cheap and checks the API key too.
                response = self._client.get("/api/v1/scans", timeout=DEFAULT_TIMEOUT)
                if response.status_code in (401, 403):
                    raise MobSFAuthError(
                        "MobSF rejected the API key. Check MOBSF_API_KEY matches the container's."
                    )
                if response.status_code < 500:
                    return
            except httpx.TransportError:
                pass
            if time.monotonic() >= deadline:
                raise MobSFUnavailableError(
                    f"MobSF at {self._client.base_url} did not become ready in {timeout:.0f}s. "
                    "Start it with `docker compose up -d`."
                )
            time.sleep(interval)

    def upload(self, path: Path) -> UploadResult:
        if path.suffix.lower() not in SUPPORTED_SUFFIXES:
            raise MobSFError(f"Unsupported file type {path.suffix!r} for MobSF")
        with path.open("rb") as fh:
            data = self._post_json(
                "/api/v1/upload",
                files={"file": (path.name, fh, "application/octet-stream")},
                timeout=SCAN_TIMEOUT,
            )
        try:
            return UploadResult(hash=data["hash"], file_name=data["file_name"], scan_type=data["scan_type"])
        except KeyError as exc:
            raise MobSFError(f"Unexpected upload response from MobSF: {data}") from exc

    def scan(self, file_hash: str, *, rescan: bool = False) -> dict[str, Any]:
        return self._post_json(
            "/api/v1/scan",
            data={"hash": file_hash, "re_scan": "1" if rescan else "0"},
            timeout=SCAN_TIMEOUT,
        )

    def scan_logs(self, file_hash: str) -> list[dict[str, Any]]:
        """MobSF's own step log for a scan ({"timestamp", "status", "exception"} entries)."""
        data = self._post_json("/api/v1/scan_logs", data={"hash": file_hash})
        logs = data.get("logs") if isinstance(data, dict) else None
        return logs if isinstance(logs, list) else []

    def report_json(self, file_hash: str) -> dict[str, Any]:
        return self._post_json("/api/v1/report_json", data={"hash": file_hash})

    def scorecard(self, file_hash: str) -> dict[str, Any]:
        return self._post_json("/api/v1/scorecard", data={"hash": file_hash})

    def download_pdf(self, file_hash: str) -> bytes:
        response = self._post("/api/v1/download_pdf", data={"hash": file_hash}, timeout=SCAN_TIMEOUT)
        if not response.headers.get("content-type", "").startswith("application/pdf"):
            raise MobSFError(f"MobSF did not return a PDF: {_error_text(response)}")
        return response.content

    def delete_scan(self, file_hash: str) -> None:
        self._post_json("/api/v1/delete_scan", data={"hash": file_hash})


def _error_text(response: httpx.Response) -> str:
    try:
        data = response.json()
    except ValueError:
        return response.text[:200]
    if isinstance(data, dict):
        return str(data.get("error") or data.get("message") or data)[:200]
    return str(data)[:200]
