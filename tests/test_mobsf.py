import json
from pathlib import Path

import httpx
import pytest

from zazil.cli import main
from zazil.mobsf import MobSFAuthError, MobSFClient, MobSFError, MobSFUnavailableError
from zazil.scan import ScanTargetError, run_scan

API_KEY = "test-key"
HASH = "0123456789abcdef0123456789abcdef"
REPORT = {
    "app_name": "Demo",
    "package_name": "com.demo",
    "version_name": "1.0",
    "version": "v4.0",
    "manifest_analysis": {
        "manifest_findings": [
            {
                "rule": "app_is_debuggable",
                "title": "Debug Enabled For App [android:debuggable=true]",
                "severity": "high",
                "description": "Debugging was enabled on the app.",
                "component": [],
            }
        ]
    },
}


class FakeMobSF:
    """In-memory stand-in for the MobSF REST API."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request.url.path)
        if request.headers.get("X-Mobsf-Api-Key") != API_KEY:
            return httpx.Response(401, json={"error": "You are unauthorized to make this request."})
        path = request.url.path
        if path == "/api/v1/scans":
            return httpx.Response(200, json={"content": []})
        if path == "/api/v1/upload":
            assert b'filename="app.apk"' in request.content
            return httpx.Response(200, json={"hash": HASH, "file_name": "app.apk", "scan_type": "apk"})
        form = dict(httpx.QueryParams(request.content.decode()))
        if form.get("hash") != HASH:
            return httpx.Response(422, json={"error": "Missing Parameters"})
        if path == "/api/v1/scan":
            return httpx.Response(200, json={"app_name": "Demo"})
        if path == "/api/v1/report_json":
            return httpx.Response(200, json=REPORT)
        if path == "/api/v1/scorecard":
            return httpx.Response(
                200, json={"security_score": 42, "high": [{}, {}], "warning": [{}], "info": [], "secure": [], "hotspot": []}
            )
        if path == "/api/v1/download_pdf":
            return httpx.Response(200, content=b"%PDF-1.4", headers={"content-type": "application/pdf"})
        return httpx.Response(404)


def make_client(fake: FakeMobSF, key: str = API_KEY) -> MobSFClient:
    return MobSFClient("http://mobsf", key, transport=httpx.MockTransport(fake))


@pytest.fixture
def apk(tmp_path: Path) -> Path:
    path = tmp_path / "app.apk"
    path.write_bytes(b"PK\x03\x04fake")
    return path


def test_run_scan_writes_reports(tmp_path: Path, apk: Path) -> None:
    fake = FakeMobSF()
    with make_client(fake) as client:
        result = run_scan(client, apk, tmp_path / "out", pdf=True)

    assert result.file_hash == HASH
    assert json.loads(result.report_path.read_text(encoding="utf-8"))["package_name"] == "com.demo"
    assert result.pdf_path is not None and result.pdf_path.read_bytes().startswith(b"%PDF")
    assert result.summary["security_score"] == 42
    assert result.summary["high"] == 2 and result.summary["warning"] == 1
    assert result.findings["total"] == 1
    assert result.findings["by_masvs_group"] == {"MASVS-RESILIENCE": 1}
    assert result.findings_path is not None and result.sarif_path is not None
    doc = json.loads(result.findings_path.read_text(encoding="utf-8"))
    assert doc["findings"][0]["masvs"] == ["MASVS-RESILIENCE-4"]
    assert doc["target"]["identifier"] == "com.demo"
    sarif = json.loads(result.sarif_path.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"][0]["ruleId"] == "mobsf/manifest/app_is_debuggable"
    assert fake.calls == [
        "/api/v1/scans",
        "/api/v1/upload",
        "/api/v1/scan",
        "/api/v1/report_json",
        "/api/v1/scorecard",
        "/api/v1/download_pdf",
    ]


def test_bad_api_key_raises_auth_error(apk: Path) -> None:
    with make_client(FakeMobSF(), key="wrong") as client, pytest.raises(MobSFAuthError):
        client.upload(apk)


def test_unreachable_mobsf(apk: Path) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with MobSFClient("http://mobsf", API_KEY, transport=httpx.MockTransport(refuse)) as client:
        with pytest.raises(MobSFUnavailableError):
            client.upload(apk)
        with pytest.raises(MobSFUnavailableError):
            client.wait_until_ready(timeout=0, interval=0)


def test_api_error_message_is_surfaced() -> None:
    with make_client(FakeMobSF()) as client, pytest.raises(MobSFError, match="Missing Parameters"):
        client.report_json("nope")


def test_source_flag_needs_a_binary(tmp_path: Path) -> None:
    with make_client(FakeMobSF()) as client, pytest.raises(ScanTargetError, match="--source"):
        run_scan(client, tmp_path, tmp_path / "out", source=tmp_path)


def test_cli_reports_missing_api_key(tmp_path: Path, apk: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.delenv("MOBSF_API_KEY", raising=False)
    code = main(["scan", str(apk), "--env-file", str(tmp_path / "none.env")])
    assert code == 2
    assert "MOBSF_API_KEY" in capsys.readouterr().err
