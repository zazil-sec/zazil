from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from tests.test_mobsf import API_KEY, FakeMobSF
from zazil.mobsf import MobSFClient
from zazil.web import create_app


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.delenv("MOBSF_API_KEY", raising=False)
    monkeypatch.delenv("ZAZIL_MOBSF_URL", raising=False)
    path = tmp_path / ".env"
    path.write_text(f"MOBSF_API_KEY={API_KEY}\n", encoding="utf-8")
    return path


@pytest.fixture
def client(tmp_path: Path, env: Path) -> TestClient:
    fake = FakeMobSF()
    app = create_app(
        tmp_path / "out",
        env_file=env,
        client_factory=lambda s: MobSFClient(s.mobsf_url, s.mobsf_api_key, transport=httpx.MockTransport(fake)),
        run_in_thread=False,
    )
    return TestClient(app)


def upload(client: TestClient, name: str = "app.apk", headers: dict | None = None) -> httpx.Response:
    return client.post(
        "/api/scans",
        files={"file": (name, b"PK\x03\x04fake", "application/octet-stream")},
        data={"pdf": "true"},
        headers={"X-Zazil": "1"} if headers is None else headers,
    )


def test_index_served(client: TestClient) -> None:
    res = client.get("/")
    assert res.status_code == 200
    assert "Zazil Mobile Sec" in res.text


def test_status_up(client: TestClient) -> None:
    assert client.get("/api/status").json()["mobsf"] == "up"


def test_status_reports_missing_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MOBSF_API_KEY", raising=False)
    app = create_app(tmp_path / "out", env_file=tmp_path / "missing.env")
    assert TestClient(app).get("/api/status").json()["mobsf"] == "config_error"


def test_scan_then_browse_reports(client: TestClient) -> None:
    job = upload(client).json()
    assert job["status"] == "done", job
    name = job["report"]
    assert job["summary"]["high"] == 2

    reports = client.get("/api/reports").json()
    assert [r["name"] for r in reports] == [name]
    assert reports[0]["file_name"] == "app.apk"
    assert reports[0]["has_pdf"]

    detail = client.get(f"/api/reports/{name}").json()
    assert detail["security_score"] == 42
    assert len(detail["findings"]["high"]) == 2
    normalized = detail["normalized"]
    assert normalized["summary"]["total"] == 1
    assert normalized["findings"][0]["masvs"] == ["MASVS-RESILIENCE-4"]
    assert "MASVS-RESILIENCE-4" in normalized["refs"]["masvs"]
    assert reports[0]["findings"]["total"] == 1
    sarif = client.get(f"/api/reports/{name}/files/zazil-report.sarif").json()
    assert sarif["version"] == "2.1.0"

    pdf = client.get(f"/api/reports/{name}/files/mobsf-report.pdf?download=true")
    assert pdf.content == b"%PDF-1.4"
    assert "attachment" in pdf.headers["content-disposition"]
    assert client.get(f"/api/reports/{name}/files/mobsf-report.json").json()["app_name"] == "Demo"
    assert client.get(f"/api/scans/{job['id']}").json()["status"] == "done"


def test_scan_requires_csrf_header(client: TestClient) -> None:
    assert upload(client, headers={}).status_code == 403


def test_scan_rejects_unsupported_file(client: TestClient) -> None:
    res = upload(client, name="notes.txt")
    assert res.status_code == 400


def test_report_files_are_whitelisted(client: TestClient) -> None:
    name = upload(client).json()["report"]
    assert client.get(f"/api/reports/{name}/files/zazil-meta.json").status_code == 404
    assert client.get("/api/reports/..%2F..%2Fetc/files/mobsf-report.json").status_code == 404
    assert client.get("/api/reports/nope").status_code == 404


def test_rejects_foreign_host(client: TestClient) -> None:
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


def test_old_report_is_normalized_on_demand(client: TestClient, tmp_path: Path) -> None:
    name = upload(client).json()["report"]
    folder = tmp_path / "out" / name
    (folder / "zazil-findings.json").unlink()
    (folder / "zazil-report.sarif").unlink()
    detail = client.get(f"/api/reports/{name}").json()
    assert detail["normalized"]["summary"]["total"] == 1
    assert (folder / "zazil-findings.json").is_file() and (folder / "zazil-report.sarif").is_file()


def source_client(tmp_path: Path, env: Path) -> TestClient:
    from tests.test_sources import FakeRunner, outputs

    app = create_app(
        tmp_path / "out",
        env_file=env,
        client_factory=lambda s: MobSFClient(s.mobsf_url, s.mobsf_api_key, transport=httpx.MockTransport(FakeMobSF())),
        runner=FakeRunner(outputs()),
        run_in_thread=False,
    )
    return TestClient(app)


def test_scan_source_folder(tmp_path: Path, env: Path) -> None:
    from tests.test_sources import make_source

    client = source_client(tmp_path, env)
    src = make_source(tmp_path)
    res = client.post("/api/scans", data={"source": str(src), "engines": "mobsfscan,gitleaks,osv-scanner"}, headers={"X-Zazil": "1"})
    job = res.json()
    assert job["status"] == "done", job
    assert job["file_name"] == "InjuredAndroid"

    reports = client.get("/api/reports").json()
    assert reports[0]["kind"] == "source"
    detail = client.get(f"/api/reports/{job['report']}").json()
    assert not detail["has_mobsf"]
    assert detail["raw_files"] == ["mobsfscan-report.json", "gitleaks-report.json", "osv-scanner-report.json"]
    assert detail["normalized"]["summary"]["by_engine"]["osv-scanner"] == 2
    assert "MASVS-CODE-3" in detail["normalized"]["refs"]["masvs"]
    leaks = client.get(f"/api/reports/{job['report']}/files/gitleaks-report.json").json()
    assert leaks[0]["Secret"] == "REDACTED"

    status = client.get("/api/status").json()
    assert status["tools"]["gitleaks"]["runner"] == "local"


def test_scan_apk_with_source(tmp_path: Path, env: Path) -> None:
    from tests.test_sources import make_source

    client = source_client(tmp_path, env)
    res = client.post(
        "/api/scans",
        files={"file": ("app.apk", b"PK\x03\x04fake", "application/octet-stream")},
        data={"source": str(make_source(tmp_path)), "pdf": "false"},
        headers={"X-Zazil": "1"},
    )
    job = res.json()
    assert job["status"] == "done", job
    assert job["file_name"] == "app.apk + InjuredAndroid"
    assert client.get("/api/reports").json()[0]["kind"] == "binary+source"


def test_scan_needs_file_or_source(client: TestClient, tmp_path: Path) -> None:
    assert client.post("/api/scans", data={}, headers={"X-Zazil": "1"}).status_code == 400
    missing = client.post("/api/scans", data={"source": str(tmp_path / "nope")}, headers={"X-Zazil": "1"})
    assert missing.status_code == 400 and "not found" in missing.json()["error"]
    bad = client.post("/api/scans", data={"source": str(tmp_path), "engines": "nope"}, headers={"X-Zazil": "1"})
    assert bad.status_code == 400
