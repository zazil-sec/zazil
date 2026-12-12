"""Projects, live scan progress and app details (the UI's start page and project view)."""

import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from tests.test_mobsf import FakeMobSF, make_client
from tests.test_web import client, env, upload  # noqa: F401 - pytest fixtures
from zazil import appinfo
from zazil.mobsf import MobSFClient
from zazil.progress import Progress
from zazil.projects import STORE_FILE, ProjectStore
from zazil.scan import run_scan
from zazil.web import create_app, is_report

H = {"X-Zazil": "1"}


# -- progress -----------------------------------------------------------------


def test_progress_steps() -> None:
    p = Progress()
    p.add("a", "First")
    p.add("b", "Second")
    p.add("c", "Third")
    p.start("a", "working")
    snap = p.snapshot()
    assert snap["current"] == "First" and snap["finished"] == 0 and snap["total"] == 3
    p.update("a", "still working")
    p.done("a", "ok", findings=3)
    p.skip("b", "not installed")
    p.start("c")
    p.fail_running("boom")
    steps = {s["id"]: s for s in p.snapshot()["steps"]}
    assert steps["a"]["state"] == "done" and steps["a"]["findings"] == 3 and steps["a"]["detail"] == "ok"
    assert steps["b"]["state"] == "skipped" and steps["b"]["elapsed"] is None
    assert steps["c"]["state"] == "error" and steps["c"]["detail"] == "boom"
    assert p.snapshot()["finished"] == 3


def test_run_scan_reports_every_step(tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04fake")
    progress = Progress()
    with make_client(FakeMobSF()) as mobsf:
        result = run_scan(mobsf, apk, tmp_path / "out", pdf=True, progress=progress, output_dir=tmp_path / "out" / "mine")
    steps = progress.snapshot()["steps"]
    assert [s["id"] for s in steps] == ["mobsf-ready", "mobsf-upload", "mobsf-scan", "mobsf-report", "mobsf-pdf", "normalize"]
    assert all(s["state"] == "done" for s in steps)
    assert result.output_dir == tmp_path / "out" / "mine"
    assert result.app["identifier"] == "com.demo" and result.app["platform"] == "android"
    doc = json.loads(result.findings_path.read_text(encoding="utf-8"))
    assert doc["target"]["app"]["name"] == "Demo"


def test_source_scan_steps(tmp_path: Path) -> None:
    from tests.test_sources import FakeRunner, make_source, outputs

    progress = Progress()
    run_scan(
        None, make_source(tmp_path), tmp_path / "out", engines=["mobsfscan", "gitleaks"],
        runner=FakeRunner(outputs()), progress=progress,
    )
    steps = progress.snapshot()["steps"]
    assert [s["id"] for s in steps] == ["detect", "engine:mobsfscan", "engine:gitleaks", "normalize"]
    assert steps[0]["detail"].startswith("Flutter") or "Android" in steps[0]["detail"]
    assert steps[1]["findings"] is not None


# -- app details -------------------------------------------------------------------


def test_binary_frameworks() -> None:
    assert appinfo.binary_frameworks(["lib/arm64-v8a/libflutter.so", "lib/arm64-v8a/libapp.so"]) == ["flutter"]
    assert appinfo.binary_frameworks(["assets/index.android.bundle"]) == ["react-native"]
    assert appinfo.binary_frameworks(["Payload/X.app/main.jsbundle", "Payload/X.app/Frameworks/hermes.framework/hermes"]) == ["react-native"]
    assert appinfo.binary_frameworks(["assets/public/cordova.js", "assets/capacitor.config.json"]) == ["capacitor"]
    assert appinfo.binary_frameworks(["assets/www/cordova.js"]) == ["cordova"]
    assert appinfo.binary_frameworks(["lib/arm64-v8a/libmonodroid.so"]) == ["maui"]
    assert appinfo.binary_frameworks(["classes.dex", "res/layout/main.xml"]) == []


def test_binary_app_info_android_and_ios() -> None:
    android = appinfo.binary_app_info({
        "app_name": "Bank", "package_name": "com.bank", "version_name": "2.1", "version_code": "21",
        "min_sdk": "24", "target_sdk": "34", "main_activity": "com.bank.Main", "files": ["lib/x86/libflutter.so"],
        "exported_count": {"exported_activities": 2, "exported_services": 1},
        "certificate_analysis": {"certificate_info": "X.509 Subject: C=US, O=Bank, CN=Bank Release\n"},
        "permissions": {"android.permission.INTERNET": {}},
    })
    assert android["platform"] == "android" and android["frameworks"] == ["flutter"]
    assert android["identifier"] == "com.bank" and android["build"] == "21" and android["exported"] == 3
    assert android["signer"] == "Bank Release" and android["permissions"] == 1
    ios = appinfo.binary_app_info({
        "app_name": "Bank", "bundle_id": "com.bank.ios", "app_version": "2.1", "build": "7",
        "min_os_version": "15.0", "app_type": "Swift", "files": [], "macho_analysis": {},
    })
    assert ios["platform"] == "ios" and ios["frameworks"] == ["ios"] and ios["min_ios"] == "15.0"
    labels = dict(appinfo.describe(ios))
    assert labels["Framework"] == "iOS (native)" and labels["Platform"] == "iOS"


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_source_app_info_flutter(tmp_path: Path) -> None:
    _write(tmp_path, "pubspec.yaml", "name: wallet\ndescription: x\nversion: 3.2.1+45\n")
    _write(tmp_path, "android/app/build.gradle", (
        "android {\n  compileSdk 34\n  defaultConfig {\n    applicationId \"com.acme.wallet\"\n"
        "    minSdkVersion 23\n    targetSdkVersion rootProject.ext.targetSdk\n    versionName flutterVersionName\n  }\n}\n"
    ))
    _write(tmp_path, "android/build.gradle", "ext {\n    targetSdk = 34\n}\n")
    _write(tmp_path, "android/app/src/main/AndroidManifest.xml", (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application android:label="Acme Wallet"/></manifest>'
    ))
    _write(tmp_path, "ios/Runner/Info.plist", (
        '<?xml version="1.0"?><plist version="1.0"><dict>'
        "<key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>"
        "<key>CFBundleExecutable</key><string>Runner</string></dict></plist>"
    ))
    _write(tmp_path, "ios/Runner.xcodeproj/project.pbxproj", (
        "PRODUCT_BUNDLE_IDENTIFIER = com.acme.wallet.ios;\nIPHONEOS_DEPLOYMENT_TARGET = 13.0;\n"
        "PRODUCT_BUNDLE_IDENTIFIER = com.acme.wallet.ios.RunnerTests;\n"
    ))
    info = appinfo.source_app_info(tmp_path)
    assert info["name"] == "Acme Wallet"
    assert info["identifier"] == "com.acme.wallet"
    assert info["version"] == "3.2.1" and info["build"] == "45"
    assert info["frameworks"] == ["flutter"]
    assert info["min_sdk"] == "23" and info["target_sdk"] == "34" and info["compile_sdk"] == "34"
    assert info["ios_bundle_id"] == "com.acme.wallet.ios" and info["min_ios"] == "13.0"
    assert info["package_name"] == "wallet"


def test_source_app_info_capacitor_and_expo(tmp_path: Path) -> None:
    cap = tmp_path / "cap"
    _write(cap, "package.json", json.dumps({"name": "shop", "version": "1.4.0", "dependencies": {"@capacitor/core": "6"}}))
    _write(cap, "capacitor.config.ts", "const config = { appId: 'io.shop.app', appName: 'Shop', webDir: 'dist' };")
    info = appinfo.source_app_info(cap)
    assert (info["name"], info["identifier"], info["version"]) == ("Shop", "io.shop.app", "1.4.0")
    assert info["frameworks"] == ["capacitor"]

    expo = tmp_path / "expo"
    _write(expo, "package.json", json.dumps({"name": "chat", "version": "0.1.0", "dependencies": {"expo": "51", "react-native": "0.74"}}))
    _write(expo, "app.json", json.dumps({"expo": {"name": "Chat", "version": "2.0.0", "ios": {"bundleIdentifier": "com.chat"}, "android": {"package": "com.chat.android"}}}))
    info = appinfo.source_app_info(expo)
    assert info["name"] == "Chat" and info["version"] == "2.0.0"
    assert info["identifier"] == "com.chat.android" and info["ios_bundle_id"] == "com.chat"
    assert info["frameworks"] == ["react-native", "expo"]


def test_source_app_info_cordova_and_maui(tmp_path: Path) -> None:
    cordova = tmp_path / "cordova"
    _write(cordova, "config.xml", '<widget id="org.demo.notes" version="1.2.3" xmlns="http://www.w3.org/ns/widgets"><name>Notes</name></widget>')
    (cordova / "www").mkdir()
    info = appinfo.source_app_info(cordova)
    assert (info["name"], info["identifier"], info["version"]) == ("Notes", "org.demo.notes", "1.2.3")

    maui = tmp_path / "maui"
    _write(maui, "App/App.csproj", (
        "<Project><PropertyGroup><UseMaui>true</UseMaui><ApplicationTitle>Pay</ApplicationTitle>"
        "<ApplicationId>com.pay.maui</ApplicationId><ApplicationDisplayVersion>1.0</ApplicationDisplayVersion>"
        "<ApplicationVersion>3</ApplicationVersion>"
        "<SupportedOSPlatformVersion Condition=\"$([MSBuild]::GetTargetPlatformIdentifier('$(TargetFramework)')) == 'ios'\">14.2</SupportedOSPlatformVersion>"
        "</PropertyGroup></Project>"
    ))
    info = appinfo.source_app_info(maui)
    assert (info["name"], info["identifier"], info["build"], info["min_ios"]) == ("Pay", "com.pay.maui", "3", "14.2")


# -- projects store ------------------------------------------------------------------


def _report(root: Path, name: str, target: dict) -> None:
    folder = root / name
    folder.mkdir(parents=True)
    (folder / "zazil-findings.json").write_text(json.dumps({"schema": "x", "target": target, "summary": {"total": 0}}), encoding="utf-8")


def test_existing_reports_become_projects(tmp_path: Path) -> None:
    _report(tmp_path, "a-1", {"app_name": "Demo", "identifier": "com.demo", "file_name": "demo.apk", "app": {"name": "Demo", "identifier": "com.demo"}})
    _report(tmp_path, "a-2", {"app_name": "Demo", "identifier": "com.demo", "file_name": "demo2.apk"})
    _report(tmp_path, "src-1", {"kind": "source", "file_name": "shop", "path": "/code/shop"})
    store = ProjectStore(tmp_path, is_report)
    projects = store.list()
    assert sorted(p["name"] for p in projects) == ["Demo", "shop"]
    demo = next(p for p in projects if p["name"] == "Demo")
    assert sorted(demo["reports"]) == ["a-1", "a-2"] and demo["identifier"] == "com.demo"
    assert (tmp_path / STORE_FILE).is_file()

    # A later CLI scan of the same source folder joins its project.
    _report(tmp_path, "src-2", {"kind": "source", "file_name": "shop", "path": "/code/shop"})
    shop = next(p for p in store.list() if p["name"] == "shop")
    assert shop["reports"][0] == "src-2" and len(shop["reports"]) == 2

    # Deleted report folders drop out; deleting a project removes its reports.
    import shutil

    shutil.rmtree(tmp_path / "a-2")
    assert next(p for p in store.list() if p["name"] == "Demo")["reports"] == ["a-1"]
    assert store.delete(shop["id"])
    assert not (tmp_path / "src-1").exists() and not (tmp_path / "src-2").exists()
    assert [p["name"] for p in store.list()] == ["Demo"]


# -- web API ---------------------------------------------------------------------


def test_new_project_from_upload(client: TestClient) -> None:  # noqa: F811
    assert client.get("/api/projects").json() == []
    job = upload(client).json()
    assert job["status"] == "done", job
    assert job["project_id"]
    assert [s["state"] for s in job["progress"]["steps"]] == ["done"] * 6

    projects = client.get("/api/projects").json()
    assert len(projects) == 1
    project = projects[0]
    # Named after the app once MobSF finds its name.
    assert project["name"] == "Demo" and project["scans"] == 1
    assert project["identifier"] == "com.demo" and project["binary_name"] == "app.apk"
    assert project["app"]["identifier"] == "com.demo"
    assert ["Package / bundle id", "com.demo"] in project["app_details"]

    detail = client.get(f"/api/projects/{project['id']}").json()
    assert detail["reports"][0]["name"] == job["report"]
    assert job["report"].startswith("app-")
    report = client.get(f"/api/reports/{job['report']}").json()
    assert report["app"]["name"] == "Demo"

    # A second scan of the same project keeps the first one as history.
    res = client.post(
        "/api/scans", files={"file": ("app.apk", b"PK\x03\x04fake", "application/octet-stream")},
        data={"project_id": project["id"], "pdf": "false"}, headers=H,
    )
    assert res.json()["status"] == "done", res.json()
    detail = client.get(f"/api/projects/{project['id']}").json()
    assert detail["scans"] == 2 and len(client.get("/api/projects").json()) == 1


def test_project_name_rename_and_delete(client: TestClient, tmp_path: Path) -> None:  # noqa: F811
    res = client.post(
        "/api/scans", files={"file": ("app.apk", b"PK\x03\x04fake", "application/octet-stream")},
        data={"project_name": "My bank", "pdf": "false"}, headers=H,
    )
    job = res.json()
    pid = job["project_id"]
    assert client.get(f"/api/projects/{pid}").json()["name"] == "My bank"

    assert client.patch(f"/api/projects/{pid}", json={"name": "Bank v2"}).status_code == 403
    assert client.patch(f"/api/projects/{pid}", json={"name": "Bank v2"}, headers=H).json()["name"] == "Bank v2"
    assert client.patch(f"/api/projects/{pid}", json={"name": " "}, headers=H).status_code == 400

    assert client.delete(f"/api/projects/{pid}").status_code == 403
    assert client.delete(f"/api/projects/{pid}", headers=H).json() == {"deleted": pid}
    assert not (tmp_path / "out" / job["report"]).exists()
    assert client.get(f"/api/projects/{pid}").status_code == 404
    assert client.get("/api/projects/nothex").status_code == 404


def test_scan_unknown_project(client: TestClient) -> None:  # noqa: F811
    res = client.post(
        "/api/scans", files={"file": ("app.apk", b"PK\x03\x04fake", "application/octet-stream")},
        data={"project_id": "0123456789ab"}, headers=H,
    )
    assert res.status_code == 404


def test_failed_scan_shows_failed_step(tmp_path: Path, env: Path) -> None:  # noqa: F811
    def broken(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/scan":
            return httpx.Response(500, json={"error": "decompile failed"})
        return FakeMobSF()(request)

    app = create_app(
        tmp_path / "out", env_file=env, run_in_thread=False,
        client_factory=lambda s: MobSFClient(s.mobsf_url, s.mobsf_api_key, transport=httpx.MockTransport(broken)),
    )
    c = TestClient(app)
    job = upload(c).json()
    assert job["status"] == "error"
    steps = {s["id"]: s["state"] for s in job["progress"]["steps"]}
    assert steps["mobsf-upload"] == "done" and steps["mobsf-scan"] == "error" and steps["normalize"] == "pending"
    project = c.get("/api/projects").json()[0]
    assert project["job"]["status"] == "error" and project["scans"] == 0


def test_source_project(tmp_path: Path, env: Path) -> None:  # noqa: F811
    from tests.test_sources import make_source
    from tests.test_web import source_client

    c = source_client(tmp_path, env)
    src = make_source(tmp_path)
    job = c.post("/api/scans", data={"source": str(src), "engines": "mobsfscan,gitleaks"}, headers=H).json()
    assert job["status"] == "done", job
    project = c.get(f"/api/projects/{job['project_id']}").json()
    assert project["source_path"] == str(src.resolve())
    assert project["reports"][0]["kind"] == "source"
    ids = [s["id"] for s in job["progress"]["steps"]]
    assert ids == ["detect", "engine:mobsfscan", "engine:gitleaks", "normalize"]
