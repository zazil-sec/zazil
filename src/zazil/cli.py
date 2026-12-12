"""Command-line entry point for Zazil Mobile Sec."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from zazil import __version__
from zazil.appinfo import describe as describe_app
from zazil.config import ConfigError, Settings
from zazil.export import FORMATS as EXPORT_FORMATS
from zazil.findings import SEVERITIES
from zazil.mobsf import MobSFClient, MobSFError
from zazil.scan import ScanResult, ScanTargetError, is_binary, run_scan
from zazil.sources import ENGINES, parse_engines
from zazil.tools import TOOLS, ToolError, ToolRunner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zazil",
        description="Zazil Mobile Sec: mobile app security scanner with AI-assisted fixes (early development).",
    )
    parser.add_argument("--version", action="version", version=f"zazil {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser(
        "scan",
        help="Scan an APK/IPA (MobSF), a source folder (mobsfscan, Opengrep, Gitleaks, OSV-Scanner) or both.",
    )
    scan.add_argument("target", type=Path, help="Path to an .apk or .ipa, or to a source folder")
    scan.add_argument(
        "--source",
        type=Path,
        default=None,
        help="With an .apk or .ipa: also scan this source folder and merge both into one report",
    )
    scan.add_argument(
        "--engines",
        default=None,
        help=f"Source engines to run, comma-separated (default: {','.join(ENGINES)})",
    )
    scan.add_argument(
        "--offline-deps",
        action="store_true",
        help="OSV-Scanner downloads the vulnerability databases instead of sending your package list to osv.dev",
    )
    scan.add_argument(
        "--tools",
        choices=["auto", "local", "docker"],
        default=None,
        help="How to run the source engines: local binaries, Docker images, or auto (default; env ZAZIL_TOOLS)",
    )
    scan.add_argument(
        "-o", "--output", type=Path, default=Path("zazil-out"), help="Output folder (default: zazil-out)"
    )
    scan.add_argument("--pdf", action="store_true", help="Also download MobSF's PDF report")
    scan.add_argument("--rescan", action="store_true", help="Force MobSF to rescan a file it has seen before")
    scan.add_argument("--env-file", type=Path, default=None, help="Settings file (default: ./.env)")
    scan.add_argument(
        "--fail-on",
        choices=list(SEVERITIES),
        default=None,
        help="Exit with code 3 when there is a finding of this severity or worse (for CI)",
    )

    ui = sub.add_parser("ui", help="Start the local web UI (http://127.0.0.1:8765).")
    ui.add_argument("--host", default="127.0.0.1", help="Address to bind (default: 127.0.0.1, local only)")
    ui.add_argument("--port", type=int, default=8765, help="Port (default: 8765)")
    ui.add_argument(
        "-o", "--output", type=Path, default=Path("zazil-out"), help="Reports folder (default: zazil-out)"
    )
    ui.add_argument("--env-file", type=Path, default=None, help="Settings file (default: ./.env)")
    ui.add_argument("--no-browser", action="store_true", help="Do not open the browser automatically")

    doctor = sub.add_parser("doctor", help="Show which scan engines can run on this machine.")
    doctor.add_argument("--tools", choices=["auto", "local", "docker"], default=None)

    export = sub.add_parser(
        "export",
        help="Convert a report to a CI format: GitLab SAST (gitlab-sast) or GitLab Code Quality (codequality).",
    )
    export.add_argument("report", type=Path, help="A report folder (zazil-out/...) or its zazil-findings.json")
    export.add_argument("--format", required=True, choices=list(EXPORT_FORMATS), help="Output format")
    export.add_argument("-o", "--output", type=Path, default=None, help="Output file (default: stdout)")
    export.add_argument(
        "--path-prefix",
        default="",
        help="Folder of the scanned source inside the repository, prepended to every path (default: none)",
    )

    return parser


def cmd_doctor(args: argparse.Namespace) -> int:
    try:
        runner = ToolRunner(args.tools)
    except ToolError as exc:
        print(f"zazil: error: {exc}", file=sys.stderr)
        return 2
    print(f"Tool mode: {runner.mode}")
    missing = 0
    for name, spec in TOOLS.items():
        how = runner.how(spec)
        if how == "local":
            where = "local binary"
        elif how == "docker":
            where = f"Docker image {runner.image(spec)}"
            if spec.build and runner.image(spec) == spec.image:
                where += " (built locally on first use)"
        else:
            where = "NOT AVAILABLE"
            missing += 1
        print(f"  {spec.display_name:<12} {where}")
    try:
        Settings.load(None)
        print("  MobSF        configured (MOBSF_API_KEY set); start it with docker compose up -d")
    except ConfigError:
        print("  MobSF        not configured (needed for APK/IPA only)")
    return 1 if missing else 0


def _read_report(report: Path) -> tuple[Path, dict]:
    import json

    path = report / "zazil-findings.json" if report.is_dir() else report
    return path, json.loads(path.read_text(encoding="utf-8"))


def cmd_export(args: argparse.Namespace) -> int:
    import json

    from zazil.export import export

    try:
        path, doc = _read_report(args.report)
        data = export(doc, args.format, path_prefix=args.path_prefix)
    except (OSError, ValueError) as exc:
        print(f"zazil: error: cannot export {args.report}: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(data, indent=2, ensure_ascii=False)
    if args.output is None:
        print(text)
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        count = len(data["vulnerabilities"]) if isinstance(data, dict) else len(data)
        print(f"{args.output}: {count} finding(s) ({args.format})", file=sys.stderr)
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    from zazil.web import serve

    serve(args.host, args.port, args.output, args.env_file, open_browser=not args.no_browser)
    return 0


def print_summary(result: ScanResult) -> None:
    s = result.summary
    app = " ".join(part for part in (s.get("app_name"), s.get("identifier"), s.get("version")) if part)
    print()
    print(f"App:            {app or result.target.name}")
    details = dict(describe_app(result.app))
    framework = details.get("Framework", "")
    stack = framework if "native" in framework else " · ".join(x for x in (framework, details.get("Platform")) if x)
    if stack:
        print(f"Stack:          {stack}")
    sdk = ", ".join(f"{k} {details[k]}" for k in ("Min SDK", "Target SDK", "Min iOS") if k in details)
    if sdk:
        print(f"SDK:            {sdk}")
    if result.source is not None:
        print(f"Source:         {result.source}")
    if "high" in s:
        print(f"Security score: {s['security_score'] if s['security_score'] is not None else 'n/a'}")
        print(f"MobSF:          {s['high']} high, {s['warning']} warning, {s['info']} info, {s['hotspot']} hotspot")
    for engine in result.engines:
        if engine.get("name") == "mobsf":
            continue
        label = engine.get("display_name", engine.get("name"))
        state = f"{engine.get('findings', 0)} finding(s)" if engine.get("status") == "ok" else "skipped"
        print(f"{label + ':':<16}{state}")
    f = result.findings
    if f:
        sev = f["by_severity"]
        print(
            f"Findings:       {f['total']} ({sev['high']} high, {sev['medium']} medium, "
            f"{sev['low']} low, {sev['info']} info)"
        )
        if f["by_masvs_group"]:
            groups = ", ".join(f"{g.removeprefix('MASVS-')} {n}" for g, n in f["by_masvs_group"].items())
            print(f"MASVS:          {groups}")
        if f["unmapped"]:
            print(f"                {f['unmapped']} finding(s) not mapped to MASVS yet")
    print(f"Report folder:  {result.output_dir}")
    if result.findings_path:
        print(f"Findings JSON:  {result.findings_path}")
    if result.sarif_path:
        print(f"SARIF:          {result.sarif_path}")
    if result.pdf_path:
        print(f"PDF:            {result.pdf_path}")


def cmd_scan(args: argparse.Namespace) -> int:
    log = lambda msg: print(msg, file=sys.stderr)  # noqa: E731
    try:
        engines = parse_engines(args.engines)
        runner = ToolRunner(args.tools)
        options = dict(
            source=args.source,
            pdf=args.pdf,
            rescan=args.rescan,
            engines=engines,
            runner=runner,
            offline_deps=args.offline_deps,
            log=log,
        )
        if args.target.exists() and is_binary(args.target):
            settings = Settings.load(args.env_file)
            with MobSFClient(settings.mobsf_url, settings.mobsf_api_key) as client:
                result = run_scan(client, args.target, args.output, **options)
        else:
            result = run_scan(None, args.target, args.output, **options)
    except (ConfigError, ScanTargetError, ToolError, ValueError) as exc:
        print(f"zazil: error: {exc}", file=sys.stderr)
        return 2
    except MobSFError as exc:
        print(f"zazil: error: {exc}", file=sys.stderr)
        return 1
    print_summary(result)
    if result.engines and all(e.get("status") == "skipped" for e in result.engines):
        print("No engine could run. Check `zazil doctor`.", file=sys.stderr)
        return 1
    if args.fail_on:
        by_severity = (result.findings or {}).get("by_severity", {})
        limit = SEVERITIES.index(args.fail_on)
        failing = sum(by_severity.get(s, 0) for s in SEVERITIES[: limit + 1])
        if failing:
            print(f"zazil: {failing} finding(s) of severity {args.fail_on} or worse (--fail-on)", file=sys.stderr)
            return 3
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "ui":
        return cmd_ui(args)
    if args.command == "doctor":
        return cmd_doctor(args)
    if args.command == "export":
        return cmd_export(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
