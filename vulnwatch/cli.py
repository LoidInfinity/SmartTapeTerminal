"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import sys
import webbrowser
from pathlib import Path
from typing import Any

from . import __version__, scan
from .config import LATEST_DIR, ROOT, load_config
from .inventory import windows as windows_inventory
from .schedule import install as install_schedule
from .schedule import remove as remove_schedule
from .schedule import status as schedule_status
from .sources import kev, msrc, nvd, osv
from .util import http_get_json, iso, local_iso, urlencode


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _summary(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "runId": data.get("runId"),
        "risk": data.get("risk"),
        "osStatus": data.get("osStatus"),
        "counts": data.get("counts"),
        "stats": data.get("stats"),
        "report": str(LATEST_DIR / "dashboard.html"),
        "triage": str(LATEST_DIR / "triage.md"),
    }


def cmd_run(args: argparse.Namespace) -> int:
    config = load_config()
    if args.project:
        config["project_paths"] = args.project
    data = scan.run(
        days=args.days,
        offline=args.offline,
        config=config,
        quiet=args.quiet,
    )
    if args.json:
        _print_json(_summary(data))
    elif args.quiet:
        # Scheduled task mode: one line in the log is still useful.
        print(
            f"{local_iso()} act_now={data['counts']['act_now']} "
            f"patch_soon={data['counts']['patch_soon']} verify={data['counts']['verify']} "
            f"watch={data['counts']['watch']} os={data['osStatus']}"
        )
    else:
        print("\nSummary")
        print(f"  risk       : {data['risk']}")
        print(f"  OS status  : {data['osStatus']}")
        print(f"  act now    : {data['counts']['act_now']}")
        print(f"  patch soon : {data['counts']['patch_soon']}")
        print(f"  verify     : {data['counts']['verify']}")
        print(f"  watch      : {data['counts']['watch']}")
        print(f"  dashboard  : {LATEST_DIR / 'dashboard.html'}")
        print(f"  triage     : {LATEST_DIR / 'triage.md'}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    target = LATEST_DIR / ("report.md" if args.markdown else "dashboard.html")
    if not target.exists():
        print("No report yet. Run `python -m vulnwatch run` first.", file=sys.stderr)
        return 1
    print(target)
    if args.open:
        if target.suffix.lower() == ".html":
            webbrowser.open(target.as_uri())
        elif platform.system() == "Windows":
            os.startfile(str(target))  # type: ignore[attr-defined]
        else:
            webbrowser.open(target.as_uri())
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from .server import serve

    serve(port=args.port, open_browser=not args.no_browser)
    return 0


def cmd_schedule(args: argparse.Namespace) -> int:
    if args.action == "install":
        result = install_schedule(time=args.time, name=args.name)
        print(f"Scheduled task installed: {result['name']} at {result['time']}")
        print(f"Wrapper: {result['wrapper']}")
        print(result.get("output", ""))
        return 0
    if args.action == "remove":
        result = remove_schedule(name=args.name)
        print(f"Scheduled task removed: {result['name']}")
        return 0
    result = schedule_status(name=args.name)
    if not result["installed"]:
        print(f"Not installed: {args.name}", file=sys.stderr)
        print(result.get("output", ""), file=sys.stderr)
        return 1
    print(result.get("output", ""))
    return 0


def _doctor() -> int:
    print("VulnWatch doctor")
    print(f"  version      : {__version__}")
    print(f"  python       : {sys.version.split()[0]} ({sys.executable})")
    print(f"  platform     : {platform.platform()}")
    print(f"  workspace    : {ROOT}")
    print(f"  powershell   : {shutil.which('pwsh') or shutil.which('powershell') or 'not found'}")
    print(f"  inventory.ps1: {'ok' if (ROOT / 'scripts' / 'inventory.ps1').exists() else 'missing'}")
    print(f"  latest run   : {(LATEST_DIR / 'data.json').exists()}")

    print("\nFeed reachability")
    checks: list[tuple[str, Any]] = []
    try:
        start, end = nvd_window()
        checks.append(("NVD", "ok" if http_get_json(
            "https://services.nvd.nist.gov/rest/json/cves/2.0?"
            + urlencode({"pubStartDate": start, "pubEndDate": end, "resultsPerPage": 1}),
            timeout=25,
        ) else "empty"))
    except Exception as exc:
        checks.append(("NVD", f"error: {exc}"))
    for name, func in (("CISA KEV", kev.fetch), ("MSRC", msrc.fetch)):
        try:
            result = func()
            checks.append((name, result.get("status") or "unknown"))
        except Exception as exc:
            checks.append((name, f"error: {exc}"))
    try:
        result = osv.query(
            [{"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "manifest": "doctor"}]
        )
        checks.append(("OSV", result.get("status") or "unknown"))
    except Exception as exc:
        checks.append(("OSV", f"error: {exc}"))
    for name, value in checks:
        print(f"  {name:<12}: {value}")

    print("\nWindows inventory")
    try:
        win = windows_inventory.collect({"wua_timeout": 120})
        os_info = win.get("os") or {}
        print(f"  OS           : {os_info.get('name')} {os_info.get('version')} build {os_info.get('build')}")
        print(f"  WUA          : {'ok' if win.get('wuaOk') else 'unavailable'}"
              + (f" ({win.get('wuaError')})" if win.get("wuaError") else ""))
        print(f"  missing      : {len(win.get('missingUpdates') or [])}")
        print(f"  hotfixes     : {len(win.get('hotfixes') or [])}")
        print(f"  apps         : {len(win.get('apps') or [])}")
    except Exception as exc:
        print(f"  error        : {exc}")
    return 0


def nvd_window() -> tuple[str, str]:
    from .util import run_days_window

    return run_days_window(1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnwatch",
        description="VulnWatch AI Workbench — local vulnerability feed watch and action queue.",
    )
    parser.add_argument("--version", action="version", version=f"VulnWatch {__version__}")
    sub = parser.add_subparsers(dest="command")

    run_parser = sub.add_parser("run", help="run a full scan")
    run_parser.add_argument("--days", type=int, default=None, help="lookback window for NVD (default 3)")
    run_parser.add_argument("--offline", action="store_true", help="use cached feeds only")
    run_parser.add_argument("--quiet", action="store_true", help="minimal output (for scheduled tasks)")
    run_parser.add_argument("--json", action="store_true", help="print a JSON summary")
    run_parser.add_argument("--project", action="append", default=None, help="project path to inventory (repeatable)")
    run_parser.set_defaults(func=cmd_run)

    report_parser = sub.add_parser("report", help="print or open the latest report")
    report_parser.add_argument("--open", action="store_true", help="open in the default app/browser")
    report_parser.add_argument("--markdown", action="store_true", help="show report.md instead of the dashboard")
    report_parser.set_defaults(func=cmd_report)

    serve_parser = sub.add_parser("serve", help="serve the local dashboard with a scan button")
    serve_parser.add_argument("--port", type=int, default=8765)
    serve_parser.add_argument("--no-browser", action="store_true")
    serve_parser.set_defaults(func=cmd_serve)

    schedule_parser = sub.add_parser("schedule", help="manage the Windows scheduled scan")
    schedule_sub = schedule_parser.add_subparsers(dest="action", required=True)
    install_parser = schedule_sub.add_parser("install", help="install a daily scan task")
    install_parser.add_argument("--time", default="09:00", help="HH:MM (24h), default 09:00")
    install_parser.add_argument("--name", default="VulnWatch AI Scan")
    install_parser.set_defaults(func=cmd_schedule)
    remove_parser = schedule_sub.add_parser("remove", help="remove the scheduled task")
    remove_parser.add_argument("--name", default="VulnWatch AI Scan")
    remove_parser.set_defaults(func=cmd_schedule)
    status_parser = schedule_sub.add_parser("status", help="show the scheduled task")
    status_parser.add_argument("--name", default="VulnWatch AI Scan")
    status_parser.set_defaults(func=cmd_schedule)

    doctor_parser = sub.add_parser("doctor", help="check local prerequisites and feeds")
    doctor_parser.set_defaults(func=lambda args: _doctor())
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
