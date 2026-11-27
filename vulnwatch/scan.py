"""End-to-end scan orchestration."""

from __future__ import annotations

import shutil
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .config import (
    LATEST_DIR,
    ROOT,
    RUNS_DIR,
    STATE_DIR,
    load_config,
    nvd_api_key,
    project_paths,
)
from .engines import triage
from .inventory import packages as package_inventory
from .inventory import projects as project_inventory
from .inventory import windows as windows_inventory
from .report import render
from .sources import kev, msrc, nvd, osv
from .state import State
from .util import atomically_write_json, atomically_write_text, iso, local_iso, safe_name

_SCAN_LOCK = threading.Lock()


def _run_id() -> str:
    base = datetime.now().strftime("%Y%m%d-%H%M%S")
    candidate = base
    suffix = 1
    while (RUNS_DIR / candidate).exists():
        suffix += 1
        candidate = f"{base}-{suffix}"
    return candidate


def _safe_fetch(name: str, func: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
    try:
        result = func(*args, **kwargs)
        if not isinstance(result, dict):
            return {"items": [], "status": "error", "error": f"{name} returned unexpected data"}
        return result
    except Exception as exc:
        return {"items": [], "status": "error", "error": f"{name}: {exc}"}


def _copy_latest(run_dir: Path) -> None:
    LATEST_DIR.mkdir(parents=True, exist_ok=True)
    for name in ("data.json", "report.md", "triage.md", "dashboard.html"):
        source = run_dir / name
        if source.exists():
            shutil.copy2(source, LATEST_DIR / name)


def run(days: int | None = None, offline: bool | None = None,
        config: dict[str, Any] | None = None, quiet: bool = False) -> dict[str, Any]:
    """Run one full scan and write all artifacts. Returns the data payload."""
    if not _SCAN_LOCK.acquire(blocking=False):
        raise RuntimeError("A scan is already running")
    try:
        config = dict(config or load_config())
        if days is not None:
            config["days"] = max(1, int(days))
        if offline is not None:
            config["offline"] = bool(offline)
        days_value = max(1, int(config.get("days") or 3))
        offline_value = bool(config.get("offline"))
        allow_network = bool(config.get("allow_network", True)) and not offline_value

        RUNS_DIR.mkdir(parents=True, exist_ok=True)
        run_id = _run_id()
        run_dir = RUNS_DIR / run_id
        run_dir.mkdir(parents=True, exist_ok=True)

        state = State(STATE_DIR / "state.json")
        path_list = project_paths(config)

        if not quiet:
            print(f"[VulnWatch] run {run_id}")
            print("[1/4] inventory: Windows update state, hotfixes, apps...")
        windows_data = windows_inventory.collect(config)
        projects_data = project_inventory.collect(path_list)
        runtime_data = package_inventory.collect()
        combined_packages: dict[tuple[str, str, str], dict[str, Any]] = {}
        for package in (projects_data.get("packages") or []) + (runtime_data.get("packages") or []):
            key = (
                str(package.get("ecosystem") or "").lower(),
                str(package.get("name") or "").lower(),
                str(package.get("version") or ""),
            )
            if all(key):
                combined_packages.setdefault(key, package)
        projects_data["packages"] = list(combined_packages.values())
        projects_data["count"] = len(projects_data["packages"])
        projects_data["runtime"] = {
            "ok": runtime_data.get("ok"),
            "errors": runtime_data.get("errors") or [],
            "count": runtime_data.get("count") or 0,
        }
        inventory = {"windows": windows_data, "projects": projects_data}

        if not quiet:
            print("[2/4] feeds: NVD, CISA KEV, MSRC, OSV...")
        feeds = {
            "nvd": _safe_fetch(
                "nvd",
                nvd.fetch,
                days_value,
                api_key=nvd_api_key(config),
                allow_network=allow_network,
            ),
            "kev": _safe_fetch("kev", kev.fetch, allow_network=allow_network),
            "msrc": _safe_fetch("msrc", msrc.fetch, allow_network=allow_network),
            "osv": _safe_fetch(
                "osv",
                osv.query,
                projects_data.get("packages") or [],
                allow_network=allow_network,
            ),
        }

        if not quiet:
            print("[3/4] triage: matching feeds against this host...")
        decision = triage.build(inventory, projects_data, feeds, state, config)

        generated_at = iso()
        generated_local = local_iso()
        data: dict[str, Any] = {
            "schema": 1,
            "tool": "VulnWatch",
            "version": __version__,
            "runId": run_id,
            "generatedAt": generated_at,
            "generatedAtLocal": generated_local,
            "config": {
                "days": days_value,
                "offline": offline_value,
                "projects": [str(path) for path in path_list],
            },
            "host": {
                "name": windows_data.get("os", {}).get("name"),
                "build": windows_data.get("os", {}).get("build"),
                "caption": windows_data.get("os", {}).get("caption"),
                "computer": windows_data.get("computer"),
            },
            "windows": decision["windows"],
            "counts": decision["counts"],
            "risk": decision["risk"],
            "osStatus": decision["osStatus"],
            "findings": decision["findings"],
            "feeds": decision["feeds"],
            "stats": decision["stats"],
            "inventory": decision["inventory"],
            "baseline": decision["baseline"],
            "ai": {
                "pending": decision["counts"]["act_now"] + decision["counts"]["patch_soon"] + decision["counts"]["verify"],
                "prompt": "用 vuln-watch 复核最新扫描结果，按技能要求判断本机是否需要行动。",
                "packet": "runs/latest/triage.md",
            },
        }

        if not quiet:
            print("[4/4] reports: markdown, triage packet, dashboard...")
        atomically_write_json(run_dir / "data.json", data)
        atomically_write_text(run_dir / "report.md", render.render_markdown(data))
        atomically_write_text(run_dir / "triage.md", render.render_triage(data))
        atomically_write_text(run_dir / "dashboard.html", render.render_dashboard(data, served=False))
        atomically_write_json(
            run_dir / "feeds.json",
            {name: {k: v for k, v in (meta or {}).items() if k != "items"} for name, meta in feeds.items()},
        )
        _copy_latest(run_dir)
        atomically_write_json(
            LATEST_DIR / "status.json",
            {
                "running": False,
                "lastRun": run_id,
                "finishedAt": generated_at,
                "counts": data["counts"],
                "risk": data["risk"],
                "osStatus": data["osStatus"],
            },
        )
        state.prune(180)
        state.save()
        data["runDir"] = str(run_dir)
        if not quiet:
            print(
                f"[VulnWatch] done: act_now={data['counts']['act_now']} "
                f"patch_soon={data['counts']['patch_soon']} verify={data['counts']['verify']} "
                f"watch={data['counts']['watch']}"
            )
            print(f"[VulnWatch] report: {(LATEST_DIR / 'dashboard.html')}")
        return data
    finally:
        _SCAN_LOCK.release()


def is_running() -> bool:
    return _SCAN_LOCK.locked()


def latest_path(name: str) -> Path:
    return LATEST_DIR / name


def ensure_latest() -> None:
    LATEST_DIR.mkdir(parents=True, exist_ok=True)
    if not (LATEST_DIR / "dashboard.html").exists():
        raise FileNotFoundError(
            "No scan has run yet. Run `python -m vulnwatch run` first."
        )
