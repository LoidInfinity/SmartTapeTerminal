"""Configuration and paths for the workbench."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .util import read_json

ROOT = Path(__file__).resolve().parent.parent
RUNS_DIR = ROOT / "runs"
CACHE_DIR = ROOT / "cache"
STATE_DIR = ROOT / "state"
LATEST_DIR = RUNS_DIR / "latest"
CONFIG_PATH = ROOT / "config.json"

DEFAULTS: dict[str, Any] = {
    "days": 3,
    "offline": False,
    "wua_timeout": 180,
    "max_apps": 800,
    "max_candidates": 30,
    "max_verify": 40,
    "max_deps": 20,
    "max_feed_items": 120,
    "project_paths": ["."],
    "nvd_api_key_env": "NVD_API_KEY",
    "allow_network": True,
    "schedule_time": "09:00",
    "schedule_name": "VulnWatch AI Scan",
}


def ensure_dirs() -> None:
    for directory in (RUNS_DIR, CACHE_DIR, STATE_DIR, LATEST_DIR):
        directory.mkdir(parents=True, exist_ok=True)


def load_config() -> dict[str, Any]:
    ensure_dirs()
    config = dict(DEFAULTS)
    user = read_json(CONFIG_PATH, default={}) or {}
    if isinstance(user, dict):
        config.update({k: v for k, v in user.items() if v is not None})
    return config


def nvd_api_key(config: dict[str, Any]) -> str | None:
    env_name = config.get("nvd_api_key_env") or "NVD_API_KEY"
    value = os.environ.get(env_name)
    return value.strip() if value else None


def project_paths(config: dict[str, Any]) -> list[Path]:
    paths: list[Path] = []
    for raw in config.get("project_paths") or ["."]:
        path = Path(str(raw))
        if not path.is_absolute():
            path = ROOT / path
        if path.exists():
            paths.append(path.resolve())
    return paths
