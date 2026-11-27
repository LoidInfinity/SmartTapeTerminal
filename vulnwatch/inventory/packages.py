"""Global runtime package inventory (Python + npm), best effort."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from typing import Any


def _run(command: list[str], timeout: int = 30) -> tuple[str | None, str | None]:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, str(exc)
    if completed.returncode != 0:
        return None, ((completed.stderr or completed.stdout or "").strip()[-400:] or f"exit {completed.returncode}")
    return completed.stdout, None


def _python_packages() -> tuple[list[dict[str, str]], str | None]:
    output, error = _run([sys.executable, "-m", "pip", "list", "--format=json", "--disable-pip-version-check"])
    if not output:
        return [], error
    try:
        raw = json.loads(output)
    except json.JSONDecodeError as exc:
        return [], f"pip JSON: {exc}"
    packages = []
    for item in raw:
        name = str(item.get("name") or "").strip()
        version = str(item.get("version") or "").strip()
        if name and version:
            packages.append({"ecosystem": "PyPI", "name": name, "version": version, "source": "pip"})
    return packages, None


def _npm_packages() -> tuple[list[dict[str, str]], str | None]:
    npm = shutil.which("npm")
    if not npm:
        return [], "npm not found"
    output, error = _run([npm, "ls", "-g", "--depth=0", "--json"], timeout=40)
    if not output:
        return [], error
    try:
        raw = json.loads(output)
    except json.JSONDecodeError as exc:
        return [], f"npm JSON: {exc}"
    packages = []
    for name, item in (raw.get("dependencies") or {}).items():
        if not isinstance(item, dict):
            continue
        version = str(item.get("version") or "").strip()
        if name and version:
            packages.append({"ecosystem": "npm", "name": name, "version": version, "source": "npm-global"})
    return packages, None


def collect(max_packages: int = 600) -> dict[str, Any]:
    packages: dict[tuple[str, str, str], dict[str, str]] = {}
    errors: list[str] = []
    for collector in (_python_packages, _npm_packages):
        items, error = collector()
        if error:
            errors.append(error)
        for item in items:
            key = (item["ecosystem"].lower(), item["name"].lower(), item["version"])
            packages.setdefault(key, item)
            if len(packages) >= max_packages:
                break
        if len(packages) >= max_packages:
            break
    items = sorted(packages.values(), key=lambda item: (item["ecosystem"], item["name"].lower()))
    return {
        "ok": not errors,
        "packages": items,
        "errors": errors,
        "count": len(items),
    }
