"""Best-effort dependency inventory for local project manifests."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any, Iterable

_IGNORE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__",
    "dist", "build", "target", ".next", ".nuxt", "coverage", ".tox", ".mypy_cache",
    ".pytest_cache", "vendor", "bin", "obj",
}

_MANIFEST_NAMES = {
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "requirements.txt": "PyPI",
    "go.mod": "Go",
    "Cargo.lock": "crates.io",
    "pyproject.toml": "PyPI",
}


def _clean_version(value: str) -> str:
    value = (value or "").strip()
    value = value.lstrip("=^~<>! ")
    value = value.split(" ")[0].split(",")[0].strip()
    return value


def _add(out: dict[tuple[str, str, str], dict[str, Any]], ecosystem: str, name: str,
         version: str, manifest: str) -> None:
    name = (name or "").strip()
    version = _clean_version(version)
    if not name or not version or version in {"*", "latest"}:
        return
    if any(ch in version for ch in "<>*^~| "):
        return
    key = (ecosystem, name.lower(), version)
    if key not in out:
        out[key] = {
            "ecosystem": ecosystem,
            "name": name,
            "version": version,
            "manifest": manifest,
        }


def _parse_package_lock(path: Path, out: dict[tuple[str, str, str], dict[str, Any]]) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, value in packages.items():
            if not key or not isinstance(value, dict):
                continue
            marker = "node_modules/"
            if marker in key:
                name = key.split(marker)[-1]
            else:
                continue
            _add(out, "npm", name, value.get("version") or "", path.name)
        return
    dependencies = data.get("dependencies")
    if isinstance(dependencies, dict):
        stack = list(dependencies.items())
        while stack:
            name, value = stack.pop()
            if not isinstance(value, dict):
                continue
            _add(out, "npm", name, value.get("version") or "", path.name)
            nested = value.get("dependencies")
            if isinstance(nested, dict):
                stack.extend(nested.items())


def _parse_requirements(path: Path, out: dict[tuple[str, str, str], dict[str, Any]]) -> None:
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://", "file:")):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*==\s*([^\s;]+)", line)
        if match:
            _add(out, "PyPI", match.group(1), match.group(2), path.name)


def _parse_go_mod(path: Path, out: dict[tuple[str, str, str], dict[str, Any]]) -> None:
    in_block = False
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require ") :].strip()
        elif not in_block:
            continue
        line = line.split("//", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2:
            _add(out, "Go", parts[0], parts[1], path.name)


def _parse_cargo_lock(path: Path, out: dict[tuple[str, str, str], dict[str, Any]]) -> None:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    for package in data.get("package") or []:
        if isinstance(package, dict):
            _add(out, "crates.io", package.get("name") or "", package.get("version") or "", path.name)


def _parse_pyproject(path: Path, out: dict[tuple[str, str, str], dict[str, Any]]) -> None:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project = data.get("project") or {}
    dependencies = project.get("dependencies") or []
    for dep in dependencies:
        if not isinstance(dep, str):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*==\s*([^\s;]+)", dep)
        if match:
            _add(out, "PyPI", match.group(1), match.group(2), path.name)


def _parse_manifest(path: Path, out: dict[tuple[str, str, str], dict[str, Any]]) -> None:
    try:
        if path.name in {"package-lock.json", "npm-shrinkwrap.json"}:
            _parse_package_lock(path, out)
        elif path.name == "requirements.txt":
            _parse_requirements(path, out)
        elif path.name == "go.mod":
            _parse_go_mod(path, out)
        elif path.name == "Cargo.lock":
            _parse_cargo_lock(path, out)
        elif path.name == "pyproject.toml":
            _parse_pyproject(path, out)
    except (OSError, ValueError, json.JSONDecodeError, tomllib.TOMLDecodeError):
        return


def _iter_manifests(paths: Iterable[Path], limit: int = 30) -> list[Path]:
    found: list[Path] = []
    seen: set[str] = set()

    def add(candidate: Path) -> None:
        key = str(candidate.resolve()).lower()
        if key not in seen and len(found) < limit:
            seen.add(key)
            found.append(candidate)

    for root in paths:
        if root.is_file():
            add(root)
            continue
        for name in _MANIFEST_NAMES:
            candidate = root / name
            if candidate.is_file():
                add(candidate)
        if len(found) >= limit:
            break
        before = len(found)
        for candidate in root.rglob("*"):
            if len(found) >= limit:
                break
            if not candidate.is_file() or candidate.name not in _MANIFEST_NAMES:
                continue
            if any(part.lower() in _IGNORE_DIRS for part in candidate.parts):
                continue
            add(candidate)
        if len(found) > before and len(found) >= limit:
            break
    return found


def collect(paths: Iterable[Path], max_packages: int = 2000) -> dict[str, Any]:
    packages: dict[tuple[str, str, str], dict[str, Any]] = {}
    manifests = _iter_manifests(paths)
    for manifest in manifests:
        _parse_manifest(manifest, packages)
        if len(packages) >= max_packages:
            break
    items = list(packages.values())
    items.sort(key=lambda p: (p["ecosystem"], p["name"].lower(), p["version"]))
    return {
        "ok": True,
        "manifests": [str(p) for p in manifests],
        "packages": items[:max_packages],
        "count": min(len(items), max_packages),
    }
