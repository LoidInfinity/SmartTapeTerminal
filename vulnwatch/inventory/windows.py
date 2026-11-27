"""Windows host inventory: OS, hotfixes, installed apps, missing updates."""

from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from ..config import ROOT

_SCRIPT = ROOT / "scripts" / "inventory.ps1"

_PRODUCT_PHRASES = {
    "visual studio code", "visual c++", "microsoft office", "microsoft edge",
    "google chrome", "microsoft teams", "windows terminal", "windows subsystem for linux",
    "git for windows", "node.js", "notepad++", "7-zip", "powershell", "microsoft edge",
    "microsoft office", "visual studio code",
}

_STOP_WORDS = {
    # Vendors and platform words.
    "microsoft", "windows", "linux", "macos", "android", "ios", "google", "apple",
    "adobe", "mozilla", "oracle", "cisco", "intel", "amd", "nvidia", "realtek",
    "dell", "lenovo", "amazon", "azure", "cloud", "aws",
    # Packaging / lifecycle words.
    "update", "updates", "version", "edition", "professional", "premium", "home",
    "pro", "standard", "ultimate", "basic", "plus", "free", "trial", "beta",
    "alpha", "release", "stable", "setup", "install", "installer", "uninstall",
    "x64", "x86", "arm64", "32", "64", "bit", "bits", "redistributable",
    "redistributables", "runtime", "runtimes", "framework", "frameworks",
    # Very common product-name words that generate false matches.
    "application", "applications", "program", "programs", "software", "suite",
    "component", "components", "system", "systems", "service", "services",
    "client", "clients", "server", "servers", "desktop", "package", "packages",
    "tool", "tools", "toolkit", "sdk", "support", "language", "languages",
    "english", "chinese", "manager", "management", "platform", "web", "api",
    "app", "apps", "utility", "utilities", "module", "modules", "plugin",
    "plugins", "extension", "extensions", "driver", "drivers", "library",
    "libraries", "agent", "console", "editor", "viewer", "player", "media",
    "photo", "video", "audio", "text", "image", "document", "documents",
    "file", "files", "user", "users", "browser", "browsers", "security",
    "network", "networks", "command", "code", "line", "path", "paths",
    "setting", "settings", "device", "devices", "endpoint", "endpoints",
    "host", "hosts", "core", "project", "projects", "business", "database",
    "databases", "data", "content", "access", "control", "interface",
    "preview", "pack", "soft", "visual", "studio", "shell", "terminal",
    "word", "excel", "powerpoint", "outlook", "publisher", "onenote",
    # English glue words that survive tokenisation.
    "for", "and", "the", "with", "without", "from", "to", "of", "in", "on",
    "by", "at", "or", "as", "is", "are", "this", "that", "these", "those",
    "new", "old", "health", "subsystem", "git", "net", "express", "mem", "war",
    "cat", "com", "exe", "dll", "msi", "bin", "run", "start", "help", "info",
    "optimizer", "chipset", "fixer", "cleaner", "assistant", "helper", "updater",
    "launcher", "reader", "pro", "premium", "advanced", "experience",
    "teams", "copilot",
}


def _powershell() -> str | None:
    return shutil.which("pwsh") or shutil.which("powershell")


def _derive_windows_name(build: int, product_type: int, caption: str) -> str:
    is_server = product_type in (2, 3) or "server" in (caption or "").lower()
    if is_server:
        if build >= 26100:
            return "Windows Server 2025"
        if build >= 20348:
            return "Windows Server 2022"
        if build >= 17763:
            return "Windows Server 2019"
        if build >= 14393:
            return "Windows Server 2016"
        if build >= 9600:
            return "Windows Server 2012 R2"
        if build >= 9200:
            return "Windows Server 2012"
        if build >= 7601:
            return "Windows Server 2008 R2"
        return "Windows Server"
    if build >= 22000:
        return "Windows 11"
    if build >= 10240:
        return "Windows 10"
    if build >= 7601:
        return "Windows 7"
    if build >= 7600:
        return "Windows 7"
    return "Windows"


def _normalise_kb(value: str) -> str:
    digits = re.sub(r"[^0-9]", "", str(value or ""))
    return f"KB{digits}" if digits else ""


_VENDOR_WORDS = {
    "microsoft", "google", "mozilla", "adobe", "apple", "oracle", "cisco",
    "intel", "amd", "nvidia", "realtek", "dell", "lenovo", "hp", "amazon",
    "autodesk", "jetbrains", "vmware", "citrix", "sap", "ibm", "samsung",
}

# Short but genuinely distinctive product aliases. "edge" is deliberately not
# here: it matches unrelated products such as VMware SD-WAN Edge.
_SHORT_PRODUCT_ALLOW = {"java", "vlc", "obs", "kms"}


def _app_keywords(name: str) -> list[str]:
    """Turn an installed product name into a few precise search phrases.

    Precision matters more than recall: generic tokens such as ``file``,
    ``user`` or ``advanced`` must never become match keys, otherwise every NVD
    feed day produces hundreds of false "verify" items. We keep the full
    product name and a vendor-stripped alias (``Google Chrome`` → ``chrome``).
    """
    text = (name or "").lower()
    text = re.sub(r"\([^)]*\)|\[[^\]]*\]", " ", text)
    text = text.replace("™", " ").replace("®", " ")
    tokens = re.findall(r"[a-z0-9.+#][a-z0-9.+#\-]*", text)
    cleaned: list[str] = []
    for token in tokens:
        token = token.strip(".-")
        if not token or re.fullmatch(r"\d+(?:\.\d+)*", token):
            continue
        if re.fullmatch(r"\d{4}(?:-\d{4})?", token):
            continue
        cleaned.append(token)
    if not cleaned:
        return []

    result: list[str] = []
    meaningful = [
        token for token in cleaned
        if token not in _STOP_WORDS and token not in _VENDOR_WORDS and len(token) >= 3
    ]
    full = " ".join(cleaned)
    if not meaningful and full not in _PRODUCT_PHRASES:
        return []

    def add(phrase: str) -> None:
        phrase = phrase.strip()
        if phrase and phrase not in result:
            result.append(phrase)

    if len(cleaned) >= 2 and len(full) >= 5:
        add(full)
    elif len(cleaned) == 1 and len(cleaned[0]) >= 4:
        add(cleaned[0])

    alias_tokens = list(cleaned)
    while alias_tokens and (alias_tokens[-1] in _STOP_WORDS or len(alias_tokens[-1]) < 3):
        alias_tokens.pop()
    while alias_tokens and alias_tokens[0] in _VENDOR_WORDS:
        alias_tokens.pop(0)
    alias = " ".join(alias_tokens)
    if alias and alias != full and len(alias) >= 4:
        if len(alias_tokens) == 1:
            token = alias_tokens[0]
            if (
                (len(token) >= 5 or token in _SHORT_PRODUCT_ALLOW)
                and token not in _STOP_WORDS
            ):
                add(alias)
        elif alias in _PRODUCT_PHRASES or any(
            token not in _STOP_WORDS and len(token) >= 3 for token in alias_tokens
        ):
            add(alias)

    return result[:6]


def _empty(reason: str) -> dict[str, Any]:
    system = platform.system()
    return {
        "ok": False,
        "isWindows": system.lower() == "windows",
        "platform": system,
        "collectedAt": None,
        "error": reason,
        "os": {
            "caption": platform.platform(),
            "version": platform.version(),
            "build": "",
            "architecture": platform.machine(),
            "productType": None,
            "name": "Windows" if system.lower() == "windows" else system,
        },
        "computer": {},
        "hotfixes": [],
        "apps": [],
        "appxPackages": [],
        "missingUpdates": [],
        "wuaError": reason,
        "wuaOk": False,
        "keywords": ["windows", "microsoft"],
        "appKeywords": [],
        "osKeywords": ["windows", "microsoft"],
    }


def collect(config: dict[str, Any] | None = None) -> dict[str, Any]:
    config = config or {}
    if platform.system().lower() != "windows":
        return _empty("Not running on Windows")

    powershell = _powershell()
    if not powershell:
        return _empty("PowerShell was not found")

    timeout = int(config.get("wua_timeout") or 180)
    try:
        completed = subprocess.run(
            [
                powershell,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(_SCRIPT),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=str(ROOT),
        )
    except subprocess.TimeoutExpired:
        data = _empty(f"Windows inventory timed out after {timeout}s")
        data["error"] = data["error"]
        return data
    except OSError as exc:
        return _empty(f"Could not run PowerShell: {exc}")

    raw_text = (completed.stdout or "").strip()
    if not raw_text:
        return _empty((completed.stderr or "PowerShell returned no inventory").strip()[-500:])
    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError:
        # Sometimes a profile banner or warning precedes the JSON object.
        start = raw_text.find("{")
        end = raw_text.rfind("}")
        if start >= 0 and end > start:
            try:
                raw = json.loads(raw_text[start : end + 1])
            except json.JSONDecodeError:
                return _empty(f"Could not parse inventory JSON: {raw_text[:300]}")
        else:
            return _empty(f"Could not parse inventory JSON: {raw_text[:300]}")

    os_raw = raw.get("os") or {}
    build_text = str(os_raw.get("BuildNumber") or "0")
    try:
        build = int(build_text)
    except ValueError:
        build = 0
    try:
        product_type = int(os_raw.get("ProductType") or 0)
    except (TypeError, ValueError):
        product_type = 0
    caption = str(os_raw.get("Caption") or "")
    name = _derive_windows_name(build, product_type, caption)

    hotfixes: list[dict[str, str]] = []
    seen_hotfixes: set[str] = set()
    for item in raw.get("hotfixes") or []:
        kb = _normalise_kb(item.get("ID") or "")
        if not kb or kb in seen_hotfixes:
            continue
        seen_hotfixes.add(kb)
        hotfixes.append(
            {
                "id": kb,
                "description": str(item.get("Description") or ""),
                "installedOn": str(item.get("InstalledOn") or ""),
            }
        )
    hotfixes.sort(key=lambda h: h["installedOn"], reverse=True)

    apps: list[dict[str, str]] = []
    seen_apps: set[tuple[str, str]] = set()
    max_apps = int(config.get("max_apps") or 800)
    for item in raw.get("apps") or []:
        app_name = str(item.get("Name") or "").strip()
        if not app_name:
            continue
        version = str(item.get("Version") or "").strip()
        key = (app_name.lower(), version.lower())
        if key in seen_apps:
            continue
        seen_apps.add(key)
        apps.append(
            {
                "name": app_name,
                "version": version,
                "publisher": str(item.get("Publisher") or "").strip(),
                "installDate": str(item.get("InstallDate") or "").strip(),
            }
        )
        if len(apps) >= max_apps:
            break
    apps.sort(key=lambda a: a["name"].lower())

    appx_packages: list[dict[str, str]] = []
    for item in raw.get("appx") or []:
        appx_name = str(item.get("Name") or "").strip()
        appx_version = str(item.get("Version") or "").strip()
        if not appx_name or not appx_version:
            continue
        appx_packages.append(
            {
                "name": appx_name,
                "version": appx_version,
                "publisher": str(item.get("Publisher") or "").strip(),
            }
        )
        if len(appx_packages) >= 300:
            break
    appx_packages.sort(key=lambda item: item["name"].lower())

    missing: list[dict[str, Any]] = []
    for item in raw.get("missingUpdates") or []:
        kbs = []
        for kb in item.get("KBs") or []:
            normalised = _normalise_kb(kb)
            if normalised and normalised not in kbs:
                kbs.append(normalised)
        missing.append(
            {
                "title": str(item.get("Title") or "").strip(),
                "kbs": kbs,
                "severity": str(item.get("Severity") or "Unknown").strip() or "Unknown",
                "downloaded": bool(item.get("Downloaded")),
                "rebootRequired": bool(item.get("RebootRequired")),
                "description": str(item.get("Description") or "").strip(),
            }
        )

    app_keywords: list[str] = []
    for app in apps:
        for keyword in _app_keywords(app["name"]):
            if keyword not in app_keywords:
                app_keywords.append(keyword)
        if len(app_keywords) >= 250:
            break

    os_keywords = ["windows", "microsoft windows", name.lower()]
    if name == "Windows 11":
        os_keywords += ["windows 11", "win11"]
    if name == "Windows 10":
        os_keywords += ["windows 10", "win10"]
    if build:
        os_keywords += [str(build), f"build {build}"]
    os_keywords += ["kernel", "ntfs", "bitlocker", "win32k", "hyper-v", "smb"]

    keywords: list[str] = []
    for keyword in os_keywords + app_keywords:
        if keyword and keyword not in keywords:
            keywords.append(keyword)

    wua_error = str(raw.get("wuaError") or "").strip() or None
    return {
        "ok": True,
        "isWindows": True,
        "platform": platform.system(),
        "collectedAt": raw.get("collectedAt"),
        "error": None,
        "os": {
            "caption": caption,
            "version": str(os_raw.get("Version") or ""),
            "build": build_text,
            "architecture": str(os_raw.get("OSArchitecture") or ""),
            "productType": product_type,
            "name": name,
        },
        "computer": {
            "manufacturer": str((raw.get("computer") or {}).get("Manufacturer") or ""),
            "model": str((raw.get("computer") or {}).get("Model") or ""),
        },
        "hotfixes": hotfixes,
        "apps": apps,
        "appxPackages": appx_packages,
        "missingUpdates": missing,
        "wuaError": wua_error,
        "wuaOk": wua_error is None,
        "keywords": keywords,
        "appKeywords": app_keywords,
        "osKeywords": os_keywords,
    }
