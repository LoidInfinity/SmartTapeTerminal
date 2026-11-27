"""OSV.dev collector for project dependency vulnerabilities."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..config import CACHE_DIR
from ..util import atomically_write_json, http_get_json, http_post_json, iso, read_json

BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
CACHE_DIR_OSV = CACHE_DIR / "osv"
MAX_DETAILS = 80


def _severity(details: dict[str, Any]) -> str:
    db = details.get("database_specific") or {}
    value = str(db.get("severity") or "").strip().title()
    if value in {"Critical", "High", "Medium", "Low"}:
        return value
    vectors = details.get("severity") or []
    for entry in vectors:
        score = str(entry.get("score") or "")
        if score.startswith("CVSS:3"):
            if "C:H" in score and "I:H" in score and "A:H" in score and "AV:N" in score:
                return "Critical"
            if any(part in score for part in ("C:H", "I:H", "A:H")):
                return "High"
            return "Medium"
    return "Unknown"


def _fixed_versions(details: dict[str, Any], ecosystem: str, name: str) -> list[str]:
    fixed: list[str] = []
    for affected in details.get("affected") or []:
        package = affected.get("package") or {}
        if str(package.get("ecosystem") or "").lower() != ecosystem.lower():
            continue
        if str(package.get("name") or "").lower() != name.lower():
            continue
        for version_range in affected.get("ranges") or []:
            for event in version_range.get("events") or []:
                value = event.get("fixed")
                if value and value not in fixed:
                    fixed.append(str(value))
    return fixed


def _load_detail(vuln_id: str) -> dict[str, Any] | None:
    return read_json(CACHE_DIR_OSV / f"{vuln_id.replace('/', '_')}.json", default=None)


def _get_detail(vuln_id: str, allow_network: bool) -> dict[str, Any] | None:
    cached = _load_detail(vuln_id)
    if cached:
        return cached
    if not allow_network:
        return None
    try:
        detail = http_get_json(VULN_URL.format(id=vuln_id), timeout=25)
    except Exception:
        return None
    atomically_write_json(CACHE_DIR_OSV / f"{vuln_id.replace('/', '_')}.json", detail)
    return detail


def query(packages: list[dict[str, Any]], allow_network: bool = True) -> dict[str, Any]:
    if not packages:
        return {"items": [], "status": "empty", "error": None, "queried": 0}
    if not allow_network:
        return {"items": [], "status": "offline", "error": None, "queried": 0}

    unique: dict[tuple[str, str, str], dict[str, Any]] = {}
    for package in packages:
        ecosystem = str(package.get("ecosystem") or "")
        name = str(package.get("name") or "")
        version = str(package.get("version") or "")
        if ecosystem and name and version:
            unique[(ecosystem.lower(), name.lower(), version)] = package
    package_list = list(unique.values())

    hits: list[tuple[dict[str, Any], str]] = []
    error: str | None = None
    for offset in range(0, len(package_list), 100):
        chunk = package_list[offset : offset + 100]
        payload = {
            "queries": [
                {
                    "package": {"name": p["name"], "ecosystem": p["ecosystem"]},
                    "version": p["version"],
                }
                for p in chunk
            ]
        }
        try:
            response = http_post_json(BATCH_URL, payload, timeout=30, retries=1)
        except Exception as exc:
            error = str(exc)
            break
        results = response.get("results") or []
        for package, result in zip(chunk, results):
            for vuln in result.get("vulns") or []:
                vuln_id = str(vuln.get("id") or "")
                if vuln_id:
                    hits.append((package, vuln_id))

    if not hits and error:
        return {"items": [], "status": "error", "error": error, "queried": len(package_list)}

    items: list[dict[str, Any]] = []
    for package, vuln_id in hits[:MAX_DETAILS]:
        detail = _get_detail(vuln_id, allow_network)
        if not detail:
            continue
        aliases = [str(a) for a in detail.get("aliases") or []]
        cve = next((a for a in aliases if a.startswith("CVE-")), "")
        fixed = _fixed_versions(detail, package["ecosystem"], package["name"])
        items.append(
            {
                "id": vuln_id,
                "cve": cve,
                "aliases": aliases,
                "summary": str(detail.get("summary") or "").strip(),
                "details": str(detail.get("details") or "").strip(),
                "severity": _severity(detail),
                "fixed": fixed,
                "package": package["name"],
                "version": package["version"],
                "ecosystem": package["ecosystem"],
                "manifest": package.get("manifest") or "",
                "published": detail.get("published"),
                "modified": detail.get("modified"),
                "references": [r.get("url") for r in detail.get("references") or [] if r.get("url")][:5],
                "source": "osv",
            }
        )

    items.sort(key=lambda item: (item["severity"] == "Critical", item["severity"] == "High"), reverse=True)
    return {
        "items": items,
        "status": "ok" if not error else "partial",
        "error": error,
        "queried": len(package_list),
        "hits": len(hits),
        "fetchedAt": iso(),
    }
