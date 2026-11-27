"""NVD CVE API 2.0 collector."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from ..config import CACHE_DIR
from ..util import (
    atomically_write_json,
    first_cvss31,
    http_get_json,
    iso,
    read_json,
    run_days_window,
    strip_html,
    urlencode,
)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_PATH = CACHE_DIR / "nvd.json"


def _cpe_list(configurations: list[dict[str, Any]] | None) -> list[str]:
    result: list[str] = []

    def walk(node: dict[str, Any]) -> None:
        for match in node.get("cpeMatch") or []:
            criteria = match.get("criteria")
            if criteria and criteria not in result:
                result.append(criteria)
        for child in node.get("children") or []:
            if isinstance(child, dict):
                walk(child)

    for config in configurations or []:
        for node in config.get("nodes") or []:
            if isinstance(node, dict):
                walk(node)
        for node in config.get("children") or []:
            if isinstance(node, dict):
                walk(node)
    return result[:30]


def _parse(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    parsed: list[dict[str, Any]] = []
    for wrapper in items:
        cve = wrapper.get("cve") or {}
        cve_id = cve.get("id")
        if not cve_id or str(cve.get("vulnStatus", "")).lower() == "rejected":
            continue
        descriptions = cve.get("descriptions") or []
        text = next((d.get("value") for d in descriptions if d.get("lang") == "en"), None)
        if not text and descriptions:
            text = descriptions[0].get("value")
        score, severity = first_cvss31(cve.get("metrics") or {})
        cpes = _cpe_list(cve.get("configurations") or [])
        references = []
        for ref in cve.get("references") or []:
            url = ref.get("url")
            if url and url not in references:
                references.append(url)
        clean = strip_html(text)
        first_sentence = re.split(r"(?<=[.!?])\s+", clean)[0] if clean else cve_id
        parsed.append(
            {
                "id": cve_id,
                "published": cve.get("published"),
                "lastModified": cve.get("lastModified"),
                "title": first_sentence[:180],
                "summary": clean,
                "cvss": score,
                "severity": (severity or "Unknown").title(),
                "cpes": cpes,
                "references": references[:6],
                "source": "nvd",
            }
        )
    return parsed


def _load_cache() -> list[dict[str, Any]]:
    raw = read_json(CACHE_PATH, default={}) or {}
    items = raw.get("items")
    return items if isinstance(items, list) else []


def fetch(days: int, api_key: str | None = None, allow_network: bool = True) -> dict[str, Any]:
    if not allow_network:
        cached = _load_cache()
        return {"items": cached, "status": "cache", "error": None, "fetchedAt": None}

    start, end = run_days_window(days)
    base_params = {
        "pubStartDate": start,
        "pubEndDate": end,
        "resultsPerPage": 2000,
    }
    headers = {"apiKey": api_key} if api_key else None
    delay = 0.8 if api_key else 6.2
    all_items: list[dict[str, Any]] = []
    total = None
    start_index = 0
    error: str | None = None
    try:
        while True:
            params = dict(base_params, startIndex=start_index)
            data = http_get_json(f"{NVD_URL}?{urlencode(params)}", headers=headers, timeout=90)
            if total is None:
                total = int(data.get("totalResults") or 0)
            vulnerabilities = data.get("vulnerabilities") or []
            all_items.extend(_parse(vulnerabilities))
            start_index += len(vulnerabilities)
            if not vulnerabilities or start_index >= total:
                break
            time.sleep(delay)
    except Exception as exc:  # network, rate-limit, API change
        error = str(exc)
        if not all_items:
            cached = _load_cache()
            if cached:
                return {
                    "items": cached,
                    "status": "cache",
                    "error": error,
                    "fetchedAt": iso(),
                    "window": {"start": start, "end": end},
                }
            return {"items": [], "status": "error", "error": error, "fetchedAt": iso()}

    # De-duplicate by CVE id in case an update touched two pages.
    unique: dict[str, dict[str, Any]] = {}
    for item in all_items:
        unique[item["id"]] = item
    items = list(unique.values())
    items.sort(key=lambda item: (item.get("cvss") or 0, item.get("published") or ""), reverse=True)
    payload = {
        "fetchedAt": iso(),
        "window": {"start": start, "end": end, "days": days},
        "total": total,
        "items": items,
    }
    atomically_write_json(CACHE_PATH, payload)
    return {
        "items": items,
        "status": "ok",
        "error": error,
        "fetchedAt": payload["fetchedAt"],
        "window": payload["window"],
        "total": total,
    }
