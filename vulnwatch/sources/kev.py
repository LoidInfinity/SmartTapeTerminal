"""CISA Known Exploited Vulnerabilities catalog collector."""

from __future__ import annotations

from typing import Any

from ..config import CACHE_DIR
from ..util import atomically_write_json, http_get_json, iso, read_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_PATH = CACHE_DIR / "kev.json"


def _load_cache() -> list[dict[str, Any]]:
    raw = read_json(CACHE_PATH, default={}) or {}
    items = raw.get("items")
    return items if isinstance(items, list) else []


def fetch(allow_network: bool = True) -> dict[str, Any]:
    if not allow_network:
        return {"items": _load_cache(), "status": "cache", "error": None, "catalogVersion": None}

    try:
        data = http_get_json(KEV_URL, timeout=60)
    except Exception as exc:
        cached = _load_cache()
        return {
            "items": cached,
            "status": "cache" if cached else "error",
            "error": str(exc),
            "catalogVersion": None,
        }

    items: list[dict[str, Any]] = []
    for raw in data.get("vulnerabilities") or []:
        cve = str(raw.get("cveID") or "").strip()
        if not cve:
            continue
        items.append(
            {
                "id": cve,
                "vendor": str(raw.get("vendorProject") or "").strip(),
                "product": str(raw.get("product") or "").strip(),
                "name": str(raw.get("vulnerabilityName") or "").strip(),
                "dateAdded": str(raw.get("dateAdded") or "").strip(),
                "description": str(raw.get("shortDescription") or "").strip(),
                "requiredAction": str(raw.get("requiredAction") or "").strip(),
                "dueDate": str(raw.get("dueDate") or "").strip(),
                "ransomware": str(raw.get("knownRansomwareCampaignUse") or "").strip(),
                "source": "kev",
            }
        )
    items.sort(key=lambda item: item.get("dateAdded") or "", reverse=True)
    payload = {
        "fetchedAt": iso(),
        "catalogVersion": data.get("catalogVersion"),
        "dateReleased": data.get("dateReleased"),
        "count": data.get("count"),
        "items": items,
    }
    atomically_write_json(CACHE_PATH, payload)
    return {
        "items": items,
        "status": "ok",
        "error": None,
        "catalogVersion": payload["catalogVersion"],
        "fetchedAt": payload["fetchedAt"],
    }
