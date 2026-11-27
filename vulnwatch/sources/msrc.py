"""Microsoft Security Update Guide (MSRC CVRF) collector."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from ..config import CACHE_DIR
from ..util import atomically_write_json, http_get_json, iso, read_json, severity_rank

UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
CVRF_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{release}"
CACHE_PREFIX = "msrc-"

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_KB_RE = re.compile(r"\bKB(\d{6,7})\b", re.IGNORECASE)
_NUM_RE = re.compile(r"^\d{6,7}$")


def _release_sort_key(release_id: str) -> tuple[int, int, int]:
    match = re.match(r"(\d{4})-([A-Za-z]{3})(?:-([A-Za-z0-9]+))?$", release_id or "")
    if not match:
        return (0, 0, 0)
    year = int(match.group(1))
    month = _MONTHS.get(match.group(2).lower(), 0)
    suffix = match.group(3) or ""
    suffix_num = 0
    if suffix.isdigit():
        suffix_num = int(suffix)
    elif suffix:
        suffix_num = 1
    return (year, month, suffix_num)


def _latest_security_release(updates: list[dict[str, Any]]) -> str | None:
    candidates: list[str] = []
    for update in updates:
        title = (update.get("DocumentTitle") or "")
        if isinstance(title, dict):
            title = title.get("Value") or ""
        release_id = update.get("ID") or update.get("Alias") or ""
        if "security update" in str(title).lower() and _release_sort_key(release_id)[0] >= 2010:
            candidates.append(str(release_id))
    if not candidates:
        return None
    return max(candidates, key=_release_sort_key)


def _product_map(tree: dict[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for node in tree.get("FullProductName") or []:
        if isinstance(node, dict):
            pid = node.get("ProductID")
            value = node.get("Value")
            if pid and value:
                result[str(pid)] = str(value)
    # Some CVRF revisions nest products under Branch nodes.
    def walk_branch(branch: dict[str, Any]) -> None:
        for node in branch.get("FullProductName") or []:
            if isinstance(node, dict):
                pid = node.get("ProductID")
                value = node.get("Value")
                if pid and value:
                    result[str(pid)] = str(value)
        for child in branch.get("Branch") or []:
            if isinstance(child, dict):
                walk_branch(child)

    for branch in tree.get("Branch") or []:
        if isinstance(branch, dict):
            walk_branch(branch)
    return result


def _kb_from_remediation(remediation: dict[str, Any]) -> str | None:
    description = remediation.get("Description") or {}
    text = description.get("Value") if isinstance(description, dict) else str(description)
    text = str(text or "").strip()
    url = str(remediation.get("URL") or "")
    subtype = str(remediation.get("SubType") or "")
    if _NUM_RE.match(text):
        return f"KB{text}"
    match = _KB_RE.search(text) or _KB_RE.search(url) or _KB_RE.search(subtype)
    return f"KB{match.group(1)}" if match else None


def _severity_for(vuln: dict[str, Any]) -> str:
    best = "Unknown"
    for threat in vuln.get("Threats") or []:
        description = threat.get("Description") or {}
        value = description.get("Value") if isinstance(description, dict) else description
        value = str(value or "").strip().title()
        if value in {"Critical", "Important", "Moderate", "Low"}:
            if severity_rank(value) > severity_rank(best):
                best = value
    return best


def _cvss_for(vuln: dict[str, Any]) -> float | None:
    scores: list[float] = []
    for score_set in vuln.get("CVSSScoreSets") or []:
        value = score_set.get("BaseScore")
        try:
            scores.append(float(value))
        except (TypeError, ValueError):
            continue
    return max(scores) if scores else None


def _load_cache(release: str) -> dict[str, Any] | None:
    return read_json(CACHE_DIR / f"{CACHE_PREFIX}{release}.json", default=None)


def fetch(allow_network: bool = True) -> dict[str, Any]:
    updates: list[dict[str, Any]] = []
    error: str | None = None
    if allow_network:
        try:
            data = http_get_json(UPDATES_URL, timeout=60)
            updates = data.get("value") or []
        except Exception as exc:
            error = str(exc)

    release = _latest_security_release(updates) if updates else None
    if not release:
        # Fall back to the newest cached MSRC release.
        cached_files = sorted(CACHE_DIR.glob(f"{CACHE_PREFIX}*.json"))
        if cached_files:
            cached = read_json(cached_files[-1], default=None) or {}
            return {
                "items": cached.get("items") or [],
                "kbToCves": cached.get("kbToCves") or {},
                "kbProducts": cached.get("kbProducts") or {},
                "release": cached.get("release"),
                "status": "cache",
                "error": error,
                "fetchedAt": cached.get("fetchedAt"),
            }
        return {"items": [], "kbToCves": {}, "release": None, "status": "error", "error": error or "No MSRC release found"}

    if allow_network:
        try:
            headers = {"Accept": "application/json"}
            document = http_get_json(CVRF_URL.format(release=release), headers=headers, timeout=120)
        except Exception as exc:
            cached = _load_cache(release)
            if cached:
                return {
                    "items": cached.get("items") or [],
                    "kbToCves": cached.get("kbToCves") or {},
                    "kbProducts": cached.get("kbProducts") or {},
                    "release": release,
                    "status": "cache",
                    "error": str(exc),
                    "fetchedAt": cached.get("fetchedAt"),
                }
            return {"items": [], "kbToCves": {}, "release": release, "status": "error", "error": str(exc)}
    else:
        cached = _load_cache(release)
        if cached:
            return {
                "items": cached.get("items") or [],
                "kbToCves": cached.get("kbToCves") or {},
                "kbProducts": cached.get("kbProducts") or {},
                "release": release,
                "status": "cache",
                "error": None,
                "fetchedAt": cached.get("fetchedAt"),
            }
        return {"items": [], "kbToCves": {}, "release": release, "status": "missing", "error": "offline and no cache"}

    products = _product_map(document.get("ProductTree") or {})
    items: list[dict[str, Any]] = []
    kb_to_cves: dict[str, list[str]] = defaultdict(list)
    kb_products: dict[str, set[str]] = defaultdict(set)
    for vuln in document.get("Vulnerability") or []:
        cve_id = str(vuln.get("CVE") or "").strip()
        if not cve_id:
            continue
        product_ids: list[str] = []
        for status in vuln.get("ProductStatuses") or []:
            for pid in status.get("ProductID") or []:
                product_ids.append(str(pid))
        product_names = [products[pid] for pid in product_ids if pid in products]
        windows_products = [name for name in product_names if "windows" in name.lower()]
        if not windows_products:
            continue
        kbs: list[str] = []
        fixed_builds: list[str] = []
        for remediation in vuln.get("Remediations") or []:
            kb = _kb_from_remediation(remediation)
            if kb and kb not in kbs:
                kbs.append(kb)
            if kb:
                for pid in remediation.get("ProductID") or []:
                    pname = products.get(str(pid))
                    if pname:
                        kb_products[kb].add(pname)
            fixed_build = str(remediation.get("FixedBuild") or "").strip()
            if fixed_build and fixed_build not in fixed_builds:
                fixed_builds.append(fixed_build)
        for kb in kbs:
            if cve_id not in kb_to_cves[kb]:
                kb_to_cves[kb].append(cve_id)
        title = vuln.get("Title") or {}
        title_text = title.get("Value") if isinstance(title, dict) else str(title)
        items.append(
            {
                "id": cve_id,
                "title": str(title_text or "").strip(),
                "kbs": kbs,
                "fixedBuilds": fixed_builds,
                "products": windows_products[:8],
                "severity": _severity_for(vuln),
                "cvss": _cvss_for(vuln),
                "release": release,
                "source": "msrc",
            }
        )

    items.sort(key=lambda item: (severity_rank(item["severity"]), item.get("cvss") or 0), reverse=True)
    payload = {
        "fetchedAt": iso(),
        "release": release,
        "items": items,
        "kbToCves": dict(kb_to_cves),
        "kbProducts": {kb: sorted(names) for kb, names in kb_products.items()},
    }
    atomically_write_json(CACHE_DIR / f"{CACHE_PREFIX}{release}.json", payload)
    return {
        "items": items,
        "kbToCves": payload["kbToCves"],
        "kbProducts": payload["kbProducts"],
        "release": release,
        "status": "ok",
        "error": error,
        "fetchedAt": payload["fetchedAt"],
    }
