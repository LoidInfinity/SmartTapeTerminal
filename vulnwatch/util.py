"""Small, dependency-free helpers used across VulnWatch."""

from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

USER_AGENT = "VulnWatch/0.1 (+local AI workbench; contact: local user)"
_SSL_CONTEXT = ssl.create_default_context()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or utcnow()).isoformat(timespec="seconds")


def local_iso(dt: datetime | None = None) -> str:
    return (dt or utcnow()).astimezone().isoformat(timespec="seconds")


def parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
            try:
                parsed = datetime.strptime(value[:19], fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def atomically_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    tmp.replace(path)


def atomically_write_json(path: Path, data: Any) -> None:
    atomically_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def read_json_lenient(path: Path, default: Any = None) -> Any:
    """Read JSON that may have a UTF-8 BOM (PowerShell output)."""
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return default


def _request(url: str, data: bytes | None = None, headers: dict[str, str] | None = None,
             timeout: int = 30) -> bytes:
    request_headers = {"User-Agent": USER_AGENT, "Accept": "application/json, */*"}
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, data=data, headers=request_headers)
    with urllib.request.urlopen(request, timeout=timeout, context=_SSL_CONTEXT) as response:
        return response.read()


def http_get_json(url: str, headers: dict[str, str] | None = None, timeout: int = 40,
                  retries: int = 3, backoff: float = 2.0) -> Any:
    last_error: Exception | None = None
    for attempt in range(retries + 1):
        try:
            return json.loads(_request(url, headers=headers, timeout=timeout).decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            last_error = exc
            if attempt >= retries:
                break
            time.sleep(backoff * (attempt + 1))
    raise RuntimeError(f"GET {url} failed: {last_error}") from last_error


def http_post_json(url: str, payload: Any, headers: dict[str, str] | None = None,
                   timeout: int = 60, retries: int = 2) -> Any:
    body = json.dumps(payload).encode("utf-8")
    request_headers = {"Content-Type": "application/json"}
    if headers:
        request_headers.update(headers)
    last_error: Exception | None = None
    for attempt in range(retries + 1):
        try:
            return json.loads(_request(url, data=body, headers=request_headers, timeout=timeout).decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            last_error = exc
            if attempt >= retries:
                break
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"POST {url} failed: {last_error}") from last_error


def urlencode(params: dict[str, Any]) -> str:
    return urllib.parse.urlencode(params, quote_via=urllib.parse.quote)


def strip_html(text: str | None) -> str:
    if not text:
        return ""
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def clip(text: str, limit: int = 400) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def severity_from_cvss(score: float | int | None) -> str:
    if score is None:
        return "Unknown"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


_SEVERITY_ORDER = {
    "Critical": 5,
    "High": 4,
    "Important": 4,
    "Medium": 3,
    "Moderate": 3,
    "Low": 2,
    "Unknown": 1,
    "None": 0,
}


def severity_rank(severity: str | None) -> int:
    return _SEVERITY_ORDER.get((severity or "Unknown").title(), 1)


ACTION_ORDER = {
    "act_now": 0,
    "patch_soon": 1,
    "verify": 2,
    "watch": 3,
    "no_action": 4,
}


def action_rank(action: str | None) -> int:
    return ACTION_ORDER.get(action or "watch", 3)


def first_cvss31(metrics: dict[str, Any] | None) -> tuple[float | None, str | None]:
    """Return (base score, severity) from an NVD metrics object."""
    if not metrics:
        return None, None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = entries[0]
        data = entry.get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or entry.get("baseSeverity")
        if score is not None:
            try:
                numeric = float(score)
            except (TypeError, ValueError):
                numeric = None
            return numeric, (severity or severity_from_cvss(numeric)).title()
    return None, None


def keyword_hits(text: str, keywords: Iterable[str], limit: int = 8) -> list[str]:
    haystack = (text or "").lower()
    hits: list[str] = []
    for keyword in keywords:
        needle = (keyword or "").strip().lower()
        if len(needle) < 3:
            continue
        # Word boundaries avoid "edge" matching "knowledge" and "code"
        # matching "decode" when short product words are used.
        pattern = re.compile(r"(?<![a-z0-9])" + re.escape(needle) + r"(?![a-z0-9])")
        if pattern.search(haystack) and needle not in hits:
            hits.append(needle)
            if len(hits) >= limit:
                break
    return hits


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-")[:80] or "run"


def format_bytes(num: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024:
            return f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} TB"


def run_days_window(days: int) -> tuple[str, str]:
    """NVD-compatible UTC timestamps for the last `days` days."""
    end = utcnow()
    start = end - timedelta(days=max(1, days))
    return (
        start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        end.strftime("%Y-%m-%dT%H:%M:%S.999"),
    )
