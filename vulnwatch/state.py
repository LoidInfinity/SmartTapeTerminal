"""Persistent seen-state so each run highlights only what changed."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

from .util import atomically_write_json, iso, parse_datetime, read_json, utcnow

STATE_VERSION = 1


class State:
    def __init__(self, path: Path):
        self.path = path
        raw = read_json(path, default={}) or {}
        self.first_run = not bool(raw)
        self.data: dict[str, Any] = {
            "version": STATE_VERSION,
            "created_at": raw.get("created_at") or iso(),
            "updated_at": iso(),
            "seen": raw.get("seen") if isinstance(raw.get("seen"), dict) else {},
        }
        # seen is a flat map: "<kind>:<key>" -> {"version": "...", "at": "..."}
        self.seen: dict[str, dict[str, str]] = self.data["seen"]

    def was_seen(self, kind: str, key: str, version: str | None = None) -> bool:
        record = self.seen.get(f"{kind}:{key}")
        if not record:
            return False
        if version is None:
            return True
        return record.get("version") == str(version)

    def mark(self, kind: str, key: str, version: str | None = None) -> None:
        self.seen[f"{kind}:{key}"] = {"version": str(version or ""), "at": iso()}

    def mark_many(self, kind: str, keys: list[str], version: str | None = None) -> None:
        stamp = iso()
        for key in keys:
            self.seen[f"{kind}:{key}"] = {"version": str(version or ""), "at": stamp}

    def prune(self, days: int = 180) -> None:
        cutoff = utcnow() - timedelta(days=days)
        stale = []
        for key, record in self.seen.items():
            stamp = parse_datetime(record.get("at"))
            if stamp and stamp < cutoff:
                stale.append(key)
        for key in stale:
            self.seen.pop(key, None)

    def save(self) -> None:
        self.data["updated_at"] = iso()
        self.data["seen"] = self.seen
        atomically_write_json(self.path, self.data)
