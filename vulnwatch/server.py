"""Local-only dashboard server with a one-click scan endpoint."""

from __future__ import annotations

import json
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import scan
from .config import LATEST_DIR, load_config
from .report import render
from .util import atomically_write_json, iso, read_json

_STATUS_PATH = LATEST_DIR / "status.json"
_SCAN_THREAD: threading.Thread | None = None


def _status() -> dict[str, Any]:
    status = read_json(_STATUS_PATH, default={}) or {}
    status["running"] = bool(scan.is_running() or status.get("running"))
    return status


def _start_scan() -> tuple[bool, str]:
    global _SCAN_THREAD
    if scan.is_running():
        return False, "scan already running"
    atomically_write_json(
        _STATUS_PATH,
        {"running": True, "startedAt": iso(), "lastRun": (_status().get("lastRun"))},
    )

    def worker() -> None:
        try:
            scan.run(config=load_config(), quiet=True)
        except Exception as exc:
            atomically_write_json(
                _STATUS_PATH,
                {
                    "running": False,
                    "error": str(exc),
                    "finishedAt": iso(),
                    "lastRun": (_status().get("lastRun")),
                },
            )

    _SCAN_THREAD = threading.Thread(target=worker, name="vulnwatch-scan", daemon=True)
    _SCAN_THREAD.start()
    return True, "started"


class Handler(BaseHTTPRequestHandler):
    server_version = "VulnWatch/0.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _json(self, status: int, payload: Any) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html", "/dashboard.html"):
            data = read_json(LATEST_DIR / "data.json", default=None)
            if not data:
                self._send(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    "<h1>VulnWatch</h1><p>还没有扫描结果。运行 <code>python -m vulnwatch run</code>，或点击刷新。</p>".encode("utf-8"),
                    "text/html; charset=utf-8",
                )
                return
            try:
                page = render.render_dashboard(data, served=True)
            except Exception as exc:
                self._send(500, f"Render error: {exc}".encode("utf-8"), "text/plain; charset=utf-8")
                return
            self._send(HTTPStatus.OK, page.encode("utf-8"), "text/html; charset=utf-8")
            return
        if path == "/api/status":
            self._json(HTTPStatus.OK, _status())
            return
        if path == "/api/data":
            data = read_json(LATEST_DIR / "data.json", default=None)
            if data is None:
                self._json(HTTPStatus.NOT_FOUND, {"error": "no scan yet"})
            else:
                self._json(HTTPStatus.OK, data)
            return
        if path == "/healthz":
            self._json(HTTPStatus.OK, {"ok": True})
            return
        if path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path != "/api/scan":
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        started, message = _start_scan()
        if not started:
            self._json(HTTPStatus.CONFLICT, {"started": False, "message": message})
            return
        self._json(HTTPStatus.ACCEPTED, {"started": True, "message": message})


def serve(port: int = 8765, open_browser: bool = True) -> None:
    scan.ensure_latest()
    address = ("127.0.0.1", int(port))
    httpd = ThreadingHTTPServer(address, Handler)
    httpd.daemon_threads = True
    url = f"http://127.0.0.1:{port}/"
    print(f"[VulnWatch] dashboard: {url}")
    print("[VulnWatch] local-only; press Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[VulnWatch] stopped")
    finally:
        httpd.server_close()
