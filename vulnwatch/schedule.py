"""Install and inspect the Windows Scheduled Task for daily scans."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

from .config import ROOT

TASK_SCRIPT = ROOT / "scripts" / "run-scan.cmd"
LOG_PATH = ROOT / "runs" / "scheduler.log"
TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


def _python() -> Path:
    venv = ROOT / ".venv" / "Scripts" / "python.exe"
    if venv.exists():
        return venv
    return Path(sys.executable)


def write_wrapper() -> Path:
    TASK_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    python = _python()
    content = (
        "@echo off\r\n"
        "setlocal\r\n"
        f'cd /d "{ROOT}"\r\n'
        f'"{python}" -m vulnwatch run --quiet >> "{LOG_PATH}" 2>&1\r\n'
    )
    TASK_SCRIPT.write_text(content, encoding="utf-8", newline="")
    return TASK_SCRIPT


def _tune_task(name: str) -> tuple[bool, str]:
    powershell = shutil.which("powershell") or shutil.which("pwsh")
    if not powershell:
        return False, "PowerShell not found; task uses default power settings"
    script = (
        f"$n = '{name}'; "
        "$t = Get-ScheduledTask -TaskName $n -ErrorAction Stop; "
        "$t.Settings.StartWhenAvailable = $true; "
        "$t.Settings.DisallowStartIfOnBatteries = $false; "
        "$t.Settings.StopIfGoingOnBatteries = $false; "
        "$t.Settings.ExecutionTimeLimit = 'PT1H'; "
        "Set-ScheduledTask -TaskName $n -Settings $t.Settings | Out-Null"
    )
    completed = subprocess.run(
        [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    output = ((completed.stdout or "") + (completed.stderr or "")).strip()
    return completed.returncode == 0, output


def install(time: str = "09:00", name: str = "VulnWatch AI Scan") -> dict[str, object]:
    if not TIME_RE.match(time):
        raise ValueError("time must be HH:MM (24h)")
    wrapper = write_wrapper()
    command = f'"{wrapper}"'
    completed = subprocess.run(
        [
            "schtasks",
            "/Create",
            "/TN",
            name,
            "/TR",
            command,
            "/SC",
            "DAILY",
            "/ST",
            time,
            "/F",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    output = ((completed.stdout or "") + (completed.stderr or "")).strip()
    if completed.returncode != 0:
        raise RuntimeError(f"schtasks failed ({completed.returncode}): {output}")
    tuned, tune_output = _tune_task(name)
    if tune_output:
        output = output + "\n" + tune_output
    return {
        "ok": True,
        "name": name,
        "time": time,
        "wrapper": str(wrapper),
        "output": output,
        "tuned": tuned,
    }


def remove(name: str = "VulnWatch AI Scan") -> dict[str, object]:
    completed = subprocess.run(
        ["schtasks", "/Delete", "/TN", name, "/F"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    output = ((completed.stdout or "") + (completed.stderr or "")).strip()
    if completed.returncode != 0:
        raise RuntimeError(f"schtasks failed ({completed.returncode}): {output}")
    return {"ok": True, "name": name, "output": output}


def status(name: str = "VulnWatch AI Scan") -> dict[str, object]:
    completed = subprocess.run(
        ["schtasks", "/Query", "/TN", name, "/FO", "LIST", "/V"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    output = ((completed.stdout or "") + (completed.stderr or "")).strip()
    return {
        "ok": completed.returncode == 0,
        "name": name,
        "output": output,
        "installed": completed.returncode == 0,
    }
