"""Markdown, triage-packet, and static HTML dashboard rendering."""

from __future__ import annotations

import html
import json
from typing import Any

ACTION_LABEL = {
    "act_now": "现在就处理",
    "patch_soon": "本周打补丁",
    "verify": "需要复核",
    "watch": "仅观察",
    "no_action": "无需动作",
}

ACTION_SHORT = {
    "act_now": "ACT NOW",
    "patch_soon": "PATCH SOON",
    "verify": "VERIFY",
    "watch": "WATCH",
    "no_action": "NO ACTION",
}

RISK_LABEL = {
    "critical": "存在立即行动项",
    "elevated": "有补丁待安装",
    "review": "有待复核情报",
    "calm": "当前无需动作",
}


def _e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _cvss(value: Any) -> str:
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return "—"


def _action_label(action: str) -> str:
    return ACTION_LABEL.get(action, action)


def _finding_icon(action: str) -> str:
    return {
        "act_now": "!",
        "patch_soon": "↑",
        "verify": "?",
        "watch": "·",
        "no_action": "✓",
    }.get(action, "·")


def _safe_findings(data: dict[str, Any], actions: tuple[str, ...] | None = None,
                   limit: int | None = None) -> list[dict[str, Any]]:
    findings = data.get("findings") or []
    if actions:
        findings = [f for f in findings if f.get("action") in actions]
    return findings[:limit] if limit else findings


def _finding_lines(f: dict[str, Any]) -> list[str]:
    lines = [
        f"### [{_action_label(f.get('action', 'watch'))}] {f.get('id', '')} — {f.get('title', '')}".strip(),
        "",
        f"- 严重性：{f.get('severity', 'Unknown')} / CVSS {_cvss(f.get('cvss'))}"
        + (" / **CISA KEV**" if f.get("kev") else ""),
        f"- 来源：{', '.join(f.get('sources') or []) or '—'}",
        f"- 置信度：{f.get('confidence', 'low')}",
    ]
    if f.get("kbs"):
        lines.append(f"- 缺失 KB：{', '.join(f['kbs'])}")
    if f.get("package"):
        lines.append(f"- 依赖：{f['package']} {f.get('installedVersion', '')}")
    if f.get("evidence"):
        lines.append("- 本机证据：")
        lines.extend(f"  - {item}" for item in f["evidence"])
    summary = f.get("summary") or ""
    title = f.get("title") or ""
    if summary and not summary.lower().startswith(title.lower()[:40]):
        lines.extend(["", summary])
    if f.get("reason"):
        lines.extend(["", f"**判断依据**：{f['reason']}"])
    if f.get("remediation"):
        lines.extend(["", f"**建议动作**：{f['remediation']}"])
    if f.get("url"):
        lines.extend(["", f"[参考链接]({f['url']})"])
    lines.append("")
    return lines


def render_markdown(data: dict[str, Any]) -> str:
    windows = data.get("windows") or {}
    counts = data.get("counts") or {}
    stats = data.get("stats") or {}
    feeds = data.get("feeds") or {}
    risk = data.get("risk", "calm")
    os_status = data.get("osStatus", "unknown")

    lines = [
        f"# VulnWatch 报告 — {data.get('runId', '')}",
        "",
        f"生成时间：{data.get('generatedAtLocal', '')}  ",
        f"主机：{windows.get('name') or 'Windows'} {windows.get('version') or ''} build {windows.get('build') or ''}  ",
        f"风险：**{RISK_LABEL.get(risk, risk)}**  ",
        f"Windows Update：{os_status}（缺失更新 {counts.get('missingUpdates', 0)} 个）",
        "",
        "## 结论",
        "",
        f"- 现在就处理：**{counts.get('act_now', 0)}**",
        f"- 本周打补丁：**{counts.get('patch_soon', 0)}**",
        f"- 需要复核：**{counts.get('verify', 0)}**",
        f"- 仅观察：**{counts.get('watch', 0)}**",
        f"- 无需动作：**{counts.get('no_action', 0)}**",
        "",
    ]

    if counts.get("act_now", 0) == 0 and counts.get("patch_soon", 0) == 0:
        lines += [
            "> 本机当前没有 Windows Update 明确要求安装的缺失补丁；下面的“待复核”项是新情报匹配结果，需要确认版本/产品后再决定。",
            "",
        ]

    lines += ["## Windows 补丁状态", ""]
    missing = windows.get("missingUpdates") or []
    if missing:
        lines += ["| 更新 | KB | 严重性 | 状态 |", "|---|---|---|---|"]
        for update in missing:
            lines.append(
                f"| {update.get('title', '')} | {', '.join(update.get('kbs') or []) or '—'} | "
                f"{update.get('severity', 'Unknown')} | 缺失 |"
            )
        lines.append("")
    else:
        lines += [
            f"Windows Update 未报告缺失更新（已安装 hotfix {windows.get('hotfixCount', 0)} 个）。",
            "",
        ]
    if windows.get("wuaError"):
        lines += [f"> Windows Update 查询错误：{windows['wuaError']}", ""]

    pending = _safe_findings(data, ("act_now", "patch_soon", "verify"))
    if pending:
        lines += ["## 行动队列", ""]
        for finding in pending:
            lines.extend(_finding_lines(finding))

    watch = _safe_findings(data, ("watch",))
    if watch:
        lines += ["## 仅观察", ""]
        for finding in watch[:30]:
            lines.extend(_finding_lines(finding))

    lines += ["## 数据源状态", "", "| 数据源 | 状态 | 条目 | 本次新增 |", "|---|---|---|---|"]
    for name, meta in feeds.items():
        lines.append(
            f"| {name.upper()} | {meta.get('status') or '—'} | {meta.get('count', 0)} | {meta.get('new', 0)} |"
        )
    lines.append("")
    if stats:
        lines += [
            "## 本次统计",
            "",
            f"- NVD 新 CVE：{stats.get('newNvd', 0)}",
            f"- KEV 新增：{stats.get('newKev', 0)}",
            f"- MSRC 新 CVE：{stats.get('newMsrc', 0)}",
            f"- 依赖漏洞：{stats.get('newDeps', 0)}",
            f"- 发现总数：{stats.get('findings', 0)}",
            "",
        ]

    lines += [
        "---",
        "",
        "检测结果不是“已利用”证明；KEV 仅代表已知被利用。执行任何修复命令前请确认影响范围。",
        "",
    ]
    return "\n".join(lines)


def render_triage(data: dict[str, Any]) -> str:
    windows = data.get("windows") or {}
    pending = _safe_findings(data, ("act_now", "patch_soon", "verify"))
    lines = [
        "# VulnWatch AI Triage Packet",
        "",
        "You are the AI reviewer for a local vulnerability workbench. Use the facts below to decide",
        "whether this Windows host needs action. Do not invent version applicability. If the evidence",
        "is insufficient, say what must be checked. Never execute remediation commands without the user's",
        "explicit approval.",
        "",
        "## Host facts",
        "",
        f"- Host: {windows.get('name') or 'Windows'} {windows.get('version') or ''} build {windows.get('build') or ''}",
        f"- Windows Update status: {data.get('osStatus')}",
        f"- Missing updates: {len(windows.get('missingUpdates') or [])}",
        f"- Installed hotfixes: {windows.get('hotfixCount', 0)}",
        f"- Installed apps inventoried: {windows.get('appCount', 0)}",
        "",
        "## Hard facts from Windows Update",
        "",
    ]
    missing = windows.get("missingUpdates") or []
    if missing:
        for update in missing:
            lines.append(
                f"- {update.get('title')} | KB {', '.join(update.get('kbs') or []) or '—'} | "
                f"severity {update.get('severity')} | reboot {update.get('rebootRequired')}"
            )
    else:
        lines.append("- Windows Update reports no missing software updates.")
    if windows.get("wuaError"):
        lines.append(f"- WUA error: {windows['wuaError']}")
    lines += ["", "## Items for review", ""]
    if not pending:
        lines += ["No actionable or review items were produced. Reply with a short 'no action needed' note.", ""]
    for index, finding in enumerate(pending, 1):
        lines += [
            f"### {index}. {finding.get('id')} — {finding.get('title')}",
            "",
            f"- action: {finding.get('action')}",
            f"- severity: {finding.get('severity')} / CVSS {_cvss(finding.get('cvss'))}",
            f"- kev: {bool(finding.get('kev'))}",
            f"- confidence: {finding.get('confidence')}",
            f"- sources: {', '.join(finding.get('sources') or [])}",
        ]
        if finding.get("kbs"):
            lines.append(f"- kbs: {', '.join(finding['kbs'])}")
        if finding.get("package"):
            lines.append(f"- package: {finding['package']} {finding.get('installedVersion', '')}")
        if finding.get("evidence"):
            lines.append("- evidence:")
            lines.extend(f"  - {item}" for item in finding["evidence"])
        if finding.get("summary"):
            lines.extend(["", f"Summary: {finding['summary']}"])
        if finding.get("reason"):
            lines.extend(["", f"Rule reason: {finding['reason']}"])
        if finding.get("remediation"):
            lines.extend(["", f"Suggested remediation: {finding['remediation']}"])
        if finding.get("url"):
            lines.extend(["", f"Reference: {finding['url']}"])
        lines.append("")

    lines += [
        "## Expected output",
        "",
        "1. A one-line verdict: `action needed`, `review needed`, or `no action`.",
        "2. A table with columns: item, verdict, why, exact next step.",
        "3. For any item marked action needed, list the command or UI path, but do not run it.",
        "4. Explicitly separate `Windows Update facts` from `NVD/KEV inference`.",
        "",
    ]
    return "\n".join(lines)


_CSS = """
:root {
  --bg: #070b14; --panel: #0d1424; --panel2: #111b2e; --line: #1c2940;
  --text: #e6edf8; --muted: #8394ad; --dim: #5b6b83;
  --accent: #5eead4; --red: #ff5d73; --amber: #ffb020; --blue: #62a8ff;
  --green: #3ddc97; --purple: #b18cff;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); }
body {
  font-family: "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, sans-serif;
  font-size: 14px; line-height: 1.55;
  background:
    radial-gradient(1200px 600px at 85% -10%, rgba(94,234,212,.10), transparent 60%),
    radial-gradient(900px 500px at 5% 0%, rgba(98,168,255,.09), transparent 55%),
    var(--bg);
  min-height: 100vh;
}
a { color: var(--blue); text-decoration: none; }
a:hover { text-decoration: underline; }
.wrap { max-width: 1380px; margin: 0 auto; padding: 0 28px 48px; }
.topbar {
  position: sticky; top: 0; z-index: 20;
  backdrop-filter: blur(16px); background: rgba(7,11,20,.78);
  border-bottom: 1px solid rgba(28,41,64,.7);
}
.topbar-inner { max-width: 1380px; margin: 0 auto; padding: 14px 28px; display: flex; align-items: center; gap: 16px; }
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: .2px; }
.brand .mark {
  width: 34px; height: 34px; border-radius: 10px; display: grid; place-items: center;
  background: linear-gradient(135deg, rgba(94,234,212,.22), rgba(98,168,255,.18));
  border: 1px solid rgba(94,234,212,.35); color: var(--accent);
}
.brand small { display: block; color: var(--muted); font-weight: 500; font-size: 11px; letter-spacing: .8px; text-transform: uppercase; }
.grow { flex: 1; }
.btn {
  border: 1px solid var(--line); background: var(--panel); color: var(--text);
  padding: 8px 13px; border-radius: 9px; cursor: pointer; font-size: 13px; display: inline-flex;
  align-items: center; gap: 7px; transition: .15s ease;
}
.btn:hover { border-color: #2c405f; background: var(--panel2); }
.btn.primary { background: linear-gradient(135deg, #1f6f66, #1d4f76); border-color: #2b8f83; }
.btn.primary:hover { filter: brightness(1.12); }
.btn:disabled { opacity: .5; cursor: wait; }
.pill {
  display: inline-flex; align-items: center; gap: 6px; padding: 5px 9px; border-radius: 999px;
  border: 1px solid var(--line); background: rgba(13,20,36,.7); color: var(--muted); font-size: 11px;
  font-weight: 600; letter-spacing: .3px; white-space: nowrap;
}
.dot { width: 7px; height: 7px; border-radius: 50%; background: var(--dim); display: inline-block; }
.dot.ok { background: var(--green); box-shadow: 0 0 8px rgba(61,220,151,.55); }
.dot.warn { background: var(--amber); }
.dot.err { background: var(--red); }
.hero { padding: 28px 0 18px; }
.hero h1 { margin: 0; font-size: 30px; line-height: 1.15; letter-spacing: -.5px; }
.hero p { margin: 8px 0 0; color: var(--muted); max-width: 760px; }
.risk {
  margin-top: 18px; padding: 14px 16px; border-radius: 12px; border: 1px solid var(--line);
  display: flex; align-items: center; gap: 12px; background: var(--panel);
}
.risk .bar { width: 4px; height: 38px; border-radius: 4px; background: var(--green); }
.risk.critical .bar { background: var(--red); }
.risk.elevated .bar { background: var(--amber); }
.risk.review .bar { background: var(--blue); }
.risk strong { font-size: 15px; }
.risk span { color: var(--muted); }
.summary { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; margin: 18px 0 4px; }
.stat {
  background: linear-gradient(180deg, rgba(17,27,46,.95), rgba(13,20,36,.95));
  border: 1px solid var(--line); border-radius: 14px; padding: 15px 16px; position: relative; overflow: hidden;
}
.stat::after { content: ""; position: absolute; inset: 0 auto 0 0; width: 3px; background: var(--line); }
.stat.red::after { background: var(--red); } .stat.amber::after { background: var(--amber); }
.stat.blue::after { background: var(--blue); } .stat.green::after { background: var(--green); }
.stat .n { font-size: 28px; font-weight: 700; letter-spacing: -1px; }
.stat .l { color: var(--muted); font-size: 12px; margin-top: 2px; }
.grid { display: grid; grid-template-columns: minmax(0, 1.55fr) minmax(320px, .75fr); gap: 16px; margin-top: 16px; align-items: start; }
.panel { background: rgba(13,20,36,.92); border: 1px solid var(--line); border-radius: 16px; overflow: hidden; }
.panel-head { padding: 16px 18px; border-bottom: 1px solid var(--line); display: flex; align-items: center; gap: 10px; }
.panel-head h2 { margin: 0; font-size: 15px; letter-spacing: .2px; }
.panel-head .sub { color: var(--muted); font-size: 12px; }
.panel-body { padding: 16px 18px; }
.filters { display: flex; gap: 6px; flex-wrap: wrap; padding: 12px 18px; border-bottom: 1px solid var(--line); background: rgba(9,14,25,.45); }
.filter {
  border: 1px solid var(--line); background: transparent; color: var(--muted); border-radius: 999px;
  padding: 5px 10px; font-size: 12px; cursor: pointer;
}
.filter.active { color: var(--text); border-color: #355075; background: #142238; }
.finding { border: 1px solid var(--line); border-left: 4px solid var(--line); border-radius: 12px; padding: 14px 15px; margin: 0 0 12px; background: rgba(17,27,46,.55); }
.finding.act_now { border-left-color: var(--red); }
.finding.patch_soon { border-left-color: var(--amber); }
.finding.verify { border-left-color: var(--blue); }
.finding.watch { border-left-color: var(--purple); }
.finding.no_action { border-left-color: var(--green); }
.finding-top { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.finding h3 { margin: 8px 0 4px; font-size: 14px; font-weight: 650; }
.finding .id { color: var(--muted); font-family: ui-monospace, "Cascadia Code", Consolas, monospace; font-size: 12px; }
.badge { font-size: 10px; font-weight: 800; letter-spacing: .6px; padding: 4px 7px; border-radius: 6px; border: 1px solid transparent; text-transform: uppercase; }
.badge.act_now { background: rgba(255,93,115,.14); color: #ff9aa8; border-color: rgba(255,93,115,.35); }
.badge.patch_soon { background: rgba(255,176,32,.13); color: #ffd27a; border-color: rgba(255,176,32,.35); }
.badge.verify { background: rgba(98,168,255,.13); color: #9cc8ff; border-color: rgba(98,168,255,.32); }
.badge.watch { background: rgba(177,140,255,.13); color: #d0b8ff; border-color: rgba(177,140,255,.32); }
.badge.no_action { background: rgba(61,220,151,.12); color: #8ff0c5; border-color: rgba(61,220,151,.3); }
.badge.sev { background: rgba(255,255,255,.04); color: var(--muted); border-color: var(--line); }
.badge.kev { background: rgba(255,93,115,.18); color: #ff8b9b; border-color: rgba(255,93,115,.4); }
.finding p { margin: 6px 0; color: #c4d2e6; }
.finding ul { margin: 6px 0 0 18px; padding: 0; color: var(--muted); }
.finding li { margin: 2px 0; }
.finding .why { margin-top: 8px; padding: 9px 11px; background: rgba(7,11,20,.5); border: 1px solid var(--line); border-radius: 8px; color: #aebdd3; }
.finding .cmd { margin-top: 8px; padding: 9px 11px; background: #070d18; border: 1px solid #1b2a42; border-radius: 8px; font-family: ui-monospace, "Cascadia Code", Consolas, monospace; font-size: 12px; color: #c9f7ea; overflow-x: auto; }
.chips { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 8px; }
.chip { font-size: 11px; color: var(--muted); border: 1px solid var(--line); border-radius: 999px; padding: 3px 7px; }
.empty { padding: 30px 10px; text-align: center; color: var(--muted); }
.side .panel + .panel { margin-top: 14px; }
.kv { display: flex; justify-content: space-between; gap: 12px; padding: 5px 0; border-bottom: 1px dashed rgba(28,41,64,.7); }
.kv:last-child { border-bottom: 0; }
.kv .k { color: var(--muted); }
.kv .v { text-align: right; }
.progress { height: 7px; background: #0a1220; border-radius: 999px; overflow: hidden; margin-top: 8px; }
.progress > i { display: block; height: 100%; background: linear-gradient(90deg, var(--green), var(--accent)); }
.ai {
  background: linear-gradient(160deg, rgba(94,234,212,.10), rgba(98,168,255,.08));
  border: 1px solid rgba(94,234,212,.25);
}
.ai .panel-head { border-bottom-color: rgba(94,234,212,.18); }
.ai code { color: #bff7ea; background: rgba(7,11,20,.55); padding: 2px 6px; border-radius: 5px; }
.ai .prompt { margin: 10px 0; padding: 10px 12px; border-radius: 9px; background: rgba(7,11,20,.5); border: 1px solid rgba(94,234,212,.18); font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
.feed-row { display: flex; align-items: center; gap: 8px; padding: 7px 0; border-bottom: 1px dashed rgba(28,41,64,.7); font-size: 12px; }
.feed-row:last-child { border-bottom: 0; }
.feed-row .name { min-width: 54px; color: var(--muted); }
.feed-row .meta { margin-left: auto; color: var(--dim); }
.foot { margin-top: 26px; color: var(--dim); font-size: 12px; text-align: center; }
.mono { font-family: ui-monospace, "Cascadia Code", Consolas, monospace; }
@media (max-width: 1080px) {
  .grid { grid-template-columns: 1fr; }
  .summary { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
@media (max-width: 700px) {
  .wrap { padding: 0 14px 36px; }
  .topbar-inner { padding: 12px 14px; }
  .summary { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .hero h1 { font-size: 24px; }
}
"""

_JS = """
const DATA = window.__VULNWATCH__ || {};
const SERVED = document.body.dataset.served === '1';
let currentFilter = 'pending';

function applyFilter(name) {
  currentFilter = name;
  document.querySelectorAll('.filter').forEach(function (btn) {
    btn.classList.toggle('active', btn.dataset.filter === name);
  });
  document.querySelectorAll('.finding').forEach(function (card) {
    const action = card.dataset.action || '';
    let show = true;
    if (name === 'pending') show = ['act_now', 'patch_soon', 'verify'].includes(action);
    else if (name === 'all') show = true;
    else show = action === name;
    card.style.display = show ? '' : 'none';
  });
}

async function runScan() {
  if (!SERVED) return;
  const btn = document.getElementById('scanBtn');
  if (btn) { btn.disabled = true; btn.textContent = '扫描中…'; }
  try {
    const res = await fetch('/api/scan', { method: 'POST' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    await poll(true);
  } catch (err) {
    if (btn) { btn.disabled = false; btn.textContent = '重新扫描'; }
    alert('扫描启动失败：' + err.message);
  }
}

async function poll(force) {
  if (!SERVED) return;
  try {
    const res = await fetch('/api/status', { cache: 'no-store' });
    const status = await res.json();
    const label = document.getElementById('scanState');
    if (label) {
      if (status.running) {
        label.textContent = '扫描进行中…';
      } else if (status.finishedAt) {
        const when = new Date(status.finishedAt).toLocaleString('zh-CN', { hour12: false });
        label.textContent = '上次扫描 ' + when;
      } else {
        label.textContent = status.lastRun ? '上次扫描 ' + status.lastRun : '尚未扫描';
      }
    }
    const btn = document.getElementById('scanBtn');
    if (btn) {
      btn.disabled = !!status.running;
      btn.textContent = status.running ? '扫描中…' : '重新扫描';
    }
    if (force && status.running) {
      const started = Date.now();
      const timer = setInterval(async function () {
        const r = await fetch('/api/status', { cache: 'no-store' });
        const s = await r.json();
        if (!s.running || Date.now() - started > 180000) {
          clearInterval(timer);
          if (!s.running) location.reload();
        }
      }, 1500);
    }
  } catch (err) { /* server may be restarting */ }
}

function copyPrompt() {
  const text = '用 vuln-watch 复核最新扫描结果，按技能要求判断本机是否需要行动。';
  navigator.clipboard.writeText(text).then(function () {
    const el = document.getElementById('copyState');
    if (el) { el.textContent = '已复制'; setTimeout(function () { el.textContent = ''; }, 1500); }
  });
}

document.querySelectorAll('.filter').forEach(function (btn) {
  btn.addEventListener('click', function () { applyFilter(btn.dataset.filter); });
});
document.getElementById('scanBtn')?.addEventListener('click', runScan);
document.getElementById('copyPrompt')?.addEventListener('click', copyPrompt);
applyFilter('pending');
if (SERVED) { poll(false); setInterval(function () { poll(false); }, 8000); }
"""

_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VulnWatch AI Workbench</title>
<style>__CSS__</style>
</head>
<body data-served="__SERVED__">
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <div class="mark">◈</div>
      <div>VulnWatch<small>AI vulnerability workbench</small></div>
    </div>
    <div class="grow"></div>
    <span class="pill"><span class="dot __RISK_DOT__"></span>__RISK_LABEL__</span>
    <span class="pill" id="scanState">__SCAN_STATE__</span>
    <button class="btn primary" id="scanBtn" __SCAN_DISABLED__>__SCAN_LABEL__</button>
  </div>
</header>
<div class="wrap">
  <section class="hero">
    <h1>本机漏洞行动台</h1>
    <p>自动汇总 NVD / CISA KEV / Microsoft MSRC 与本机 Windows Update、已装软件和项目依赖，<br>
    只把需要你确认的条目推到前面。所有数据留在本机；AI 复核通过 DSH 的 <span class="mono">vuln-watch</span> 技能完成。</p>
    <div class="risk __RISK__">
      <div class="bar"></div>
      <div><strong>__RISK_LABEL__</strong><br><span>__RISK_DETAIL__</span></div>
    </div>
  </section>

  <section class="summary">
    <div class="stat red"><div class="n">__ACT_NOW__</div><div class="l">现在就处理</div></div>
    <div class="stat amber"><div class="n">__PATCH_SOON__</div><div class="l">本周打补丁</div></div>
    <div class="stat blue"><div class="n">__VERIFY__</div><div class="l">需要复核</div></div>
    <div class="stat"><div class="n">__WATCH__</div><div class="l">仅观察</div></div>
    <div class="stat green"><div class="n">__OS_SCORE__</div><div class="l">Windows Update 缺失</div></div>
  </section>

  <div class="grid">
    <section class="panel">
      <div class="panel-head">
        <h2>行动队列</h2>
        <span class="sub">__PENDING__ 项待处理 / 复核</span>
      </div>
      <div class="filters">
        <button class="filter active" data-filter="pending">待处理</button>
        <button class="filter" data-filter="act_now">现在就处理</button>
        <button class="filter" data-filter="patch_soon">本周补丁</button>
        <button class="filter" data-filter="verify">待复核</button>
        <button class="filter" data-filter="watch">仅观察</button>
        <button class="filter" data-filter="all">全部</button>
      </div>
      <div class="panel-body">
        __FINDINGS__
      </div>
    </section>

    <aside class="side">
      <section class="panel">
        <div class="panel-head"><h2>Windows 补丁</h2><span class="sub">Windows Update API</span></div>
        <div class="panel-body">
          <div class="kv"><span class="k">系统</span><span class="v">__OS_NAME__</span></div>
          <div class="kv"><span class="k">版本 / Build</span><span class="v">__OS_VERSION__ / __OS_BUILD__</span></div>
          <div class="kv"><span class="k">缺失更新</span><span class="v">__MISSING_COUNT__</span></div>
          <div class="kv"><span class="k">已装 hotfix</span><span class="v">__HOTFIX_COUNT__</span></div>
          <div class="kv"><span class="k">WUA 状态</span><span class="v">__WUA_STATUS__</span></div>
          __WUA_ERROR__
          <div class="progress"><i style="width:__OS_PERCENT__%"></i></div>
          <p class="mono" style="color:var(--muted);font-size:11px;margin:10px 0 0">__OS_NOTE__</p>
        </div>
      </section>

      <section class="panel ai">
        <div class="panel-head"><h2>AI 复核</h2><span class="sub">human in the loop</span></div>
        <div class="panel-body">
          <p style="margin:0;color:var(--muted)">规则引擎只做确定性判断；版本适用性、误报和修复顺序交给 DSH agent。</p>
          <div class="prompt">用 vuln-watch 复核最新扫描结果，按技能要求判断本机是否需要行动。</div>
          <div style="display:flex;gap:8px;align-items:center">
            <button class="btn" id="copyPrompt">复制给 AI 的话</button>
            <span id="copyState" style="color:var(--green);font-size:12px"></span>
          </div>
          <p style="margin:10px 0 0;color:var(--dim);font-size:12px">待复核 __PENDING__ 项 · 详见 <span class="mono">runs/latest/triage.md</span></p>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>数据源</h2><span class="sub">feed sync</span></div>
        <div class="panel-body">
          __FEEDS__
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>本机清点</h2><span class="sub">inventory</span></div>
        <div class="panel-body">
          <div class="kv"><span class="k">已装软件</span><span class="v">__APP_COUNT__</span></div>
          <div class="kv"><span class="k">项目依赖</span><span class="v">__PKG_COUNT__</span></div>
          <div class="kv"><span class="k">清单文件</span><span class="v">__MANIFEST_COUNT__</span></div>
          <div class="kv"><span class="k">本次运行</span><span class="v mono">__RUN_ID__</span></div>
        </div>
      </section>
    </aside>
  </div>
  <div class="foot">
    数据源：NVD · CISA KEV · Microsoft MSRC · OSV.dev · Windows Update API<br>
    VulnWatch 不自动安装补丁；任何修复动作都需要你确认。生成于 __GENERATED__
  </div>
</div>
<script>window.__VULNWATCH__ = __DATA_JSON__;</script>
<script>__JS__</script>
</body>
</html>
"""


def _render_card(finding: dict[str, Any]) -> str:
    action = finding.get("action") or "watch"
    raw_title = finding.get("title") or finding.get("id") or ""
    title = _e(raw_title)
    fid = _e(finding.get("id") or "")
    severity = _e(finding.get("severity") or "Unknown")
    cvss = _cvss(finding.get("cvss"))
    kev = bool(finding.get("kev"))
    sources = " · ".join(finding.get("sources") or [])
    evidence = finding.get("evidence") or []
    kbs = finding.get("kbs") or []
    cves = finding.get("cves") or []
    package = finding.get("package") or ""
    installed = finding.get("installedVersion") or ""
    fixed = finding.get("fixed") or []
    url = finding.get("url") or ""
    reason = finding.get("reason") or ""
    remediation = finding.get("remediation") or ""
    summary = finding.get("summary") or ""
    confidence = finding.get("confidence") or "low"
    chips = []
    if kbs:
        chips.append(f"<span class='chip'>{_e(', '.join(kbs))}</span>")
    if package:
        chips.append(f"<span class='chip'>{_e(package)} {_e(installed)}</span>")
    if fixed:
        chips.append(f"<span class='chip'>fix → {_e(', '.join(fixed))}</span>")
    if cves:
        chips.append(f"<span class='chip'>{_e(', '.join(cves))}</span>")
    if sources:
        chips.append(f"<span class='chip'>{_e(sources)}</span>")
    chips.append(f"<span class='chip'>confidence {_e(confidence)}</span>")
    evidence_html = ""
    if evidence:
        evidence_html = "<ul>" + "".join(f"<li>{_e(item)}</li>" for item in evidence) + "</ul>"
    link_html = f"<a href='{_e(url)}' target='_blank' rel='noreferrer'>打开参考</a>" if url else ""
    # NVD has no separate title field, so its "title" is the first sentence of
    # the description. Avoid printing the same text twice.
    show_summary = bool(summary) and not summary.lower().startswith(raw_title.lower()[:40])
    summary_html = f"<p>{_e(summary)}</p>" if show_summary else ""
    reason_html = f"<div class='why'><strong>依据：</strong>{_e(reason)}</div>" if reason else ""
    remediation_html = f"<div class='cmd'>{_e(remediation)}</div>" if remediation else ""
    cvss_pill = f"<span class='pill'>CVSS {cvss}</span>" if cvss not in ("—", "") else ""
    return f"""
<article class="finding {action}" data-action="{action}">
  <div class="finding-top">
    <span class="badge {action}">{ACTION_SHORT.get(action, action)}</span>
    <span class="badge sev">{severity}</span>
    {cvss_pill}
    {('<span class="badge kev">CISA KEV</span>' if kev else '')}
    <span class="id">{fid}</span>
  </div>
  <h3>{title}</h3>
  {summary_html}
  {evidence_html}
  <div class="chips">{''.join(chips)}</div>
  {reason_html}
  {remediation_html}
  <div style="margin-top:8px">{link_html}</div>
</article>"""


def _render_feeds(feeds: dict[str, Any]) -> str:
    rows = []
    for name in ("nvd", "kev", "msrc", "osv"):
        meta = feeds.get(name) or {}
        status = str(meta.get("status") or "missing")
        dot = "ok" if status in ("ok", "cache", "partial", "empty") else ("warn" if status == "missing" else "err")
        extra = ""
        if name == "msrc" and meta.get("release"):
            extra = f" · {meta['release']}"
        rows.append(
            f"<div class='feed-row'><span class='dot {dot}'></span><span class='name'>{name.upper()}</span>"
            f"<span>{status}{_e(extra)}</span><span class='meta'>{meta.get('count', 0)} 条 / 新 {meta.get('new', 0)}</span></div>"
        )
    return "".join(rows)


def render_dashboard(data: dict[str, Any], served: bool = False) -> str:
    windows = data.get("windows") or {}
    counts = data.get("counts") or {}
    stats = data.get("stats") or {}
    feeds = data.get("feeds") or {}
    inventory = data.get("inventory") or {}
    risk = data.get("risk", "calm")
    os_status = data.get("osStatus", "unknown")
    pending = counts.get("act_now", 0) + counts.get("patch_soon", 0) + counts.get("verify", 0)

    findings = _safe_findings(data)
    cards = "".join(_render_card(item) for item in findings)
    if not cards:
        cards = "<div class='empty'>没有发现需要处理的条目。保持关注即可。</div>"
    pending_cards = sum(1 for f in findings if f.get("action") in ("act_now", "patch_soon", "verify"))

    os_name = windows.get("name") or "Windows"
    os_version = windows.get("version") or "—"
    os_build = windows.get("build") or "—"
    missing_count = len(windows.get("missingUpdates") or [])
    hotfix_count = windows.get("hotfixCount", 0)
    wua_ok = windows.get("wuaOk")
    if wua_ok and missing_count == 0:
        wua_status = "已是最新"
        os_score = "0"
        os_percent = 100
        os_note = "Windows Update 未报告缺失的软件更新。"
        risk_detail = "Windows Update 没有要求安装的补丁。"
    elif wua_ok:
        wua_status = "有缺失"
        os_score = str(missing_count)
        os_percent = max(8, 100 - min(100, missing_count * 18))
        os_note = "按 Windows Update 结果安装缺失更新，再复核。"
        risk_detail = f"Windows Update 报告 {missing_count} 个缺失更新。"
    else:
        wua_status = "未知"
        os_score = "?"
        os_percent = 18
        os_note = "Windows Update 查询失败；不要把 NVD 推断当成补丁缺失。"
        risk_detail = "无法确认本机补丁状态，请先修复 Windows Update 查询。"
    wua_error = windows.get("wuaError")
    wua_error_html = f"<p style='color:var(--amber);font-size:12px'>WUA 错误：{_e(wua_error)}</p>" if wua_error else ""

    risk_label = RISK_LABEL.get(risk, risk)
    if risk == "critical":
        risk_detail = f"{counts.get('act_now', 0)} 项需要立即确认/处理。"
    elif risk == "elevated":
        risk_detail = f"{counts.get('patch_soon', 0)} 项补丁建议本周安装。"
    elif risk == "review":
        risk_detail = f"{counts.get('verify', 0)} 项待复核，需要确认版本/产品是否受影响。"
    else:
        risk_detail = "没有立即行动项；继续观察 feed 更新。"

    data_json = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    scan_label = "重新扫描" if served else "用 CLI 扫描"
    scan_disabled = "" if served else "disabled"
    scan_state = "本地服务已连接" if served else "静态报告"

    return (
        _HTML.replace("__CSS__", _CSS)
        .replace("__JS__", _JS)
        .replace("__SERVED__", "1" if served else "0")
        .replace("__RISK__", _e(risk))
        .replace("__RISK_LABEL__", _e(risk_label))
        .replace("__RISK_DETAIL__", _e(risk_detail))
        .replace("__RISK_DOT__", {"critical": "err", "elevated": "warn", "review": "warn"}.get(risk, "ok"))
        .replace("__SCAN_STATE__", _e(scan_state))
        .replace("__SCAN_LABEL__", _e(scan_label))
        .replace("__SCAN_DISABLED__", scan_disabled)
        .replace("__ACT_NOW__", str(counts.get("act_now", 0)))
        .replace("__PATCH_SOON__", str(counts.get("patch_soon", 0)))
        .replace("__VERIFY__", str(counts.get("verify", 0)))
        .replace("__WATCH__", str(counts.get("watch", 0)))
        .replace("__OS_SCORE__", str(os_score))
        .replace("__PENDING__", str(pending_cards))
        .replace("__FINDINGS__", cards)
        .replace("__OS_NAME__", _e(os_name))
        .replace("__OS_VERSION__", _e(os_version))
        .replace("__OS_BUILD__", _e(os_build))
        .replace("__MISSING_COUNT__", str(missing_count))
        .replace("__HOTFIX_COUNT__", str(hotfix_count))
        .replace("__WUA_STATUS__", _e(wua_status))
        .replace("__WUA_ERROR__", wua_error_html)
        .replace("__OS_PERCENT__", str(os_percent))
        .replace("__OS_NOTE__", _e(os_note))
        .replace("__FEEDS__", _render_feeds(feeds))
        .replace("__APP_COUNT__", str(windows.get("appCount", 0)))
        .replace("__PKG_COUNT__", str(len(inventory.get("packages") or [])))
        .replace("__MANIFEST_COUNT__", str(len(inventory.get("manifests") or [])))
        .replace("__RUN_ID__", _e(data.get("runId", "")))
        .replace("__GENERATED__", _e(data.get("generatedAtLocal", "")))
        .replace("__DATA_JSON__", data_json)
    )
