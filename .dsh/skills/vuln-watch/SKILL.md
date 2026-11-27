---
name: vuln-watch
description: Use when the user asks to check for new vulnerabilities, review whether this Windows machine needs patching, interpret the VulnWatch AI workbench results, run a scan, or manage the recurring vulnerability watch task.
---

# VulnWatch AI Workbench

This workspace contains a local vulnerability watchtower. It syncs public feeds
(NVD, CISA KEV, Microsoft MSRC, OSV), inventories this Windows host, and writes a
compact action queue. The deterministic rules do **not** decide version
applicability for you; that is your job in this skill.

Start with `README.md` if you need the architecture. The operational files are:

- `runs/latest/data.json` — machine-readable result (source of truth)
- `runs/latest/triage.md` — compact packet written for AI review
- `runs/latest/report.md` — human-readable report
- `runs/latest/dashboard.html` — visual workbench
- `state/state.json` — seen-state; do not delete or reset unless the user asks

## Guardrails

1. **Windows Update API is authoritative for OS patches.** If
   `windows.wuaOk` is true and `windows.missingUpdates` is empty, say the host
   is current per Windows Update. Do not contradict that with an NVD keyword
   match.
2. **NVD/KEV/MSRC "verify" items are leads, not proof.** A keyword match in an
   installed app name does not prove the installed version is affected. State
   what version/evidence is missing.
3. **Never install a patch, run a remediation command, change a registry key,
   or reboot without explicit user confirmation.** You may propose the exact
   command or UI path.
4. **Do not treat KEV as "exploited on this host".** KEV means the CVE is known
   to be exploited in the wild somewhere.
5. Keep the workbench local. Do not upload inventory or reports to third-party
   services.

## Commands

Run from the workspace root:

```powershell
python -m vulnwatch doctor                 # prerequisites, feeds, WUA
python -m vulnwatch run --days 3           # full scan
python -m vulnwatch run --offline          # cached feeds only
python -m vulnwatch report --open          # open latest dashboard
python -m vulnwatch serve --port 8765      # local dashboard with scan button
python -m vulnwatch schedule status        # daily task status
```

The daily Windows task is named `VulnWatch AI Scan` (default 09:00).

## Review workflow

1. Check freshness: read `generatedAt` in `runs/latest/data.json`. If the latest
   run is older than 24 hours, or the user asks for a fresh check, run
   `python -m vulnwatch run --quiet` first. If it fails, report the error and
   use the existing `runs/latest` with an explicit "stale" warning.
2. Read `runs/latest/triage.md`. It is already filtered to `act_now`,
   `patch_soon`, and `verify`.
3. For each item, validate:
   - `act_now` / `patch_soon`: is there a real missing KB? What does
     `windows.missingUpdates` say? Is the CVE in KEV? Is a reboot required?
   - `verify`: is the installed app/version actually in the affected range?
     Use `windows.apps` and the evidence in `data.json`. If the evidence is only
     a generic keyword, downgrade it to "needs verification" rather than
     claiming compromise.
   - `watch`: do not escalate unless the user asks or new evidence appears.
4. Produce a short Chinese answer in this shape:

```markdown
**结论**：现在就做 / 本周做 / 只需观察 / 无需动作

| 项目 | 判断 | 依据 | 下一步 |
|---|---|---|---|
| ... | ... | Windows Update / KEV / MSRC / 版本证据 | 具体命令或 UI 路径 |

**说明**：...
```

5. If the user asks you to apply fixes, list the exact commands and ask for
   confirmation first. Prefer Windows Update UI for OS patches:
   `Start-Process ms-settings:windowsupdate`. For dependencies, propose
   `npm install ...` / `pip install ...` only after confirming the project and
   lockfile.

## Rules the deterministic engine already applies

- Missing KBs from Windows Update become `act_now` only when tied to KEV;
  otherwise `patch_soon` or `verify`.
- MSRC CVEs whose KBs are neither installed nor missing are downgraded to
  `watch` when Windows Update says the host is current (likely superseded).
- MSRC CVEs with no KB are matched against installed Appx/Store packages and
  compared with `FixedBuild`: installed ≥ fixed becomes `no_action`, not
  installed becomes `watch`, otherwise `verify`.
- NVD items only become `verify` when an installed app's precise keyword
  matches; generic words such as `file`, `user`, `security`, `windows` are
  filtered out. Dependency packages are matched by OSV, not by NVD free text.
- OSV findings are grouped by package+version. Project-manifest packages become
  `patch_soon`; global pip/npm packages become `verify` because upgrading them
  can affect other tools.
- KEV items are grouped by vendor/product and limited to the recent 30 days so
  the historical catalog does not flood the queue.
- `max_verify` caps the review queue; excess items remain in `data.json` as
  `watch`.

## Scheduling

- `python -m vulnwatch schedule install --time 09:00`
- `python -m vulnwatch schedule status`
- `python -m vulnwatch schedule remove`

If the user wants the AI review itself on a schedule, propose a DSH scheduled
prompt that says: "用 vuln-watch 复核最新扫描结果，按技能要求判断本机是否需要行动。"
Do not create that schedule without the user's explicit confirmation.
