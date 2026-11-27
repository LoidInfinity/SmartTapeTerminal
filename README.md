# VulnWatch AI Workbench

一个**本地优先**的漏洞工作台：定时同步公开漏洞源，清点本机补丁、已装软件、Store 组件、项目依赖和全局 pip/npm 包，先把确定性结论算出来，再把模糊项交给 DSH 的 `vuln-watch` 技能做 AI 复核。

> 目标不是“自动打补丁”，而是把每天真正需要你确认的几件事挑出来：
> **现在就做 / 本周做 / 需要复核 / 只需观察 / 无需动作**。

![VulnWatch dashboard](docs/dashboard.png)

## 为什么不是“爬所有厂商网站”

没有通用爬虫能可靠覆盖所有厂商。VulnWatch 订阅的是结构化漏洞源，再和本机清单做匹配：

| 数据源 | 用途 |
|---|---|
| NVD CVE API 2.0 | 新发布 CVE、CVSS、CPE、参考链接 |
| CISA KEV | 已知被利用漏洞，优先复核 |
| Microsoft MSRC CVRF | Windows 安全更新、KB ↔ CVE 映射 |
| OSV.dev | 项目依赖 + 全局 pip/npm 包（npm / PyPI / Go / crates.io） |
| Windows Update API | **本机补丁状态的权威来源**（缺哪些更新） |

## 架构

```text
NVD / KEV / MSRC / OSV ──┐
                         ├─→ 规则引擎 ─→ 行动队列 ─→ Markdown / HTML
Windows Update API ──────┤        │
已装软件 / Store 组件 / Hotfix / 依赖 ─┘  └─→ triage.md ─→ DSH Agent（AI 复核）
                                                    │
                                                    └─→ 人工确认后修复
```

设计原则：

1. **Windows Update 是补丁事实来源**。WUA 说没有缺失更新，就不会因为 NVD 关键词命中而虚报“缺补丁”。
2. **NVD/KEV 只做线索**。应用是否真的受影响，要看版本和厂商公告；不确定就标 `verify`，不直接下结论。
3. **AI 不自动执行修复**。技能只输出判断和建议命令，安装补丁/升级依赖必须用户确认。
4. **本地优先**。清单、报告、状态都在本机；只向公开漏洞源发 GET/POST 查询。

## 快速开始

```powershell
# 1. 体检：PowerShell、WUA、四个 feed 是否可用
python -m vulnwatch doctor

# 2. 跑一次完整扫描（首次会建立基线）
python -m vulnwatch run --days 3

# 3. 打开报告
python -m vulnwatch report --open
```

输出在：

- `runs/latest/dashboard.html` — 可视化工作台
- `runs/latest/report.md` — 人读报告
- `runs/latest/triage.md` — 给 AI 的复核包
- `runs/latest/data.json` — 机器可读结果

### 本地工作台（带“重新扫描”按钮）

```powershell
python -m vulnwatch serve --port 8765
```

打开 `http://127.0.0.1:8765/`。只绑定 `127.0.0.1`；按钮通过本地 `/api/scan` 触发扫描，不对外开放。

### 离线模式

```powershell
python -m vulnwatch run --offline
```

使用 `cache/` 中上一次成功拉取的 feed；适合断网/受限网络。

## 定时扫描

已安装 Windows 计划任务 `VulnWatch AI Scan`，每天 09:00 运行：

```powershell
python -m vulnwatch schedule status
python -m vulnwatch schedule install --time 09:00
python -m vulnwatch schedule remove
```

任务调用 `scripts/run-scan.cmd`，输出追加到 `runs/scheduler.log`。任务只做“扫描 + 规则判断”，不会自动装补丁。

> 任务已设置 `StartWhenAvailable`：关机/休眠错过计划时间后，会在机器可用时补跑；也可在 DSH 里让 agent 手动跑一次。

## AI 复核（skill + workbench）

本项目的 `.dsh/skills/vuln-watch/SKILL.md` 会被 DSH 自动发现。在 DSH 里直接说：

```text
用 vuln-watch 复核最新扫描结果，判断本机是否需要行动
```

Agent 会：

1. 检查 `runs/latest/data.json` 是否新鲜，必要时重跑；
2. 读 `runs/latest/triage.md`；
3. 用 `windows.missingUpdates`、`windows.apps`、`evidence` 交叉验证；
4. 按“现在就做 / 本周做 / 只需观察 / 无需动作”输出；
5. 只给命令，不擅自执行。

## 判定规则（简版）

| 情况 | 动作 |
|---|---|
| Windows Update 缺失更新 + CVE 在 KEV | `act_now` |
| Windows Update 缺失更新（Critical/Important） | `patch_soon` |
| MSRC 新 CVE，KB 已安装 | `no_action` |
| MSRC 新 CVE，KB 既不缺也未装，且 WUA 显示已最新 | `watch`（大概率被后续累积更新替代） |
| MSRC 无 KB 的 Store 组件，本机版本 ≥ `FixedBuild` | `no_action`（已修复） |
| MSRC 无 KB 的 Store 组件，本机未安装 | `watch`（不适用） |
| NVD 新 CVE 命中本机应用的精确名称 | `verify` |
| NVD/KEV 只命中 `windows`/`file`/`user` 等泛词 | 丢弃 |
| OSV 精确版本命中项目清单，且有 fixed 版本 | `patch_soon` |
| OSV 精确版本命中全局 pip/npm 包 | `verify`（升级前确认兼容性） |

`max_verify`（默认 40）限制待复核队列；超出部分留在 `data.json` 里标为 `watch`，不会丢失。

## 目录

```text
vulnwatch/                 Python 包（仅标准库）
  sources/                 NVD / KEV / MSRC / OSV 采集
  inventory/               Windows 清单 + 项目依赖 + 全局 pip/npm 包
  engines/triage.py        规则引擎
  report/render.py         Markdown / triage / HTML
  scan.py                  一次扫描的编排
  server.py                本地 dashboard + /api/scan
  schedule.py              Windows 计划任务
scripts/inventory.ps1      WUA、hotfix、已装软件采集
scripts/run-scan.cmd       计划任务入口
.dsh/skills/vuln-watch/    DSH 技能
runs/                      每次运行的历史 + latest
cache/                     feed 缓存
state/state.json           已见条目（去重用）
config.json                可选覆盖默认配置
```

## 配置

在项目根目录创建 `config.json` 可覆盖默认值：

```json
{
  "days": 3,
  "max_verify": 40,
  "max_candidates": 30,
  "max_deps": 20,
  "wua_timeout": 180,
  "project_paths": ["."],
  "schedule_time": "09:00"
}
```

- `days`：NVD 回看天数（默认 3）
- `max_verify`：待复核队列上限
- `max_candidates`：NVD 应用线索上限
- `max_deps`：依赖漏洞按“包+版本”聚合后的上限
- `project_paths`：要扫描依赖清单的目录
- `wua_timeout`：Windows Update 查询超时秒数

## 局限与注意事项

- **不是漏洞利用验证器**。不验证 CVE 是否可被利用，也不做渗透测试。
- **Windows 之外的平台未适配**。采集器当前是 Windows 专用；macOS/Linux 可复用 feed/规则，但 inventory 需要另写。
- **第三方软件覆盖有限**。已装软件用“精确产品名”匹配 NVD，不是 CPE 级版本比对；不确定的会进 `verify`。Store 组件用 `Get-AppxPackage` 版本与 MSRC `FixedBuild` 比对；全局 pip/npm 包由 OSV 精确版本匹配，但升级可能影响其他工具，必须人工确认。
- **MSRC/KEV 有时效**。MSRC CVRF 每月更新；KEV 是“已知被利用”，不是“本机已被利用”。
- **首次运行会建立基线**。KEV 历史条目不会全部倒出来；只保留最近 30 天的新增。NVD 按 `days` 窗口；MSRC 当前月。
- **需要管理员权限的场景**：WUA 查询通常普通用户可做；安装补丁、修改系统设置需要管理员。
- **不替代商业漏洞管理**。生产环境请结合 WSUS/Intune/Defender Vulnerability Management 或 Greenbone/Nessus 等做交叉验证。

## 开发与测试

```powershell
python -m unittest discover -s tests -v
python -m compileall -q vulnwatch
```

## 故障排查

```powershell
python -m vulnwatch doctor
```

- `WUA unavailable`：检查 Windows Update 服务、组策略/WSUS、PowerShell 执行策略。
- feed `error`：检查网络/代理；`--offline` 可用缓存。
- dashboard 打不开：确认 `python -m vulnwatch serve` 还在运行，端口未被占用。
- 计划任务未跑：`schtasks /Query /TN "VulnWatch AI Scan" /V`，检查“上次运行结果”和电源/登录条件。

## License

MIT © 2026 LoidInfinity. See [LICENSE](LICENSE).
