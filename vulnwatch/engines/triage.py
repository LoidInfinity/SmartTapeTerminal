"""Turn raw feeds plus host inventory into an explicit action queue."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from ..util import (
    action_rank,
    clip,
    keyword_hits,
    severity_from_cvss,
    severity_rank,
)

_ACTION_LABEL = {
    "act_now": "现在就处理",
    "patch_soon": "本周打补丁",
    "verify": "需要人工/AI 复核",
    "watch": "仅观察",
    "no_action": "无需动作",
}

# These keywords describe the Windows platform itself. Windows OS CVEs are
# handled by the authoritative WUA/MSRC branches; using them for NVD/KEV app
# matching creates hundreds of "Microsoft" false positives.
_OS_GENERIC = {
    "windows", "microsoft windows", "windows 11", "windows 10", "win11", "win10",
    "kernel", "ntfs", "bitlocker", "win32k", "hyper-v", "smb",
}


def _merge_unique(existing: list[str], incoming: list[str], limit: int = 8) -> list[str]:
    for value in incoming:
        if value and value not in existing:
            existing.append(value)
        if len(existing) >= limit:
            break
    return existing


def _confidence_rank(value: str) -> int:
    return {"low": 1, "medium": 2, "high": 3}.get(value or "low", 1)


def _matched_apps(hits: list[str], apps: list[dict[str, Any]], limit: int = 3) -> list[str]:
    matches: list[str] = []
    for app in apps:
        name = str(app.get("name") or "").lower()
        if not name:
            continue
        if any(hit in name for hit in hits):
            label = str(app.get("name") or "")
            version = str(app.get("version") or "")
            matches.append(f"{label} {version}".strip())
            if len(matches) >= limit:
                break
    return matches


_APPX_ALIASES = {
    "raw image": "rawimage",
    "hevc": "hevc",
    "webp": "webp",
    "vp9": "vp9",
    "av1": "av1",
    "windows admin center": "windowsadmincenter",
}


def _version_tuple(value: str) -> tuple[int, int, int, int]:
    parts = [int(part) for part in re.findall(r"\d+", value or "")[:4]]
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts)  # type: ignore[return-value]


def _version_ge(left: str, right: str) -> bool:
    return _version_tuple(left) >= _version_tuple(right)


def _appx_label(package: dict[str, Any]) -> str:
    return f"{package.get('name') or ''} {package.get('version') or ''}".strip()


def _match_appx(products: list[str], appx_packages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []
    seen: set[str] = set()
    for product in products:
        lower = (product or "").lower()
        for package in appx_packages:
            name = str(package.get("name") or "")
            lowered = name.lower()
            matched = False
            for phrase, needle in _APPX_ALIASES.items():
                if phrase in lower and needle in lowered:
                    matched = True
                    break
            if not matched:
                product_tokens = {
                    token for token in re.findall(r"[a-z0-9]+", lower)
                    if len(token) >= 5 and token not in _OS_GENERIC
                }
                package_tokens = set(re.findall(r"[a-z0-9]+", lowered))
                if len(product_tokens & package_tokens) >= 2:
                    matched = True
            if matched:
                key = f"{name}|{package.get('version') or ''}"
                if key not in seen:
                    seen.add(key)
                    matches.append({"name": name, "version": str(package.get("version") or "")})
        if len(matches) >= 3:
            break
    return matches[:3]


def _new_finding(key: str, **kwargs: Any) -> dict[str, Any]:
    return {
        "key": key,
        "id": kwargs.get("id") or key,
        "sources": list(kwargs.get("sources") or []),
        "category": kwargs.get("category") or "os",
        "action": kwargs.get("action") or "watch",
        "severity": kwargs.get("severity") or "Unknown",
        "cvss": kwargs.get("cvss"),
        "kev": bool(kwargs.get("kev")),
        "title": kwargs.get("title") or "",
        "summary": kwargs.get("summary") or "",
        "evidence": list(kwargs.get("evidence") or []),
        "kbs": list(kwargs.get("kbs") or []),
        "cves": list(kwargs.get("cves") or []),
        "fixed": list(kwargs.get("fixed") or []),
        "package": kwargs.get("package") or "",
        "installedVersion": kwargs.get("installedVersion") or "",
        "manifest": kwargs.get("manifest") or "",
        "url": kwargs.get("url") or "",
        "remediation": kwargs.get("remediation") or "",
        "reason": kwargs.get("reason") or "",
        "confidence": kwargs.get("confidence") or "low",
    }


def _merge(store: dict[str, dict[str, Any]], finding: dict[str, Any]) -> None:
    key = finding["key"]
    current = store.get(key)
    if not current:
        store[key] = finding
        return
    if action_rank(finding["action"]) < action_rank(current["action"]):
        current["action"] = finding["action"]
    if severity_rank(finding["severity"]) > severity_rank(current["severity"]):
        current["severity"] = finding["severity"]
    if (finding.get("cvss") or 0) > (current.get("cvss") or 0):
        current["cvss"] = finding["cvss"]
    current["kev"] = bool(current.get("kev") or finding.get("kev"))
    _merge_unique(current["sources"], finding.get("sources") or [])
    _merge_unique(current["evidence"], finding.get("evidence") or [])
    _merge_unique(current["kbs"], finding.get("kbs") or [])
    _merge_unique(current["cves"], finding.get("cves") or [])
    _merge_unique(current["fixed"], finding.get("fixed") or [])
    if len(finding.get("title") or "") > len(current.get("title") or ""):
        current["title"] = finding["title"]
    if len(finding.get("summary") or "") > len(current.get("summary") or ""):
        current["summary"] = finding["summary"]
    if finding.get("url") and not current.get("url"):
        current["url"] = finding["url"]
    if finding.get("remediation") and not current.get("remediation"):
        current["remediation"] = finding["remediation"]
    if finding.get("reason") and not current.get("reason"):
        current["reason"] = finding["reason"]
    if _confidence_rank(finding.get("confidence")) > _confidence_rank(current.get("confidence")):
        current["confidence"] = finding["confidence"]


def _cve_url(cve: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else ""


def _msrc_url(cve: str) -> str:
    return f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}" if cve else ""


def _score_finding(finding: dict[str, Any]) -> float:
    score = float(finding.get("cvss") or 0) * 10
    if finding.get("kev"):
        score += 45
    score += (4 - action_rank(finding.get("action"))) * 8
    score += severity_rank(finding.get("severity")) * 3
    score += _confidence_rank(finding.get("confidence")) * 2
    return score


def _local_release(os_name: str, build: int) -> str:
    if os_name == "Windows 11":
        if build >= 26200:
            return "25H2"
        if build >= 26100:
            return "24H2"
        if build >= 22631:
            return "23H2"
        if build >= 22621:
            return "22H2"
        return "21H2"
    if os_name == "Windows 10":
        if build >= 19045:
            return "22H2"
        if build >= 19044:
            return "21H2"
        if build >= 19043:
            return "21H1"
        return "20H2"
    if os_name.startswith("Windows Server"):
        return ""
    return ""


def _product_applies(product: str, os_name: str, release: str) -> bool:
    """Best-effort MSRC product filter for the local Windows family/version."""
    lower = (product or "").lower()
    if not os_name:
        return True
    if "windows 11" in lower:
        if os_name != "Windows 11":
            return False
    elif "windows 10" in lower:
        if os_name != "Windows 10":
            return False
    elif "windows server" in lower:
        if not os_name.startswith("Windows Server"):
            return False
    versions = re.findall(r"\b(2[0-9]h[12])\b", lower)
    if versions and release and release.lower() not in versions:
        return False
    return True


def build(inventory: dict[str, Any], projects: dict[str, Any], feeds: dict[str, Any],
          state: Any, config: dict[str, Any]) -> dict[str, Any]:
    windows = inventory.get("windows") or {}
    apps = windows.get("apps") or []
    appx_packages = windows.get("appxPackages") or []
    hotfixes = {h["id"] for h in windows.get("hotfixes") or [] if h.get("id")}
    local_os_name = str(windows.get("os", {}).get("name") or "")
    try:
        local_build = int(windows.get("os", {}).get("build") or 0)
    except (TypeError, ValueError):
        local_build = 0
    local_release = _local_release(local_os_name, local_build)
    missing_updates = windows.get("missingUpdates") or []
    missing_kbs: set[str] = set()
    for update in missing_updates:
        missing_kbs.update(update.get("kbs") or [])
    wua_ok = bool(windows.get("wuaOk"))
    os_status = "unknown"
    if wua_ok:
        os_status = "updates_missing" if missing_updates else "up_to_date"

    keywords = windows.get("keywords") or ["windows"]
    platform_words = {"python", "node.js", "java", "npm", "pip", "git", "dotnet", ".net", "powershell"}
    app_keywords = [
        keyword for keyword in (windows.get("appKeywords") or keywords)
        if keyword not in platform_words
    ]
    # Dependency packages are matched by OSV's exact package+version lookup,
    # not by NVD free-text keywords. Package names such as "requests" or
    # "parse" are ordinary English words and would create constant false
    # positives in CVE descriptions.
    keywords_for_nvd = app_keywords
    nvd = feeds.get("nvd") or {}
    kev = feeds.get("kev") or {}
    msrc = feeds.get("msrc") or {}
    osv = feeds.get("osv") or {}

    kev_items = {item["id"]: item for item in kev.get("items") or []}
    msrc_items = {item["id"]: item for item in msrc.get("items") or []}
    kb_to_cves: dict[str, list[str]] = defaultdict(list)
    for kb, cves in (msrc.get("kbToCves") or {}).items():
        for cve in cves:
            if cve not in kb_to_cves[kb]:
                kb_to_cves[kb].append(cve)
    kb_products: dict[str, list[str]] = msrc.get("kbProducts") or {}

    store: dict[str, dict[str, Any]] = {}

    # 1) Authoritative Windows Update result.
    for update in missing_updates:
        kbs = update.get("kbs") or []
        cves: list[str] = []
        for kb in kbs:
            for cve in kb_to_cves.get(kb, []):
                if cve not in cves:
                    cves.append(cve)
        severity = (update.get("severity") or "Unknown").title()
        if severity == "Unknown" and cves:
            severity = max((msrc_items.get(cve, {}).get("severity") or "Unknown" for cve in cves),
                           key=severity_rank)
        title = update.get("title") or "Windows update"
        evidence = [
            f"Windows Update 报告该更新未安装：{title}",
            f"缺失 KB：{', '.join(kbs) if kbs else '未知'}",
            f"系统：{windows.get('os', {}).get('name', 'Windows')} build {windows.get('os', {}).get('build', '')}",
        ]
        if update.get("rebootRequired"):
            evidence.append("安装后需要重启")

        if cves:
            for cve in cves:
                kev_hit = cve in kev_items
                action = "act_now" if kev_hit else "patch_soon"
                if severity_rank(severity) <= 3 and not kev_hit:
                    action = "verify"
                finding = _new_finding(
                    cve,
                    id=cve,
                    sources=["wua", "msrc"],
                    category="os",
                    action=action,
                    severity=severity,
                    cvss=msrc_items.get(cve, {}).get("cvss"),
                    kev=kev_hit,
                    title=title,
                    summary=msrc_items.get(cve, {}).get("title") or title,
                    evidence=evidence + ([f"CISA KEV 已收录：{kev_items[cve].get('name', '')}"] if kev_hit else []),
                    kbs=kbs,
                    cves=[cve],
                    url=_msrc_url(cve),
                    remediation=f"通过 Windows Update 安装 {', '.join(kbs)}，必要时重启。",
                    reason="Windows Update 明确报告补丁缺失，MSRC 将其映射到该 CVE。",
                    confidence="high",
                )
                _merge(store, finding)
        else:
            key = "WUA:" + "|".join(kbs) if kbs else "WUA:" + clip(title, 80)
            action = "patch_soon" if severity_rank(severity) >= 4 else "verify"
            _merge(
                store,
                _new_finding(
                    key,
                    id=kbs[0] if kbs else clip(title, 24),
                    sources=["wua"],
                    category="os",
                    action=action,
                    severity=severity,
                    title=title,
                    summary=update.get("description") or title,
                    evidence=evidence,
                    kbs=kbs,
                    url=f"https://support.microsoft.com/help/{kbs[0].replace('KB', '')}" if kbs else "",
                    remediation=f"通过 Windows Update 安装 {', '.join(kbs) or '该更新'}。",
                    reason="Windows Update 报告该更新缺失，但 MSRC 未提供 CVE 映射。",
                    confidence="high",
                ),
            )

    # 2) New Microsoft security updates not surfaced by Windows Update.
    msrc_release = msrc.get("release") or ""
    new_msrc = 0
    msrc_verify_added = 0
    for item in msrc.get("items") or []:
        cve = item.get("id")
        kbs = item.get("kbs") or []
        version = msrc_release + "|" + ",".join(kbs)
        if not state.was_seen("msrc", cve, version):
            new_msrc += 1
        state.mark("msrc", cve, version)
        applicable_products = [
            product for product in (item.get("products") or [])
            if _product_applies(product, local_os_name, local_release)
        ]
        if not applicable_products:
            continue
        local_kbs = [
            kb for kb in kbs
            if not kb_products.get(kb)
            or any(_product_applies(product, local_os_name, local_release) for product in kb_products[kb])
        ]
        if not local_kbs:
            local_kbs = kbs
        installed = [kb for kb in local_kbs if kb in hotfixes]
        missing = [kb for kb in local_kbs if kb in missing_kbs]
        if installed and not missing:
            _merge(
                store,
                _new_finding(
                    cve,
                    id=cve,
                    sources=["msrc"],
                    category="os",
                    action="no_action",
                    severity=(item.get("severity") or "Unknown").title(),
                    cvss=item.get("cvss"),
                    title=item.get("title") or cve,
                    summary="MSRC 列出的 KB 已安装。",
                    evidence=[f"已安装：{', '.join(installed)}"],
                    kbs=local_kbs,
                    cves=[cve],
                    url=_msrc_url(cve),
                    reason="本机已安装 MSRC 对应的补丁。",
                    confidence="high",
                ),
            )
            continue
        if missing:
            # Usually already covered by the WUA branch; merge for completeness.
            action = "act_now" if cve in kev_items else "patch_soon"
            _merge(
                store,
                _new_finding(
                    cve,
                    id=cve,
                    sources=["msrc"],
                    category="os",
                    action=action,
                    severity=(item.get("severity") or "Unknown").title(),
                    cvss=item.get("cvss"),
                    kev=cve in kev_items,
                    title=item.get("title") or cve,
                    summary="MSRC 对应补丁在 Windows Update 中缺失。",
                    evidence=[f"缺失 KB：{', '.join(missing)}"],
                    kbs=local_kbs,
                    cves=[cve],
                    url=_msrc_url(cve),
                    remediation=f"通过 Windows Update 安装 {', '.join(missing)}。",
                    reason="MSRC 安全更新映射到本机缺失的 KB。",
                    confidence="high",
                ),
            )
            continue
        # New MSRC CVE with no matching installed/missing KB: needs review,
        # but cap the initial noise.
        if msrc_verify_added < 25:
            msrc_verify_added += 1
            # When WUA says the host is current, an MSRC KB that is neither
            # installed nor reported missing is most likely superseded by a
            # later cumulative update. Keep it visible but do not call it an
            # action item without stronger evidence.
            downgrade = wua_ok and not missing_updates and bool(local_kbs)
            appx_matches = _match_appx(applicable_products, appx_packages)
            appx_labels = [_appx_label(package) for package in appx_matches]
            appx_missing = bool(appx_packages) and not local_kbs and not appx_matches
            fixed_builds = [str(value) for value in (item.get("fixedBuilds") or []) if value]
            max_fixed = max(fixed_builds, key=_version_tuple) if fixed_builds else ""
            appx_patched = bool(
                appx_matches
                and max_fixed
                and all(_version_ge(package.get("version") or "", max_fixed) for package in appx_matches)
            )
            if not local_kbs:
                wua_note = "Windows Update 不覆盖独立应用/Store 组件"
                summary_text = "MSRC 新披露的 Windows 应用/组件漏洞；MSRC 未提供 KB。"
                remediation_text = "确认本机是否安装了该应用/组件；在 Microsoft Store 或对应产品中更新。"
                if appx_missing:
                    summary_text = "MSRC 新披露的 Store 组件漏洞；本机未检测到对应组件。"
                    remediation_text = "若未安装该组件可忽略；如已安装，通过 Microsoft Store 更新。"
            elif downgrade:
                wua_note = "Windows Update 当前未报告缺失更新"
                summary_text = "MSRC 新披露的 Windows 漏洞；对应 KB 可能已被后续累积更新替代。"
                remediation_text = "先确认版本；若仍受影响，通过 Windows Update 安装最新累积更新。"
            else:
                wua_note = "Windows Update 状态不足以排除缺失"
                summary_text = "MSRC 新披露的 Windows 漏洞；Windows Update 未报告对应 KB 缺失。"
                remediation_text = "确认该 CVE 是否影响当前 Windows 版本；若影响，通过 Windows Update 安装对应累积更新。"
            if appx_patched:
                summary_text = f"本机 Store 组件版本已不低于修复版本 {max_fixed}，无需安装该 CVE 的补丁。"
                remediation_text = "无需动作；可在 Microsoft Store 确认自动更新已开启。"
            _merge(
                store,
                _new_finding(
                    cve,
                    id=cve,
                    sources=["msrc"],
                    category="os",
                    action="no_action" if appx_patched else ("watch" if (downgrade or appx_missing) else "verify"),
                    severity=(item.get("severity") or "Unknown").title(),
                    cvss=item.get("cvss"),
                    kev=cve in kev_items,
                    title=item.get("title") or cve,
                    summary=summary_text,
                    evidence=[
                        f"MSRC 产品：{', '.join(applicable_products)}",
                        f"MSRC KB：{', '.join(local_kbs) if local_kbs else '无 KB（可能由其他组件更新修复）'}",
                        f"本机 Store 包：{', '.join(appx_labels)}" if appx_labels else "本机未检测到对应 Store 包",
                        f"MSRC 修复版本：{max_fixed}" if max_fixed else "MSRC 未提供修复版本",
                        wua_note,
                    ],
                    kbs=local_kbs,
                    cves=[cve],
                    url=_msrc_url(cve),
                    remediation=remediation_text,
                    reason=(
                        f"本机已安装版本不低于 MSRC 修复版本 {max_fixed}，判定为无需动作。"
                        if appx_patched
                        else "本机未检测到该 Store 组件，暂按观察处理；若实际已安装再升级。"
                        if appx_missing
                        else "MSRC 未提供 KB（可能是独立应用/Store 组件），Windows Update 无法覆盖；需确认本机是否安装了该应用/组件。"
                        if not local_kbs
                        else (
                            "MSRC 新披露，但本机 Windows Update 已是最新；对应 KB 可能已被后续累积更新替代，先观察。"
                            if downgrade
                            else "MSRC 新披露，但 Windows Update 未给出对应缺失 KB；需要按版本判断。"
                        )
                    ),
                    confidence="high" if appx_patched else "medium",
                ),
            )

    # 3) New NVD CVEs, prefiltered against local keywords. Only app-specific
    # matches become "verify"; generic Windows matches are covered by MSRC/WUA.
    new_nvd = 0
    nvd_candidates: list[dict[str, Any]] = []
    for item in nvd.get("items") or []:
        cve = item.get("id")
        version = item.get("lastModified") or item.get("published") or ""
        if not state.was_seen("nvd", cve, version):
            new_nvd += 1
        state.mark("nvd", cve, version)
        text = " ".join(
            [
                item.get("title") or "",
                item.get("summary") or "",
                " ".join(item.get("cpes") or []),
                (kev_items.get(cve, {}) or {}).get("vendor", ""),
                (kev_items.get(cve, {}) or {}).get("product", ""),
            ]
        )
        hits = keyword_hits(text, keywords_for_nvd, limit=6)
        app_hits = [hit for hit in hits if hit not in _OS_GENERIC and not hit.isdigit()]
        if not app_hits:
            continue
        matched_apps = _matched_apps(app_hits, apps)
        kev_hit = cve in kev_items
        severity = (item.get("severity") or severity_from_cvss(item.get("cvss"))).title()
        finding = _new_finding(
            cve,
            id=cve,
            sources=["nvd"] + (["kev"] if kev_hit else []),
            category="app",
            action="verify",
            severity=severity,
            cvss=item.get("cvss"),
            kev=kev_hit,
            title=item.get("title") or cve,
            summary=clip(item.get("summary") or "", 600),
            evidence=[
                f"本机关键字命中：{', '.join(app_hits)}",
                f"本机已装应用：{', '.join(matched_apps)}" if matched_apps else "本机已装软件中未找到同名应用",
                f"NVD 发布：{item.get('published') or ''}",
            ],
            cves=[cve],
            url=_cve_url(cve),
            remediation="核对厂商公告，确认受影响版本；如受影响，升级到修复版本。",
            reason=(
                "CISA KEV + 本机应用关键字匹配，优先复核。"
                if kev_hit
                else "NVD 新漏洞与本机软件关键字匹配，需要确认版本是否受影响。"
            ),
            confidence="medium",
        )
        nvd_candidates.append(finding)

    nvd_cap = max(10, int(config.get("max_candidates") or 30))
    for finding in sorted(nvd_candidates, key=_score_finding, reverse=True)[:nvd_cap]:
        _merge(store, finding)

    # 4) New CISA KEV entries; Windows OS entries are left to MSRC/WUA.
    # Group by vendor/product so a browser family (Chromium/Edge) becomes one
    # review item instead of twenty near-identical cards.
    new_kev = 0
    # Keep the recent window stable across runs; the historical catalog goes
    # back to 2016 and must not flood the queue.
    kev_cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")
    kev_groups: dict[tuple[str, str], list[tuple[dict[str, Any], list[str]]]] = defaultdict(list)
    for item in kev.get("items") or []:
        cve = item.get("id")
        version = item.get("dateAdded") or ""
        if not state.was_seen("kev", cve, version):
            new_kev += 1
        state.mark("kev", cve, version)
        if (item.get("dateAdded") or "") < kev_cutoff:
            continue
        vendor = (item.get("vendor") or "").lower()
        product = (item.get("product") or "").lower()
        if "windows" in product and "microsoft" in vendor:
            continue
        text = " ".join([item.get("vendor") or "", item.get("product") or "", item.get("name") or "", item.get("description") or ""])
        hits = keyword_hits(text, keywords_for_nvd, limit=6)
        app_hits = [hit for hit in hits if hit not in _OS_GENERIC and not hit.isdigit()]
        if not app_hits:
            continue
        kev_groups[(vendor, product)].append((item, app_hits))

    kev_candidates: list[dict[str, Any]] = []
    for entries in kev_groups.values():
        entries.sort(key=lambda pair: pair[0].get("dateAdded") or "", reverse=True)
        primary, hits = entries[0]
        cves = [pair[0]["id"] for pair in entries]
        matched_apps = _matched_apps(hits, apps)
        evidence = [
            f"本机关键字命中：{', '.join(hits)}",
            f"本机已装应用：{', '.join(matched_apps)}" if matched_apps else "本机已装软件中未找到同名应用",
            f"同一产品共 {len(entries)} 个 KEV 条目，最新加入 {primary.get('dateAdded') or ''}",
            f"KEV CVE：{', '.join(cves[:8])}" + ("…" if len(cves) > 8 else ""),
        ]
        remediation = primary.get("requiredAction") or "按 CISA 要求升级或缓解。"
        lowered_apps = " ".join(matched_apps).lower()
        if "microsoft edge" in lowered_apps:
            remediation = "打开 Microsoft Edge → 设置 → 关于 Microsoft Edge，安装最新版本；或运行 winget upgrade Microsoft.Edge。"
        elif "google chrome" in lowered_apps:
            remediation = "打开 Chrome → 设置 → 关于 Chrome，安装最新版本。"
        elif "mozilla firefox" in lowered_apps:
            remediation = "打开 Firefox → 帮助 → 关于 Firefox，安装最新版本。"
        kev_candidates.append(
            _new_finding(
                primary["id"],
                id=primary["id"],
                sources=["kev"],
                category="app",
                action="verify",
                severity="High",
                kev=True,
                title=primary.get("name") or primary["id"],
                summary=clip(primary.get("description") or "", 600),
                evidence=evidence,
                cves=cves,
                url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                remediation=remediation,
                reason="CISA 已知被利用漏洞，且与本机应用关键字匹配。",
                confidence="medium",
            )
        )

    for finding in sorted(kev_candidates, key=_score_finding, reverse=True)[:20]:
        _merge(store, finding)

    # 5) Dependency vulnerabilities from OSV, grouped by package+version.
    new_deps = 0
    osv_groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in osv.get("items") or []:
        package = item.get("package") or ""
        installed = item.get("version") or ""
        ecosystem = (item.get("ecosystem") or "").lower()
        manifest = item.get("manifest") or ""
        item_key = f"OSV:{item.get('id')}:{package}:{installed}"
        item_version = f"{installed}->{','.join(item.get('fixed') or [])}"
        if not state.was_seen("osv", item_key, item_version):
            new_deps += 1
        state.mark("osv", item_key, item_version)
        group_key = (ecosystem, package.lower(), installed)
        group = osv_groups.setdefault(
            group_key,
            {
                "ecosystem": ecosystem,
                "package": package,
                "installed": installed,
                "cves": [],
                "osvIds": [],
                "severity": "Unknown",
                "fixed": [],
                "manifests": [],
                "summaries": [],
                "references": [],
            },
        )
        cve = item.get("cve") or item.get("id") or ""
        if cve and cve not in group["cves"]:
            group["cves"].append(cve)
        if item.get("id") and item["id"] not in group["osvIds"]:
            group["osvIds"].append(item["id"])
        if severity_rank(item.get("severity")) > severity_rank(group["severity"]):
            group["severity"] = (item.get("severity") or "Unknown").title()
        for fixed in item.get("fixed") or []:
            if fixed not in group["fixed"]:
                group["fixed"].append(fixed)
        if manifest and manifest not in group["manifests"]:
            group["manifests"].append(manifest)
        summary = item.get("summary") or item.get("details") or ""
        if summary and summary not in group["summaries"]:
            group["summaries"].append(summary)
        for reference in item.get("references") or []:
            if reference and reference not in group["references"]:
                group["references"].append(reference)

    osv_findings: list[dict[str, Any]] = []
    for group in osv_groups.values():
        package = group["package"]
        installed = group["installed"]
        ecosystem = group["ecosystem"]
        fixed = sorted(group["fixed"])
        manifests = group["manifests"]
        is_project = bool(manifests)
        action = "patch_soon" if (is_project and fixed) else "verify"
        if ecosystem == "npm":
            remediation = f"npm install {package}@{fixed[-1]}" if fixed else f"升级 {package}"
        elif ecosystem == "pypi":
            remediation = f"pip install -U {package}=={fixed[-1]}" if fixed else f"升级 {package}"
        elif ecosystem == "go":
            remediation = f"go get {package}@{fixed[-1]}" if fixed else f"升级 {package}"
        else:
            remediation = f"升级 {package} 到 {fixed[-1]}" if fixed else f"升级 {package}"
        if not is_project:
            remediation = "该包来自全局运行时环境；升级前确认兼容性，建议在虚拟环境中升级。 " + remediation
        summary = group["summaries"][0] if group["summaries"] else ""
        if len(group["cves"]) > 1:
            summary = (summary + f" 同一版本共 {len(group['cves'])} 个漏洞。").strip()
        osv_findings.append(
            _new_finding(
                f"OSV:{package}:{installed}",
                id=group["cves"][0] if group["cves"] else (group["osvIds"][0] if group["osvIds"] else package),
                sources=["osv"],
                category="dependency",
                action=action,
                severity=group["severity"],
                title=f"{package} {installed}：{len(group['cves']) or 1} 个依赖漏洞",
                summary=clip(summary, 600),
                evidence=[
                    f"依赖：{package} {installed}",
                    f"来源：{', '.join(manifests) if manifests else '全局 Python/npm 环境'}",
                    f"修复版本：{', '.join(fixed) if fixed else '未提供'}",
                    f"CVE/OSV：{', '.join((group['cves'] + group['osvIds'])[:8])}",
                ],
                fixed=fixed,
                package=package,
                installedVersion=installed,
                manifest=manifests[0] if manifests else "",
                url=group["references"][0] if group["references"] else "",
                remediation=remediation,
                reason=(
                    "OSV 按精确版本匹配到项目清单中的依赖。"
                    if is_project
                    else "OSV 按精确版本匹配到全局运行时包；它不是项目清单里的直接依赖，升级前需确认兼容性。"
                ),
                confidence="high",
            )
        )

    max_deps = max(5, int(config.get("max_deps") or 20))
    for finding in sorted(osv_findings, key=_score_finding, reverse=True)[:max_deps]:
        _merge(store, finding)

    findings = sorted(store.values(), key=lambda item: (_score_finding(item), item["id"]), reverse=True)
    max_verify = max(10, int(config.get("max_verify") or 40))
    verify_findings = [finding for finding in findings if finding["action"] == "verify"]
    for finding in verify_findings[max_verify:]:
        finding["action"] = "watch"
        finding["reason"] = (
            (finding.get("reason") or "")
            + " 本次待复核条目超过上限，已降级为观察；可在数据文件中继续查看。"
        ).strip()
    findings.sort(key=lambda item: (_score_finding(item), item["id"]), reverse=True)
    counts = {key: 0 for key in ("act_now", "patch_soon", "verify", "watch", "no_action")}
    for finding in findings:
        counts[finding["action"]] = counts.get(finding["action"], 0) + 1

    if counts["act_now"]:
        risk = "critical"
    elif counts["patch_soon"]:
        risk = "elevated"
    elif counts["verify"]:
        risk = "review"
    else:
        risk = "calm"

    feed_status = {
        "nvd": {"status": nvd.get("status"), "error": nvd.get("error"), "count": len(nvd.get("items") or []), "new": new_nvd},
        "kev": {"status": kev.get("status"), "error": kev.get("error"), "count": len(kev.get("items") or []), "new": new_kev},
        "msrc": {"status": msrc.get("status"), "error": msrc.get("error"), "count": len(msrc.get("items") or []), "new": new_msrc, "release": msrc_release},
        "osv": {"status": osv.get("status"), "error": osv.get("error"), "count": len(osv.get("items") or []), "new": new_deps, "queried": osv.get("queried", 0)},
    }

    return {
        "findings": findings,
        "counts": counts,
        "risk": risk,
        "osStatus": os_status,
        "windows": {
            "name": windows.get("os", {}).get("name"),
            "caption": windows.get("os", {}).get("caption"),
            "build": windows.get("os", {}).get("build"),
            "version": windows.get("os", {}).get("version"),
            "wuaOk": wua_ok,
            "wuaError": windows.get("wuaError"),
            "missingUpdates": missing_updates,
            "missingKbs": sorted(missing_kbs),
            "hotfixCount": len(hotfixes),
            "hotfixes": (windows.get("hotfixes") or [])[:40],
            "appCount": len(apps),
        },
        "feeds": feed_status,
        "inventory": {
            "apps": apps[:120],
            "appxPackages": appx_packages[:100],
            "packages": (projects.get("packages") or [])[:200],
            "manifests": projects.get("manifests") or [],
        },
        "stats": {
            "newNvd": new_nvd,
            "newKev": new_kev,
            "newMsrc": new_msrc,
            "newDeps": new_deps,
            "findings": len(findings),
        },
        "baseline": bool(getattr(state, "first_run", False)),
        "actionLabels": _ACTION_LABEL,
    }
