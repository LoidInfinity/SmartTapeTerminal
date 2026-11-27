from __future__ import annotations

import copy
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from vulnwatch.engines import triage
from vulnwatch.inventory import projects
from vulnwatch.inventory.windows import _app_keywords
from vulnwatch.report import render


class FakeState:
    def __init__(self, first_run: bool = True):
        self.first_run = first_run
        self.seen: set[tuple[str, str, str]] = set()

    def was_seen(self, kind: str, key: str, version: str | None = None) -> bool:
        return (kind, key, str(version or "")) in self.seen

    def mark(self, kind: str, key: str, version: str | None = None) -> None:
        self.seen.add((kind, key, str(version or "")))


def today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def inventory(missing: list[dict] | None = None) -> dict:
    return {
        "windows": {
            "os": {"name": "Windows 11", "build": "26200", "version": "10.0.26200"},
            "wuaOk": True,
            "wuaError": None,
            "hotfixes": [{"id": "KB111", "installedOn": "2026-11-01"}],
            "missingUpdates": missing or [],
            "apps": [
                {"name": "Google Chrome", "version": "120.0", "publisher": "Google"},
                {"name": "Python 3.13.1", "version": "3.13.1", "publisher": "Python"},
            ],
            "keywords": ["windows", "google chrome", "chrome", "python"],
            "appKeywords": ["google chrome", "chrome", "python"],
        }
    }


def feeds() -> dict:
    return {
        "nvd": {
            "status": "ok",
            "items": [
                {
                    "id": "CVE-2026-0001",
                    "title": "Google Chrome RCE",
                    "summary": "Google Chrome before 121 allows remote code execution.",
                    "cvss": 9.8,
                    "severity": "Critical",
                    "cpes": [],
                    "published": "2026-11-25T00:00:00Z",
                    "lastModified": "2026-11-25T00:00:00Z",
                },
                {
                    "id": "CVE-2026-0002",
                    "title": "Azure Event Grid issue",
                    "summary": "Azure Event Grid has an issue.",
                    "cvss": 10.0,
                    "severity": "Critical",
                    "cpes": [],
                    "published": "2026-11-25T00:00:00Z",
                    "lastModified": "2026-11-25T00:00:00Z",
                },
            ],
        },
        "kev": {
            "status": "ok",
            "items": [
                {
                    "id": "CVE-2026-0001",
                    "vendor": "Google",
                    "product": "Chrome",
                    "name": "Google Chrome RCE",
                    "dateAdded": today(),
                    "description": "Google Chrome RCE",
                    "requiredAction": "Update Chrome.",
                },
                {
                    "id": "CVE-2016-0001",
                    "vendor": "Microsoft",
                    "product": "Edge",
                    "name": "Old Edge issue",
                    "dateAdded": "2016-01-01",
                    "description": "Old Edge issue",
                    "requiredAction": "Update.",
                },
            ],
        },
        "msrc": {
            "status": "ok",
            "release": "2026-Nov",
            "items": [
                {
                    "id": "CVE-2026-0001",
                    "title": "Windows Chrome-adjacent issue",
                    "kbs": ["KB999"],
                    "products": ["Windows 11 Version 25H2 for x64-based Systems"],
                    "severity": "Critical",
                    "cvss": 9.8,
                },
                {
                    "id": "CVE-2026-0003",
                    "title": "Already installed",
                    "kbs": ["KB111"],
                    "products": ["Windows 11 Version 25H2 for x64-based Systems"],
                    "severity": "Important",
                    "cvss": 8.0,
                },
                {
                    "id": "CVE-2026-0004",
                    "title": "Not in WUA",
                    "kbs": ["KB777"],
                    "products": ["Windows 11 Version 25H2 for x64-based Systems"],
                    "severity": "Important",
                    "cvss": 8.0,
                },
            ],
            "kbToCves": {"KB999": ["CVE-2026-0001"], "KB111": [], "KB777": []},
        },
        "osv": {
            "status": "ok",
            "items": [
                {
                    "id": "GHSA-test",
                    "cve": "CVE-2026-9999",
                    "summary": "lodash issue",
                    "details": "lodash prototype pollution",
                    "severity": "High",
                    "fixed": ["4.17.21"],
                    "package": "lodash",
                    "version": "4.17.20",
                    "ecosystem": "npm",
                    "manifest": "package-lock.json",
                    "references": ["https://osv.dev/GHSA-test"],
                }
            ],
        },
    }


class TriageTests(unittest.TestCase):
    def test_missing_kev_becomes_act_now(self):
        data = triage.build(
            inventory(missing=[{"title": "Cumulative", "kbs": ["KB999"], "severity": "Critical", "rebootRequired": True}]),
            {"packages": [], "manifests": []},
            feeds(),
            FakeState(first_run=True),
            {"max_verify": 40, "max_candidates": 30},
        )
        by_id = {item["id"]: item for item in data["findings"]}
        self.assertEqual(by_id["CVE-2026-0001"]["action"], "act_now")
        self.assertIn("wua", by_id["CVE-2026-0001"]["sources"])
        self.assertTrue(by_id["CVE-2026-0001"]["kev"])
        self.assertEqual(data["osStatus"], "updates_missing")

    def test_current_host_downgrades_msrc_kb_to_watch(self):
        data = triage.build(
            inventory(missing=[]),
            {"packages": [], "manifests": []},
            feeds(),
            FakeState(first_run=True),
            {"max_verify": 40, "max_candidates": 30},
        )
        by_id = {item["id"]: item for item in data["findings"]}
        self.assertEqual(data["osStatus"], "up_to_date")
        self.assertEqual(by_id["CVE-2026-0004"]["action"], "watch")
        self.assertEqual(by_id["CVE-2026-0003"]["action"], "no_action")
        self.assertEqual(by_id["CVE-2026-0001"]["action"], "verify")

    def test_generic_azure_does_not_become_candidate(self):
        data = triage.build(
            inventory(missing=[]),
            {"packages": [], "manifests": []},
            feeds(),
            FakeState(first_run=True),
            {"max_verify": 40, "max_candidates": 30},
        )
        ids = {item["id"] for item in data["findings"]}
        self.assertNotIn("CVE-2026-0002", ids)

    def test_osv_fixed_becomes_patch_soon(self):
        data = triage.build(
            inventory(missing=[]),
            {"packages": [], "manifests": []},
            feeds(),
            FakeState(first_run=True),
            {"max_verify": 40, "max_candidates": 30},
        )
        osv = [item for item in data["findings"] if item["category"] == "dependency"]
        self.assertEqual(len(osv), 1)
        self.assertEqual(osv[0]["action"], "patch_soon")
        self.assertIn("npm install lodash@4.17.21", osv[0]["remediation"])

    def test_store_component_fixed_version_is_no_action(self):
        host = inventory(missing=[])
        host["windows"]["appxPackages"] = [
            {"name": "Microsoft.RawImageExtension", "version": "2.5.42.0"}
        ]
        feed = copy.deepcopy(feeds())
        feed["msrc"]["items"].append(
            {
                "id": "CVE-2026-0005",
                "title": "Raw Image Extension RCE",
                "kbs": [],
                "fixedBuilds": ["2.5.42.0"],
                "products": ["Raw Image Extension on Windows 11 version 25H2"],
                "severity": "Important",
                "cvss": 8.8,
            }
        )
        data = triage.build(
            host,
            {"packages": [], "manifests": []},
            feed,
            FakeState(first_run=True),
            {"max_verify": 40, "max_candidates": 30},
        )
        by_id = {item["id"]: item for item in data["findings"]}
        self.assertEqual(by_id["CVE-2026-0005"]["action"], "no_action")
        self.assertIn("2.5.42.0", " ".join(by_id["CVE-2026-0005"]["evidence"]))

    def test_old_kev_is_baselined_on_first_run(self):
        data = triage.build(
            inventory(missing=[]),
            {"packages": [], "manifests": []},
            feeds(),
            FakeState(first_run=True),
            {"max_verify": 40, "max_candidates": 30},
        )
        ids = {item["id"] for item in data["findings"]}
        self.assertNotIn("CVE-2016-0001", ids)


class KeywordTests(unittest.TestCase):
    def test_generic_names_are_dropped(self):
        self.assertEqual(_app_keywords("Advanced System Optimizer"), [])
        self.assertEqual(_app_keywords("Microsoft Update Health Tools"), [])
        self.assertEqual(_app_keywords("AMD User Experience Program Installer"), [])

    def test_brand_alias_survives(self):
        keywords = _app_keywords("Google Chrome")
        self.assertIn("google chrome", keywords)
        self.assertIn("chrome", keywords)
        self.assertEqual(_app_keywords("Visual Studio Code"), ["visual studio code"])

    def test_short_edge_alias_is_not_used(self):
        keywords = _app_keywords("Microsoft Edge")
        self.assertIn("microsoft edge", keywords)
        self.assertNotIn("edge", keywords)


class ProjectInventoryTests(unittest.TestCase):
    def test_package_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package-lock.json").write_text(
                json.dumps(
                    {
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"name": "demo", "version": "1.0.0"},
                            "node_modules/lodash": {"version": "4.17.20"},
                            "node_modules/@scope/pkg": {"version": "2.0.0"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            result = projects.collect([root])
            names = {(p["ecosystem"], p["name"], p["version"]) for p in result["packages"]}
            self.assertIn(("npm", "lodash", "4.17.20"), names)
            self.assertIn(("npm", "@scope/pkg", "2.0.0"), names)


class RenderTests(unittest.TestCase):
    def test_dashboard_has_no_unresolved_placeholders(self):
        data = triage.build(
            inventory(missing=[]),
            {"packages": [], "manifests": []},
            feeds(),
            FakeState(first_run=True),
            {"max_verify": 40, "max_candidates": 30},
        )
        payload = {
            "runId": "test",
            "generatedAtLocal": "now",
            "risk": data["risk"],
            "osStatus": data["osStatus"],
            "counts": data["counts"],
            "windows": data["windows"],
            "findings": data["findings"],
            "feeds": data["feeds"],
            "stats": data["stats"],
            "inventory": data["inventory"],
        }
        html = render.render_dashboard(payload, served=False)
        for marker in ("__RISK__", "__FINDINGS__", "__DATA_JSON__", "__OS_NAME__"):
            self.assertNotIn(marker, html)
        self.assertIn("VulnWatch", html)


if __name__ == "__main__":
    unittest.main()
