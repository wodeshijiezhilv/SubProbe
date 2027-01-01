from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from aiohttp.test_utils import AioHTTPTestCase

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.config_store import ConfigStore, auto_detect_core_paths
from src.core_runner import build_singbox_config, build_xray_config
from src.models import Node, NodeProbeResult, PurityInfo, SiteResult, SiteRule
from src.parsers import (
    export_base64_sub,
    export_clash_yaml,
    parse_subscription_content,
)
from src.pipeline import ScanEngine, compute_node_score, format_display_name
from src.purity import PurityCache, compute_purity_grade
from src.site_probes import classify_site_response
from src.updater import (
    UpdateCheckResult,
    download_and_verify_update,
    is_newer_version,
    normalize_repo_slug,
    parse_comparable_version,
    parse_expected_sha256,
    safe_extract_zip,
    select_release_assets,
)
from src.web_server import create_web_app


SAMPLE_VMESS = "vmess://" + base64.b64encode(
    json.dumps(
        {
            "v": "2",
            "ps": "日本01",
            "add": "jp.example.com",
            "port": "443",
            "id": "11111111-1111-1111-1111-111111111111",
            "aid": "0",
            "net": "ws",
            "host": "jp.example.com",
            "path": "/ws",
            "tls": "tls",
            "sni": "jp.example.com",
        }
    ).encode("utf-8")
).decode("ascii")

SAMPLE_VLESS_REALITY = (
    "vless://22222222-2222-2222-2222-222222222222@us.example.com:443"
    "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com"
    "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=12ab&type=tcp#美国Reality"
)

SAMPLE_SS = "ss://" + base64.b64encode(b"aes-256-gcm:secretpass").decode("ascii") + "@sg.example.com:8388#新加坡SS"
SAMPLE_TROJAN = "trojan://trojanpass@uk.example.com:443?sni=uk.example.com&type=tcp#英国Trojan"
SAMPLE_HY2 = "hysteria2://hy2pass@de.example.com:8443?sni=de.example.com&insecure=1#德国HY2"
SAMPLE_INFO = "trojan://x@1.1.1.1:443#剩余流量：98GB"


class TestParsersAndCoreSchemas(unittest.TestCase):
    def test_parse_base64_and_filter_info_nodes(self):
        raw = "\n".join([SAMPLE_VMESS, SAMPLE_VLESS_REALITY, SAMPLE_SS, SAMPLE_TROJAN, SAMPLE_HY2, SAMPLE_INFO])
        b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        nodes = parse_subscription_content(b64, source_sub="test", exclude_keywords=["剩余流量"])
        self.assertEqual(len(nodes), 5)
        protos = {n.protocol for n in nodes}
        self.assertEqual(protos, {"vmess", "vless", "ss", "trojan", "hysteria2"})

        # Round-trip base64 export with renamed tag
        exported = export_base64_sub([(nodes[0], "[JP·A|GPT|80M] 日本01")])
        reparsed = parse_subscription_content(exported)
        self.assertEqual(len(reparsed), 1)
        self.assertEqual(reparsed[0].name, "[JP·A|GPT|80M] 日本01")

        # Clash YAML export + re-parse
        clash_yaml = export_clash_yaml([(n, n.name) for n in nodes])
        reparsed_clash = parse_subscription_content(clash_yaml)
        self.assertEqual(len(reparsed_clash), 5)

    def test_double_encoded_ws_path_and_early_data(self):
        uri = (
            "vless://11111111-1111-1111-1111-111111111111@cf.example.com:443"
            "?encryption=none&security=tls&sni=cf.example.com&fp=chrome&type=ws"
            "&host=cf.example.com&path=%252F%253Fed%253D2048#CF_ED"
        )
        nodes = parse_subscription_content(uri)
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].params["ws_path"], "/?ed=2048")
        cfg, _ = build_singbox_config([(nodes[0], 29200)])
        tr = cfg["outbounds"][0]["transport"]
        self.assertEqual(tr["path"], "/")
        self.assertEqual(tr["max_early_data"], 2048)
        self.assertEqual(tr["early_data_header_name"], "Sec-WebSocket-Protocol")

    def test_real_singbox_and_xray_schema_validation(self):
        raw = "\n".join([SAMPLE_VMESS, SAMPLE_VLESS_REALITY, SAMPLE_SS, SAMPLE_TROJAN, SAMPLE_HY2])
        nodes = parse_subscription_content(raw)
        cores = auto_detect_core_paths(ROOT)

        if cores["sing_box"]:
            cfg, mapping = build_singbox_config([(n, 29000 + i) for i, n in enumerate(nodes)])
            self.assertEqual(len(mapping), 5)
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
                json.dump(cfg, f)
                p = Path(f.name)
            try:
                r = subprocess.run([cores["sing_box"], "check", "-c", str(p)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, msg=f"sing-box check failed: {r.stderr}")
            finally:
                p.unlink(missing_ok=True)

        if cores["xray"]:
            cfg, mapping = build_xray_config([(n, 29100 + i) for i, n in enumerate(nodes)])
            self.assertEqual(len(mapping), 4)  # vmess/vless/ss/trojan
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
                json.dump(cfg, f)
                p = Path(f.name)
            try:
                r = subprocess.run([cores["xray"], "run", "-test", "-c", str(p)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, msg=f"xray test failed: {r.stderr}")
            finally:
                p.unlink(missing_ok=True)


class TestPurityAndSiteProbes(unittest.TestCase):
    def test_purity_grades(self):
        s_grade, _ = compute_purity_grade(
            PurityInfo(ip="1.2.3.4", ip_type="isp", is_datacenter=False, is_proxy=False, is_vpn=False, is_abuser=False, abuser_score=0.0005)
        )
        self.assertEqual(s_grade, "S")

        a_grade, _ = compute_purity_grade(
            PurityInfo(ip="1.2.3.5", ip_type="business", is_datacenter=False, is_proxy=False, is_vpn=False, is_abuser=False, abuser_score=0.005)
        )
        self.assertEqual(a_grade, "A")

        b_grade, _ = compute_purity_grade(
            PurityInfo(ip="1.2.3.6", ip_type="hosting", is_datacenter=True, is_proxy=False, is_vpn=False, is_abuser=False, abuser_score=0.002)
        )
        self.assertEqual(b_grade, "B")

        c_grade, _ = compute_purity_grade(
            PurityInfo(ip="1.2.3.7", ip_type="hosting", is_datacenter=True, is_proxy=True, is_vpn=True, is_abuser=False, abuser_score=0.01)
        )
        self.assertEqual(c_grade, "C")

        d_grade, _ = compute_purity_grade(
            PurityInfo(ip="1.2.3.8", ip_type="hosting", is_datacenter=True, is_abuser=True, abuser_score=0.25)
        )
        self.assertEqual(d_grade, "D")

    def test_purity_cache_sqlite(self):
        with tempfile.TemporaryDirectory() as td:
            cache = PurityCache(Path(td) / "cache.db", ttl_hours=24)
            info = PurityInfo(ip="8.8.8.8", country_code="US", grade="B", grade_label="B·干净机房")
            cache.put(info)
            got = cache.get("8.8.8.8")
            self.assertIsNotNone(got)
            self.assertEqual(got.grade, "B")

    def test_site_classification_cf_vs_geo_vs_ok(self):
        claude = SiteRule(
            name="Claude",
            short_tag="Cla",
            url="https://claude.ai/login",
            expect_status=[200, 302],
            block_keywords=["unavailable in your region"],
            cf_detect=True,
        )
        r_cf = classify_site_response(
            claude, True, 403, "https://claude.ai/login",
            "<html><title>Just a moment...</title></html>",
            {"server": "cloudflare", "cf-mitigated": "challenge"}, 120
        )
        self.assertEqual(r_cf.status, "cf_challenge")
        self.assertFalse(r_cf.passed)

        r_geo = classify_site_response(
            claude, True, 200, "https://claude.ai/login",
            "Sorry, Claude is unavailable in your region.",
            {"server": "cloudflare"}, 95
        )
        self.assertEqual(r_geo.status, "geo_blocked")

        r_ok = classify_site_response(
            claude, True, 200, "https://claude.ai/login",
            "<html>Sign in to Claude</html>",
            {"server": "cloudflare"}, 88
        )
        self.assertEqual(r_ok.status, "ok")
        self.assertTrue(r_ok.passed)


class TestWebServerAndSubscriptions(AioHTTPTestCase):
    async def get_application(self):
        self._td = tempfile.TemporaryDirectory()
        self.store = ConfigStore(Path(self._td.name) / "config.json")
        self.engine = ScanEngine(self.store)

        # Seed two synthetic probe results
        n1 = parse_subscription_content(SAMPLE_VMESS)[0]
        n2 = parse_subscription_content(SAMPLE_TROJAN)[0]
        r1 = NodeProbeResult(
            node=n1,
            alive=True,
            latency_ms=85,
            speed_mbps=75.0,
            purity=PurityInfo(ip="1.1.1.1", country_code="JP", grade="A", grade_label="A·优质ISP"),
            sites={
                "Claude": SiteResult("Claude", "Cla", "ok", 200, 120),
                "Gemini": SiteResult("Gemini", "Gem", "ok", 200, 110),
            },
        )
        r1.score = compute_node_score(r1)
        r1.display_name = format_display_name(r1, self.store.config["rename"], self.store.get_site_rules())

        r2 = NodeProbeResult(
            node=n2,
            alive=True,
            latency_ms=210,
            speed_mbps=8.0,
            purity=PurityInfo(ip="2.2.2.2", country_code="UK", grade="C", grade_label="C·普通机房"),
            sites={
                "Claude": SiteResult("Claude", "Cla", "cf_challenge", 403, 180),
                "Gemini": SiteResult("Gemini", "Gem", "ok", 200, 150),
            },
        )
        r2.score = compute_node_score(r2)
        r2.display_name = format_display_name(r2, self.store.config["rename"], self.store.get_site_rules())

        self.engine.results = [r1, r2]
        return create_web_app(self.store, self.engine, start_background_update_check=False)

    async def tearDownAsync(self):
        await super().tearDownAsync()
        self._td.cleanup()

    async def test_endpoints(self):
        # Dashboard HTML
        resp = await self.client.get("/")
        self.assertEqual(resp.status, 200)
        text = await resp.text()
        self.assertIn("SubProbe", text)

        # /api/status
        st = await (await self.client.get("/api/status")).json()
        self.assertFalse(st["running"])

        # /sub/all -> 2 nodes
        sub_all = await (await self.client.get("/sub/all?format=plain")).text()
        self.assertEqual(len([l for l in sub_all.splitlines() if l.strip()]), 2)

        # /sub/pure -> only r1 (A grade)
        sub_pure = await (await self.client.get("/sub/pure?format=plain")).text()
        self.assertEqual(len([l for l in sub_pure.splitlines() if l.strip()]), 1)

        # /sub/site/Claude -> only r1 (r2 got CF 403!)
        sub_claude = await (await self.client.get("/sub/site/Claude?format=plain")).text()
        lines = [l for l in sub_claude.splitlines() if l.strip()]
        self.assertEqual(len(lines), 1)

        # /sub/site/Gemini -> both r1 & r2
        sub_gem = await (await self.client.get("/sub/site/Gemini?format=plain")).text()
        self.assertEqual(len([l for l in sub_gem.splitlines() if l.strip()]), 2)

        # /sub/all?format=clash -> valid YAML
        sub_clash = await (await self.client.get("/sub/all?format=clash")).text()
        self.assertIn("proxies:", sub_clash)

        # /api/selected + /sub/selected + /api/export (plain + csv)
        r1_id = self.engine.results[0].node.id
        sel_resp = await (await self.client.post("/api/selected", json={"ids": [r1_id]})).json()
        self.assertEqual(sel_resp["count"], 1)

        sub_sel = await (await self.client.get("/sub/selected?format=plain")).text()
        self.assertEqual(len([l for l in sub_sel.splitlines() if l.strip()]), 1)

        exp_plain = await (await self.client.post("/api/export", json={"ids": [r1_id], "format": "plain"})).text()
        self.assertTrue(exp_plain.startswith("vmess://"))

        exp_csv = await (await self.client.post("/api/export", json={"ids": [r1_id], "format": "csv"})).text()
        self.assertIn("纯净度等级", exp_csv)
        self.assertIn("A·优质ISP", exp_csv)

        # Verify top save button placement & GitHub update UI/APIs
        self.assertIn('id="configTopActions"', text)
        self.assertIn('id="btnSaveConfig"', text)
        self.assertIn('id="btnCheckUpdate"', text)
        self.assertIn('id="updateModal"', text)
        # Save button should appear before tab-nodes (in top .tabs bar), not at bottom of tab-config
        self.assertLess(text.index('id="btnSaveConfig"'), text.index('id="tab-nodes"'))

        upd_st = await (await self.client.get("/api/update/status")).json()
        self.assertEqual(upd_st["github_repo"], "wodeshijiezhilv/SubProbe")
        self.assertFalse(upd_st["notify_update"])

        prefs_resp = await (
            await self.client.post(
                "/api/update/prefs",
                json={"github_repo": "https://github.com/wodeshijiezhilv/SubProbe.git", "auto_check": False},
            )
        ).json()
        self.assertEqual(prefs_resp["github_repo"], "wodeshijiezhilv/SubProbe")
        self.assertFalse(prefs_resp["auto_check"])

        fake_release = UpdateCheckResult(
            has_update=True,
            current_version="0.2.1",
            latest_version="0.3.0",
            tag_name="v0.3.0",
            release_name="SubProbe v0.3.0",
            release_notes="- 新增 GitHub 检查更新",
            html_url="https://github.com/wodeshijiezhilv/SubProbe/releases/tag/v0.3.0",
            repo_slug="wodeshijiezhilv/SubProbe",
            used_source="GitHub 直连",
            zip_url="https://github.com/wodeshijiezhilv/SubProbe/releases/download/v0.3.0/SubProbe-v0.3.0-win64.zip",
            zip_name="SubProbe-v0.3.0-win64.zip",
            zip_size=12345678,
            checksum_url="https://github.com/wodeshijiezhilv/SubProbe/releases/download/v0.3.0/SHA256SUMS.txt",
            checksum_name="SHA256SUMS.txt",
        )
        with mock.patch("src.updater.check_latest_release", return_value=fake_release):
            chk_resp = await (
                await self.client.post("/api/update/check", json={"github_repo": "wodeshijiezhilv/SubProbe"})
            ).json()
            self.assertTrue(chk_resp["notify_update"])
            self.assertEqual(chk_resp["result"]["latest_version"], "0.3.0")

        skip_resp = await (await self.client.post("/api/update/skip", json={"version": "v0.3.0"})).json()
        self.assertEqual(skip_resp["skipped_version"], "0.3.0")
        self.assertFalse(skip_resp["notify_update"])

        # Verify paste-to-probe UI and /api/scan-nodes endpoint
        self.assertIn('id="pasteNodesInput"', text)
        self.assertIn('id="btnPasteClip"', text)
        self.assertIn('id="btnPasteScanFast"', text)
        self.assertIn('id="pasteResultBox"', text)

        bad_scan = await self.client.post("/api/scan-nodes", json={"text": "not-a-node-link"})
        self.assertEqual(bad_scan.status, 400)
        bad_json = await bad_scan.json()
        self.assertFalse(bad_json["ok"])

        # Mock run_scan so we verify parsing, exclude_keywords bypass, and merge behavior offline
        captured: dict = {}

        async def fake_run_scan(skip_speedtest=False, custom_nodes=None, merge_with_existing=False):
            captured["skip_speedtest"] = skip_speedtest
            captured["custom_nodes"] = custom_nodes
            captured["merge_with_existing"] = merge_with_existing
            # Simulate merging the pasted node into existing 2 results
            if custom_nodes:
                self.engine.state["last_custom_ids"] = [n.id for n in custom_nodes]
                extra = [
                    NodeProbeResult(
                        node=n,
                        alive=True,
                        latency_ms=42,
                        purity=PurityInfo(ip="9.9.9.9", country_code="US", grade="S", grade_label="S·原生住宅"),
                        score=95.0,
                        display_name=f"[US·S] {n.name}",
                    )
                    for n in custom_nodes
                ]
                if merge_with_existing:
                    merged = {r.node.id: r for r in self.engine.results}
                    for item in extra:
                        merged[item.node.id] = item
                    self.engine.results = list(merged.values())
                else:
                    self.engine.results = extra
            return self.engine.results

        # Include a node whose name contains "官网" to ensure manually pasted nodes aren't filtered out
        manual_info_like = "trojan://pass123@manual.example.com:443?sni=manual.example.com#官网备用节点"
        with mock.patch.object(self.engine, "run_scan", side_effect=fake_run_scan):
            ok_scan = await self.client.post(
                "/api/scan-nodes",
                json={"text": f"{SAMPLE_VLESS_REALITY}\n{manual_info_like}", "skip_speedtest": True, "merge": True},
            )
            self.assertEqual(ok_scan.status, 200)
            ok_json = await ok_scan.json()
            self.assertTrue(ok_json["ok"])
            self.assertEqual(ok_json["count"], 2)
            self.assertEqual(len(ok_json["node_ids"]), 2)
            # Let the background task finish
            if self.engine._task:
                await self.engine._task

        self.assertTrue(captured["skip_speedtest"])
        self.assertTrue(captured["merge_with_existing"])
        self.assertEqual(len(captured["custom_nodes"]), 2)
        # Existing 2 results + 2 newly pasted nodes = 4 results preserved via merge
        self.assertEqual(len(self.engine.results), 4)

    async def test_custom_scan_merge_and_replace_engine(self):
        pasted = parse_subscription_content(SAMPLE_VLESS_REALITY, source_sub="手动粘贴")

        class _FakeRunner:
            core_used = "sing-box"

            def __init__(self, nodes, **_kw):
                self._nodes = nodes

            async def __aenter__(self):
                return {n.id: "socks5://127.0.0.1:29999" for n in self._nodes}

            async def __aexit__(self, *args):
                return False

        fake_purity = PurityInfo(ip="8.8.4.4", country_code="US", grade="S", grade_label="S·原生住宅")
        fake_sites = {"Claude": SiteResult("Claude", "Cla", "ok", 200, 90)}

        with (
            mock.patch("src.pipeline.CoreBatchRunner", _FakeRunner),
            mock.patch("src.pipeline.probe_connectivity", return_value=(True, 55, "")),
            mock.patch("src.pipeline.fetch_egress_ip", return_value=("8.8.4.4", "US")),
            mock.patch("src.pipeline.query_ip_purity", return_value=fake_purity),
            mock.patch("src.pipeline.probe_sites_for_node", return_value=fake_sites),
        ):
            # Merge into existing 2 seeded results -> 3 total, last_custom_ids records pasted id
            res_merged = await self.engine.run_scan(
                skip_speedtest=True,
                custom_nodes=pasted,
                merge_with_existing=True,
            )
            self.assertEqual(len(res_merged), 3)
            self.assertEqual(self.engine.state["last_custom_ids"], [pasted[0].id])

            # Replace mode -> only the 1 pasted node remains
            res_replaced = await self.engine.run_scan(
                skip_speedtest=True,
                custom_nodes=pasted,
                merge_with_existing=False,
            )
            self.assertEqual(len(res_replaced), 1)
            self.assertEqual(res_replaced[0].node.id, pasted[0].id)
            self.assertEqual(res_replaced[0].purity.grade, "S")


class TestGitHubUpdater(unittest.TestCase):
    def test_repo_and_version_helpers(self):
        self.assertEqual(normalize_repo_slug("wodeshijiezhilv/SubProbe"), "wodeshijiezhilv/SubProbe")
        self.assertEqual(
            normalize_repo_slug("https://github.com/wodeshijiezhilv/SubProbe.git"),
            "wodeshijiezhilv/SubProbe",
        )
        self.assertEqual(normalize_repo_slug("OWNER/SubProbe"), "")
        self.assertEqual(parse_comparable_version("v0.2.1"), (0, 2, 1, 0))
        self.assertTrue(is_newer_version("v0.3.0", "0.2.1"))
        self.assertFalse(is_newer_version("v0.2.1", "0.2.1"))
        self.assertFalse(is_newer_version("0.2.0", "0.2.1"))

    def test_select_release_assets_and_checksum_parsing(self):
        assets = [
            {"name": "SubProbe-sidecar-win64.zip", "browser_download_url": "https://example/sidecar.zip"},
            {"name": "SubProbe-win64.zip", "browser_download_url": "https://example/generic.zip"},
            {"name": "SubProbe-v0.3.0-win64.zip", "browser_download_url": "https://example/v030.zip"},
            {"name": "manifest.json", "browser_download_url": "https://example/manifest.json"},
            {"name": "SHA256SUMS.txt", "browser_download_url": "https://example/SHA256SUMS.txt"},
        ]
        sel = select_release_assets(assets)
        self.assertEqual(sel.zip_asset["name"], "SubProbe-v0.3.0-win64.zip")
        self.assertEqual(sel.checksum_asset["name"], "SHA256SUMS.txt")

        digest = "a" * 64
        sums_txt = f"\ufeff{digest}  *SubProbe-v0.3.0-win64.zip\r\n"
        self.assertEqual(parse_expected_sha256(sums_txt, "SubProbe-v0.3.0-win64.zip", "SHA256SUMS.txt"), digest)

        manifest_txt = json.dumps(
            {
                "packages": [
                    {
                        "id": "subprobe",
                        "filename": "SubProbe-v0.3.0-win64.zip",
                        "sha256": digest,
                        "urls": ["https://github.com/wodeshijiezhilv/SubProbe/releases/latest/download/SubProbe-win64.zip"],
                    }
                ]
            }
        )
        self.assertEqual(parse_expected_sha256(manifest_txt, "SubProbe-v0.3.0-win64.zip", "manifest.json"), digest)
        self.assertEqual(parse_expected_sha256(manifest_txt, "SubProbe-win64.zip", "manifest.json"), digest)

    def test_safe_extract_zip_and_fail_closed_sha256(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            good_zip = td_path / "good.zip"
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("SubProbe/SubProbe.exe", b"MZ-fake")
                zf.writestr("SubProbe/readme.txt", b"ok")
            extracted = safe_extract_zip(good_zip, td_path / "stage_ok", required_file="SubProbe.exe")
            self.assertTrue((extracted / "SubProbe.exe").is_file())

            evil_zip = td_path / "evil.zip"
            with zipfile.ZipFile(evil_zip, "w") as zf:
                zf.writestr("../escape.txt", b"bad")
            with self.assertRaises(RuntimeError):
                safe_extract_zip(evil_zip, td_path / "stage_evil", required_file="SubProbe.exe")

            payload = b"subprobe-zip-bytes"
            good_sha = hashlib.sha256(payload).hexdigest()
            upd = UpdateCheckResult(
                has_update=True,
                current_version="0.2.1",
                latest_version="0.3.0",
                tag_name="v0.3.0",
                release_name="v0.3.0",
                release_notes="",
                html_url="https://github.com/wodeshijiezhilv/SubProbe/releases/tag/v0.3.0",
                repo_slug="wodeshijiezhilv/SubProbe",
                zip_url="https://github.com/wodeshijiezhilv/SubProbe/releases/download/v0.3.0/SubProbe-v0.3.0-win64.zip",
                zip_name="SubProbe-v0.3.0-win64.zip",
                checksum_url="https://github.com/wodeshijiezhilv/SubProbe/releases/download/v0.3.0/SHA256SUMS.txt",
                checksum_name="SHA256SUMS.txt",
            )

            def fake_dl(url, dest_path, **kwargs):
                dest_path.write_bytes(payload)
                return "GitHub 直连"

            with mock.patch("src.updater.http_get_bytes", return_value=(f"{good_sha}  SubProbe-v0.3.0-win64.zip\n".encode(), "GitHub 直连")):
                with mock.patch("src.updater.http_download_file", side_effect=fake_dl):
                    out = download_and_verify_update(upd, td_path / "work_ok")
                    self.assertTrue(out.is_file())

            bad_sha = "b" * 64
            with mock.patch("src.updater.http_get_bytes", return_value=(f"{bad_sha}  SubProbe-v0.3.0-win64.zip\n".encode(), "GitHub 直连")):
                with mock.patch("src.updater.http_download_file", side_effect=fake_dl):
                    with self.assertRaises(RuntimeError):
                        download_and_verify_update(upd, td_path / "work_bad")


if __name__ == "__main__":
    unittest.main()
