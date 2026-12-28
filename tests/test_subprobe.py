from __future__ import annotations

import asyncio
import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
        return create_web_app(self.store, self.engine)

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


if __name__ == "__main__":
    unittest.main()
