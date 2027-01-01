from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List

from .models import SiteRule


def get_app_dir() -> Path:
    """Return the runtime base directory (works both in source and PyInstaller --onedir)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def default_site_rules() -> List[Dict[str, Any]]:
    return [
        {
            "name": "ChatGPT",
            "short_tag": "GPT",
            "url": "https://chatgpt.com/",
            "method": "GET",
            "expect_status": [200, 301, 302, 307, 308],
            "block_keywords": [
                "unsupported_country",
                "not available in your country",
                "openai's services are not available",
                "sorry, you have been blocked",
                "access denied",
            ],
            "allow_keywords": [],
            "redirect_block_patterns": ["unsupported_country", "/auth/unsupported"],
            "cf_detect": True,
            "enabled": True,
            "is_ai": True,
        },
        {
            "name": "OpenAI-API",
            "short_tag": "OAI",
            "url": "https://api.openai.com/v1/models",
            "method": "GET",
            "expect_status": [200, 401],
            "block_keywords": ["unsupported_country", "unsupported_country_region_territory", "not available in your country", "vpn", "blocked"],
            "allow_keywords": ["missing bearer", "invalid_request_error", "object"],
            "redirect_block_patterns": [],
            "cf_detect": True,
            "enabled": True,
            "is_ai": True,
        },
        {
            "name": "Claude-API",
            "short_tag": "CAPI",
            "url": "https://api.anthropic.com/v1/messages",
            "method": "GET",
            "expect_status": [200, 400, 401, 405],
            "block_keywords": ["request not allowed", "unavailable in your region", "not available in your country"],
            "allow_keywords": ["method not allowed", "authentication_error", "invalid_request_error"],
            "redirect_block_patterns": [],
            "cf_detect": True,
            "enabled": True,
            "is_ai": True,
        },
        {
            "name": "Google-API",
            "short_tag": "GAPI",
            "url": "https://generativelanguage.googleapis.com/v1beta/models",
            "method": "GET",
            "expect_status": [200, 400, 401, 403],
            "block_keywords": ["user location is not supported", "not available in your country", "unsupported country"],
            "allow_keywords": ["permission_denied", "api_key", "unregistered", "models"],
            "redirect_block_patterns": [],
            "cf_detect": False,
            "enabled": True,
            "is_ai": True,
        },
        {
            "name": "Antigravity",
            "short_tag": "AGY",
            "url": "https://antigravity.google/",
            "method": "GET",
            "expect_status": [200, 301, 302, 307, 308],
            "block_keywords": ["not available in your country", "not supported in your country", "unsupported country"],
            "allow_keywords": [],
            "redirect_block_patterns": ["unsupported"],
            "cf_detect": False,
            "enabled": True,
            "is_ai": True,
        },
        {
            "name": "OpenCode",
            "short_tag": "OC",
            "url": "https://opencode.ai/",
            "method": "GET",
            "expect_status": [200, 301, 302, 307, 308],
            "block_keywords": ["not available in your country", "unsupported country", "access denied"],
            "allow_keywords": [],
            "redirect_block_patterns": [],
            "cf_detect": True,
            "enabled": True,
            "is_ai": True,
        },
        {
            "name": "Claude",
            "short_tag": "Cla",
            "url": "https://claude.ai/login",
            "method": "GET",
            "expect_status": [200, 301, 302, 307, 308],
            "block_keywords": [
                "claude is currently unavailable in your region",
                "app unavailable",
                "unavailable in your country",
                "sorry, you have been blocked",
            ],
            "allow_keywords": [],
            "redirect_block_patterns": ["/unavailable"],
            "cf_detect": True,
            "enabled": True,
            "is_ai": True,
        },
        {
            "name": "Gemini",
            "short_tag": "Gem",
            "url": "https://gemini.google.com/",
            "method": "GET",
            "expect_status": [200, 301, 302, 307, 308],
            "block_keywords": [
                "not supported in your country",
                "isn't available in your country",
                "not available in your country",
                "unsupported country",
                "gemini isn’t currently supported in your country",
            ],
            "allow_keywords": [],
            "redirect_block_patterns": ["/faq", "unsupported"],
            "cf_detect": False,
            "enabled": True,
            "is_ai": True,
        },
        {
            "name": "Grok",
            "short_tag": "Grk",
            "url": "https://grok.com/",
            "method": "GET",
            "expect_status": [200, 301, 302, 307, 308],
            "block_keywords": [
                "not available in your country",
                "unsupported country",
                "access denied",
            ],
            "allow_keywords": [],
            "redirect_block_patterns": [],
            "cf_detect": True,
            "enabled": True,
            "is_ai": True,
        },
        {
            "name": "Perplexity",
            "short_tag": "Pplx",
            "url": "https://www.perplexity.ai/",
            "method": "GET",
            "expect_status": [200, 301, 302, 307, 308],
            "block_keywords": ["sorry, you have been blocked", "not available in your region"],
            "allow_keywords": [],
            "redirect_block_patterns": [],
            "cf_detect": True,
            "enabled": False,
            "is_ai": True,
        },
        {
            "name": "Muse",
            "short_tag": "Mus",
            "url": "https://www.muse.ai/",
            "method": "GET",
            "expect_status": [200, 301, 302, 307, 308],
            "block_keywords": ["not available in your country", "access denied"],
            "allow_keywords": [],
            "redirect_block_patterns": [],
            "cf_detect": True,
            "enabled": True,
            "is_ai": True,
        },
        {
            "name": "GitHub",
            "short_tag": "GH",
            "url": "https://github.com/",
            "method": "GET",
            "expect_status": [200, 301, 302],
            "block_keywords": [],
            "allow_keywords": [],
            "redirect_block_patterns": [],
            "cf_detect": False,
            "enabled": True,
            "is_ai": False,
        },
    ]


def default_speed_sources() -> List[Dict[str, Any]]:
    return [
        {
            "name": "AppleCDN",
            "url": "https://mensura.cdn-apple.com/api/v1/gm/large",
            "max_bytes": 6 * 1024 * 1024,
        },
        {
            "name": "CacheFly",
            "url": "https://cachefly.cachefly.net/10mb.test",
            "max_bytes": 6 * 1024 * 1024,
        },
        {
            "name": "Hetzner",
            "url": "https://ash-speed.hetzner.com/100MB.bin",
            "max_bytes": 6 * 1024 * 1024,
        },
        {
            "name": "GoogleCDN",
            "url": "https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi",
            "max_bytes": 6 * 1024 * 1024,
        },
        {
            "name": "Cloudflare",
            "url": "https://speed.cloudflare.com/__down?bytes=6291456",
            "max_bytes": 6 * 1024 * 1024,
        },
    ]


def auto_detect_core_paths(app_dir: Path) -> Dict[str, str]:
    """Locate sing-box.exe and xray.exe from local bundle or common install directories."""
    candidates_sb = [
        app_dir / "bin" / "sing-box.exe",
        app_dir / "bin" / "sing_box" / "sing-box.exe",
        app_dir / "core" / "sing-box.exe",
        Path(r"D:\v2rayN-windows-64\bin\sing_box\sing-box.exe"),
        Path(r"C:\v2rayN-windows-64\bin\sing_box\sing-box.exe"),
    ]
    candidates_xr = [
        app_dir / "bin" / "xray.exe",
        app_dir / "bin" / "xray" / "xray.exe",
        app_dir / "core" / "xray.exe",
        Path(r"D:\v2rayN-windows-64\bin\xray\xray.exe"),
        Path(r"C:\v2rayN-windows-64\bin\xray\xray.exe"),
    ]

    sb = next((str(p) for p in candidates_sb if p.is_file()), shutil.which("sing-box") or "")
    xr = next((str(p) for p in candidates_xr if p.is_file()), shutil.which("xray") or "")
    return {"sing_box": sb, "xray": xr}


def default_config(app_dir: Path) -> Dict[str, Any]:
    cores = auto_detect_core_paths(app_dir)
    return {
        "server": {
            "host": "127.0.0.1",
            "port": 18080,
            "auto_scan_interval_minutes": 0,  # 0 = manual only; e.g. 360 = every 6h
        },
        "core": {
            "preferred": "auto",  # auto | sing-box | xray
            "sing_box_path": cores["sing_box"],
            "xray_path": cores["xray"],
            "base_port": 24000,
        },
        "subscriptions": [
            # {"name": "主机场", "url": "https://example.com/sub", "enabled": True, "use_proxy": False}
        ],
        "fetch_proxy": "",  # Optional proxy for fetching subscription URLs, e.g. "http://127.0.0.1:10808"
        "scan": {
            "batch_size": 25,
            "stage1_timeout_sec": 7.0,
            "stage1_concurrency": 25,
            "site_timeout_sec": 10.0,
            "site_concurrency": 10,
            "enable_purity": True,
            "purity_cache_hours": 24,
            "enable_speedtest": True,
            "speedtest_concurrency": 4,
            "speedtest_timeout_sec": 10.0,
            "speedtest_max_nodes": 0,  # 0 = 全部存活节点都测速
            "max_latency_ms": 6000,
            "min_speed_mbps_fast": 15.0,
            "exclude_keywords": ["剩余流量", "过期时间", "套餐到期", "官网", "重置", "到期"],
        },
        "speed_sources": default_speed_sources(),
        "site_rules": default_site_rules(),
        "rename": {
            "enabled": True,
            "include_country": True,
            "include_purity": True,
            "include_ai_tags": True,
            "include_speed": True,
        },
        "update": {
            "github_repo": "wodeshijiezhilv/SubProbe",
            "auto_check": True,
            "skipped_version": "",
            "last_check_ts": 0,
        },
    }


class ConfigStore:
    def __init__(self, config_path: Path | None = None):
        self.app_dir = get_app_dir()
        self.config_path = config_path or (self.app_dir / "config.json")
        self.data_dir = self.app_dir / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.config: Dict[str, Any] = self.load()

    def _deep_merge(self, base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
        out = dict(base)
        for k, v in override.items():
            if isinstance(v, dict) and isinstance(out.get(k), dict):
                out[k] = self._deep_merge(out[k], v)
            else:
                out[k] = v
        return out

    def load(self) -> Dict[str, Any]:
        defaults = default_config(self.app_dir)
        if not self.config_path.exists():
            self.save(defaults)
            return defaults
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            merged = self._deep_merge(defaults, raw)
            # Refresh auto-detected core paths if stored path is empty or missing on this machine
            detected = auto_detect_core_paths(self.app_dir)
            if not merged["core"].get("sing_box_path") or not Path(merged["core"]["sing_box_path"]).is_file():
                if detected["sing_box"]:
                    merged["core"]["sing_box_path"] = detected["sing_box"]
            if not merged["core"].get("xray_path") or not Path(merged["core"]["xray_path"]).is_file():
                if detected["xray"]:
                    merged["core"]["xray_path"] = detected["xray"]
            return merged
        except Exception:
            return defaults

    def save(self, new_config: Dict[str, Any] | None = None) -> Dict[str, Any]:
        if new_config is not None:
            self.config = self._deep_merge(default_config(self.app_dir), new_config)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps(self.config, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return self.config

    def get_site_rules(self) -> List[SiteRule]:
        return [
            SiteRule.from_dict(r)
            for r in self.config.get("site_rules", [])
            if r.get("name") and r.get("url")
        ]
