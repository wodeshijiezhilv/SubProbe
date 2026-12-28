from __future__ import annotations

import ipaddress
import json
import sqlite3
import time
from pathlib import Path
from typing import Dict, Optional, Tuple

from .http_client import http_request
from .models import PURITY_LABELS, PurityInfo


def _valid_ip(s: str) -> str:
    s = s.strip()
    try:
        return str(ipaddress.ip_address(s))
    except Exception:
        return ""


async def fetch_egress_ip(proxy: str, timeout: float = 6.0) -> Tuple[str, str]:
    """Multi-source egress IP lookup through proxy. Returns (ip, country_code_hint)."""
    # 1) Cloudflare trace: ultra fast, rarely rate-limited, returns both ip and loc
    r = await http_request("https://www.cloudflare.com/cdn-cgi/trace", proxy=proxy, timeout=timeout, max_bytes=4096)
    if r.ok and r.status == 200 and "ip=" in r.text:
        kv = {}
        for line in r.text.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        ip = _valid_ip(kv.get("ip", ""))
        if ip:
            return ip, kv.get("loc", "").upper()

    # 2) ipify
    r2 = await http_request("https://api.ipify.org?format=text", proxy=proxy, timeout=timeout, max_bytes=256)
    if r2.ok and r2.status == 200:
        ip = _valid_ip(r2.text)
        if ip:
            return ip, ""

    # 3) icanhazip
    r3 = await http_request("https://icanhazip.com/", proxy=proxy, timeout=timeout, max_bytes=256)
    if r3.ok and r3.status == 200:
        ip = _valid_ip(r3.text)
        if ip:
            return ip, ""

    # 4) ip-api.com (also gives countryCode)
    r4 = await http_request(
        "http://ip-api.com/json/?fields=status,query,countryCode",
        proxy=proxy,
        timeout=timeout,
        max_bytes=1024,
    )
    if r4.ok and r4.status == 200:
        try:
            d = json.loads(r4.text)
            ip = _valid_ip(d.get("query", ""))
            if ip:
                return ip, str(d.get("countryCode", "")).upper()
        except Exception:
            pass

    return "", ""


def compute_purity_grade(info: PurityInfo) -> Tuple[str, str]:
    """Compute S / A / B / C / D purity grade from IP intelligence attributes."""
    if not info.ip:
        return "U", PURITY_LABELS["U"]

    ip_type = (info.ip_type or "unknown").lower()
    is_dc = bool(info.is_datacenter)
    is_proxy = bool(info.is_proxy)
    is_vpn = bool(info.is_vpn)
    is_abuser = bool(info.is_abuser)
    score = info.abuser_score  # -1 if unavailable, else 0.0 .. 1.0

    # D: confirmed abuser / high risk score / heavily flagged
    if is_abuser or (score >= 0.05):
        return "D", PURITY_LABELS["D"]

    # S: genuine residential / ISP, not datacenter, not proxy/vpn, very clean abuser_score
    if ip_type == "isp" and not is_dc and not is_proxy and not is_vpn and (score < 0 or score <= 0.002):
        return "S", PURITY_LABELS["S"]

    # A: ISP or business/education, non-datacenter (or very clean business ISP)
    if ip_type in ("isp", "business", "education") and not is_dc and not is_proxy:
        return "A", PURITY_LABELS["A"]

    # B: Clean datacenter / hosting (not flagged as public proxy/vpn/abuser, low score)
    if not is_proxy and not is_vpn and (score < 0 or score <= 0.01):
        return "B", PURITY_LABELS["B"]

    # C: Datacenter with proxy/vpn tag or moderate risk
    return "C", PURITY_LABELS["C"]


class PurityCache:
    """SQLite cache for IP purity lookups (avoids hitting external APIs repeatedly)."""

    def __init__(self, db_path: Path, ttl_hours: int = 24):
        self.db_path = db_path
        self.ttl_sec = max(1, ttl_hours) * 3600
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ip_purity_cache (
                    ip TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    checked_at REAL NOT NULL
                )
                """
            )
            conn.commit()

    def get(self, ip: str) -> Optional[PurityInfo]:
        now = time.time()
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT payload, checked_at FROM ip_purity_cache WHERE ip = ?", (ip,)
            ).fetchone()
        if not row:
            return None
        payload, checked_at = row
        if now - float(checked_at) > self.ttl_sec:
            return None
        try:
            d = json.loads(payload)
            return PurityInfo(**d)
        except Exception:
            return None

    def put(self, info: PurityInfo) -> None:
        if not info.ip:
            return
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ip_purity_cache (ip, payload, checked_at)
                VALUES (?, ?, ?)
                """,
                (info.ip, json.dumps(info.to_dict(), ensure_ascii=False), info.checked_at or time.time()),
            )
            conn.commit()


def _parse_abuser_score(raw) -> float:
    if raw is None:
        return -1.0
    if isinstance(raw, (int, float)):
        return float(raw)
    s = str(raw).strip()
    if not s:
        return -1.0
    # ipapi.is returns e.g. "0.0012 (Low)"
    token = s.split()[0]
    try:
        return float(token)
    except Exception:
        return -1.0


async def query_ip_purity(
    ip: str,
    country_hint: str = "",
    cache: Optional[PurityCache] = None,
    direct_proxy: Optional[str] = None,
    timeout: float = 8.0,
) -> PurityInfo:
    """Query IP purity intelligence directly (not through node) with SQLite caching."""
    if not ip:
        return PurityInfo()

    if cache is not None:
        cached = cache.get(ip)
        if cached is not None:
            return cached

    info = PurityInfo(ip=ip, country_code=country_hint, checked_at=time.time())

    # Source 1: api.ipapi.is (rich datacenter/isp/vpn/proxy/abuser_score)
    r = await http_request(
        f"https://api.ipapi.is/?q={ip}",
        proxy=direct_proxy or None,
        timeout=timeout,
        max_bytes=16384,
        impersonate_chrome=False,
    )
    if r.ok and r.status == 200:
        try:
            d = json.loads(r.text)
            if "error" not in d:
                loc = d.get("location") or {}
                asn = d.get("asn") or {}
                comp = d.get("company") or {}
                info.country_code = str(loc.get("country_code") or country_hint or "").upper()
                info.country_name = str(loc.get("country") or "")
                info.city = str(loc.get("city") or "")
                info.asn = f"AS{asn.get('asn')}" if asn.get("asn") else ""
                info.org = str(comp.get("name") or asn.get("org") or "")
                info.ip_type = str(comp.get("type") or asn.get("type") or "unknown").lower()
                info.is_datacenter = bool(d.get("is_datacenter", False))
                info.is_proxy = bool(d.get("is_proxy", False))
                info.is_vpn = bool(d.get("is_vpn", False))
                info.is_abuser = bool(d.get("is_abuser", False))
                info.abuser_score = _parse_abuser_score(comp.get("abuser_score") or asn.get("abuser_score"))
                info.source = "ipapi.is"
                info.grade, info.grade_label = compute_purity_grade(info)
                if cache is not None:
                    cache.put(info)
                return info
        except Exception:
            pass

    # Source 2 fallback: ip-api.com (gives hosting & proxy flags)
    r2 = await http_request(
        f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,org,as,proxy,hosting&lang=zh-CN",
        proxy=direct_proxy or None,
        timeout=timeout,
        max_bytes=4096,
        impersonate_chrome=False,
    )
    if r2.ok and r2.status == 200:
        try:
            d = json.loads(r2.text)
            if d.get("status") == "success":
                info.country_code = str(d.get("countryCode") or country_hint or "").upper()
                info.country_name = str(d.get("country") or "")
                info.city = str(d.get("city") or "")
                info.asn = str(d.get("as") or "").split()[0] if d.get("as") else ""
                info.org = str(d.get("isp") or d.get("org") or "")
                hosting = bool(d.get("hosting", False))
                proxy_flag = bool(d.get("proxy", False))
                info.is_datacenter = hosting
                info.is_proxy = proxy_flag
                info.is_vpn = proxy_flag
                info.is_abuser = False
                info.ip_type = "hosting" if hosting else "isp"
                info.source = "ip-api.com"
                info.grade, info.grade_label = compute_purity_grade(info)
                if cache is not None:
                    cache.put(info)
                return info
        except Exception:
            pass

    # Fallback minimal grade if both APIs unreachable
    info.grade, info.grade_label = "U", PURITY_LABELS["U"]
    return info
