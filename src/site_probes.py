from __future__ import annotations

import asyncio
from typing import Dict, List

from .http_client import http_request
from .models import SiteResult, SiteRule


CF_MARKERS = (
    "just a moment...",
    "cf-browser-verification",
    "attention required! | cloudflare",
    "__cf_chl_",
    "checking your browser before accessing",
    "cf-error-details",
    "challenge-platform",
)


def classify_site_response(
    rule: SiteRule,
    ok: bool,
    status: int,
    final_url: str,
    body: str,
    headers: Dict[str, str],
    latency_ms: int,
    error: str = "",
) -> SiteResult:
    """Accurately classify probe response into: ok / cf_challenge / geo_blocked / http_err / net_err."""
    if not ok:
        return SiteResult(
            site_name=rule.name,
            short_tag=rule.tag(),
            status="net_err",
            http_code=0,
            latency_ms=latency_ms,
            detail=error or "连接失败/超时",
        )

    low_body = (body or "").lower()
    low_url = (final_url or "").lower()

    # 1) Redirect block patterns
    for pat in rule.redirect_block_patterns:
        if pat and pat in low_url:
            return SiteResult(
                site_name=rule.name,
                short_tag=rule.tag(),
                status="geo_blocked",
                http_code=status,
                latency_ms=latency_ms,
                detail=f"重定向至限制页 ({pat})",
            )

    # 2) Explicit geo/policy block keywords
    for kw in rule.block_keywords:
        if kw and kw in low_body:
            return SiteResult(
                site_name=rule.name,
                short_tag=rule.tag(),
                status="geo_blocked",
                http_code=status,
                latency_ms=latency_ms,
                detail=f"命中封锁特征: {kw}",
            )

    # 3) Cloudflare WAF / Bot challenge detection (do NOT misreport 403 as ok!)
    if rule.cf_detect:
        cf_mitigated = headers.get("cf-mitigated", "").lower() == "challenge"
        has_cf_marker = any(m in low_body for m in CF_MARKERS)
        is_cf_server = "cloudflare" in headers.get("server", "").lower()
        if cf_mitigated or (status in (403, 503) and (has_cf_marker or is_cf_server)):
            return SiteResult(
                site_name=rule.name,
                short_tag=rule.tag(),
                status="cf_challenge",
                http_code=status,
                latency_ms=latency_ms,
                detail=f"CF风控/人机验证 (HTTP {status})",
            )

    # 4) Expected HTTP status check
    if rule.expect_status and status not in rule.expect_status:
        return SiteResult(
            site_name=rule.name,
            short_tag=rule.tag(),
            status="http_err",
            http_code=status,
            latency_ms=latency_ms,
            detail=f"异常状态码 HTTP {status}",
        )

    # 5) Required allow keywords (if configured)
    if rule.allow_keywords:
        if not any(kw in low_body for kw in rule.allow_keywords if kw):
            return SiteResult(
                site_name=rule.name,
                short_tag=rule.tag(),
                status="geo_blocked",
                http_code=status,
                latency_ms=latency_ms,
                detail="未包含可用特征",
            )

    return SiteResult(
        site_name=rule.name,
        short_tag=rule.tag(),
        status="ok",
        http_code=status,
        latency_ms=latency_ms,
        detail=f"HTTP {status} ({latency_ms}ms)",
    )


async def probe_site(proxy: str, rule: SiteRule, timeout: float = 8.0) -> SiteResult:
    r = await http_request(
        url=rule.url,
        method=rule.method,
        proxy=proxy,
        timeout=timeout,
        max_bytes=96 * 1024,
        allow_redirects=True,
        impersonate_chrome=True,
    )
    return classify_site_response(
        rule=rule,
        ok=r.ok,
        status=r.status,
        final_url=r.url,
        body=r.text,
        headers=r.headers,
        latency_ms=r.latency_ms,
        error=r.error,
    )


async def probe_sites_for_node(
    proxy: str,
    rules: List[SiteRule],
    timeout: float = 8.0,
) -> Dict[str, SiteResult]:
    enabled = [r for r in rules if r.enabled]
    if not enabled:
        return {}
    results = await asyncio.gather(*(probe_site(proxy, rule, timeout=timeout) for rule in enabled))
    return {res.site_name: res for res in results}
