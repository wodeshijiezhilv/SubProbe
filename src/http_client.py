from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

try:
    from curl_cffi.requests import AsyncSession as CurlAsyncSession
    HAS_CURL_CFFI = True
except Exception:
    CurlAsyncSession = None  # type: ignore
    HAS_CURL_CFFI = False

import httpx


@dataclass
class HttpResp:
    ok: bool
    status: int = 0
    url: str = ""
    text: str = ""
    headers: Dict[str, str] = None  # type: ignore
    latency_ms: int = 0
    error: str = ""

    def __post_init__(self):
        if self.headers is None:
            self.headers = {}


async def http_request(
    url: str,
    method: str = "GET",
    proxy: Optional[str] = None,
    timeout: float = 8.0,
    max_bytes: int = 128 * 1024,
    allow_redirects: bool = True,
    impersonate_chrome: bool = True,
    extra_headers: Optional[Dict[str, str]] = None,
) -> HttpResp:
    """Async HTTP request using curl_cffi (Chrome TLS fingerprint) with httpx fallback."""
    t0 = time.perf_counter()
    headers = dict(extra_headers or {})

    if HAS_CURL_CFFI and impersonate_chrome:
        try:
            proxies = {"http": proxy, "https": proxy} if proxy else None
            async with CurlAsyncSession(impersonate="chrome", verify=False) as s:
                resp = await s.request(
                    method=method,
                    url=url,
                    proxies=proxies,
                    timeout=timeout,
                    allow_redirects=allow_redirects,
                    headers=headers,
                )
                ms = int((time.perf_counter() - t0) * 1000)
                raw = resp.content[:max_bytes] if resp.content else b""
                text = raw.decode("utf-8", errors="replace")
                hdrs = {k.lower(): str(v) for k, v in resp.headers.items()}
                return HttpResp(
                    ok=True,
                    status=int(resp.status_code),
                    url=str(resp.url),
                    text=text,
                    headers=hdrs,
                    latency_ms=ms,
                )
        except Exception as e:
            ms = int((time.perf_counter() - t0) * 1000)
            return HttpResp(ok=False, latency_ms=ms, error=str(e)[:200])

    # Fallback: httpx (supports socks5h via socksio)
    try:
        if "user-agent" not in {k.lower() for k in headers}:
            headers["User-Agent"] = (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            )
        # httpx accepts socks5:// (dns remote by default in httpx+socksio)
        hx_proxy = proxy.replace("socks5h://", "socks5://") if proxy else None
        async with httpx.AsyncClient(
            proxy=hx_proxy,
            timeout=timeout,
            follow_redirects=allow_redirects,
            verify=False,
        ) as client:
            r = await client.request(method, url, headers=headers)
            ms = int((time.perf_counter() - t0) * 1000)
            text = r.content[:max_bytes].decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            return HttpResp(
                ok=True,
                status=int(r.status_code),
                url=str(r.url),
                text=text,
                headers=hdrs,
                latency_ms=ms,
            )
    except Exception as e:
        ms = int((time.perf_counter() - t0) * 1000)
        return HttpResp(ok=False, latency_ms=ms, error=str(e)[:200])


async def stream_download_speed(
    url: str,
    proxy: str,
    max_bytes: int = 10 * 1024 * 1024,
    timeout: float = 12.0,
) -> Tuple[float, int, str]:
    """Download up to max_bytes through proxy and return (mbps, http_status, error).

    Uses curl_cffi with Chrome TLS impersonation to avoid Cloudflare 403 WAF false positives.
    """
    headers = {"Range": f"bytes=0-{max_bytes - 1}"}
    if HAS_CURL_CFFI:
        try:
            proxies = {"http": proxy, "https": proxy}
            async with CurlAsyncSession(impersonate="chrome", verify=False) as s:
                resp = await s.get(
                    url,
                    proxies=proxies,
                    timeout=timeout,
                    headers=headers,
                    stream=True,
                    allow_redirects=True,
                )
                status = int(resp.status_code)
                if status not in (200, 206):
                    await resp.aclose()
                    return 0.0, status, f"HTTP {status}"

                total = 0
                t_start = time.perf_counter()
                t_first = 0.0
                async for chunk in resp.aiter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    now = time.perf_counter()
                    if t_first == 0.0:
                        t_first = now
                    total += len(chunk)
                    if total >= max_bytes or (now - t_start) >= timeout:
                        break
                await resp.aclose()

                elapsed = max(time.perf_counter() - (t_first or t_start), 0.05)
                if total < 32 * 1024:
                    return 0.0, status, f"数据量过小({total}B)"
                mbps = (total * 8.0) / (elapsed * 1_000_000.0)
                return round(mbps, 2), status, ""
        except Exception as e:
            return 0.0, 0, str(e)[:160]

    # Fallback: httpx streaming
    try:
        hx_proxy = proxy.replace("socks5h://", "socks5://")
        async with httpx.AsyncClient(
            proxy=hx_proxy,
            timeout=timeout,
            follow_redirects=True,
            verify=False,
        ) as client:
            async with client.stream("GET", url, headers=headers) as resp:
                status = int(resp.status_code)
                if status not in (200, 206):
                    return 0.0, status, f"HTTP {status}"
                total = 0
                t_start = time.perf_counter()
                t_first = 0.0
                async for chunk in resp.aiter_bytes(chunk_size=65536):
                    if not chunk:
                        continue
                    now = time.perf_counter()
                    if t_first == 0.0:
                        t_first = now
                    total += len(chunk)
                    if total >= max_bytes or (now - t_start) >= timeout:
                        break
                elapsed = max(time.perf_counter() - (t_first or t_start), 0.05)
                if total < 32 * 1024:
                    return 0.0, status, f"数据量过小({total}B)"
                mbps = (total * 8.0) / (elapsed * 1_000_000.0)
                return round(mbps, 2), status, ""
    except Exception as e:
        return 0.0, 0, str(e)[:160]
