from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .http_client import stream_download_speed


async def run_anti403_speedtest(
    proxy: str,
    sources: List[Dict[str, Any]],
    timeout: float = 12.0,
) -> Tuple[float, str, str]:
    """Run speedtest across multiple CDN sources with automatic fallback on 403/429/5xx.

    Returns (speed_mbps, source_name, error_summary).
    """
    errors: List[str] = []
    for src in sources:
        name = str(src.get("name") or "CDN")
        url = str(src.get("url") or "").strip()
        if not url:
            continue
        max_bytes = int(src.get("max_bytes") or 10 * 1024 * 1024)
        mbps, status, err = await stream_download_speed(
            url=url,
            proxy=proxy,
            max_bytes=max_bytes,
            timeout=timeout,
        )
        if mbps > 0.0:
            return mbps, name, ""
        errors.append(f"{name}:{err or f'HTTP {status}'}")
    return 0.0, "", " | ".join(errors[:3])
