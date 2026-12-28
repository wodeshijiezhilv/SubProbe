from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


PURITY_ORDER = {"S": 5, "A": 4, "B": 3, "C": 2, "D": 1, "U": 0}

PURITY_LABELS = {
    "S": "S·原生住宅",
    "A": "A·优质ISP",
    "B": "B·干净机房",
    "C": "C·普通机房",
    "D": "D·高危脏IP",
    "U": "U·未知",
}


@dataclass
class Node:
    id: str
    name: str
    protocol: str  # vmess, vless, ss, trojan, hysteria2, tuic
    server: str
    port: int
    raw_uri: str = ""
    params: Dict[str, Any] = field(default_factory=dict)
    source_sub: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SiteRule:
    name: str
    url: str
    method: str = "GET"
    expect_status: List[int] = field(default_factory=lambda: [200, 204, 301, 302, 303, 307, 308])
    block_keywords: List[str] = field(default_factory=list)
    allow_keywords: List[str] = field(default_factory=list)
    redirect_block_patterns: List[str] = field(default_factory=list)
    cf_detect: bool = True
    enabled: bool = True
    short_tag: str = ""  # e.g. GPT, Cla, Gem, Grk, Mus
    is_ai: bool = True

    def tag(self) -> str:
        return self.short_tag or self.name[:3]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "SiteRule":
        return cls(
            name=str(d.get("name", "")).strip(),
            url=str(d.get("url", "")).strip(),
            method=str(d.get("method", "GET")).upper(),
            expect_status=list(d.get("expect_status", [200, 204, 301, 302, 303, 307, 308])),
            block_keywords=[str(x).lower() for x in d.get("block_keywords", [])],
            allow_keywords=[str(x).lower() for x in d.get("allow_keywords", [])],
            redirect_block_patterns=[str(x).lower() for x in d.get("redirect_block_patterns", [])],
            cf_detect=bool(d.get("cf_detect", True)),
            enabled=bool(d.get("enabled", True)),
            short_tag=str(d.get("short_tag", "")),
            is_ai=bool(d.get("is_ai", True)),
        )


@dataclass
class SiteResult:
    site_name: str
    short_tag: str
    status: str  # ok, cf_challenge, geo_blocked, http_err, net_err
    http_code: int = 0
    latency_ms: int = 0
    detail: str = ""

    @property
    def passed(self) -> bool:
        return self.status == "ok"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PurityInfo:
    ip: str = ""
    country_code: str = ""
    country_name: str = ""
    city: str = ""
    asn: str = ""
    org: str = ""
    ip_type: str = "unknown"  # isp, business, hosting, unknown
    is_datacenter: Optional[bool] = None
    is_proxy: Optional[bool] = None
    is_vpn: Optional[bool] = None
    is_abuser: Optional[bool] = None
    abuser_score: float = -1.0  # 0.0 ~ 1.0 if available
    grade: str = "U"  # S, A, B, C, D, U
    grade_label: str = "U·未知"
    source: str = ""
    checked_at: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NodeProbeResult:
    node: Node
    alive: bool = False
    latency_ms: int = -1
    speed_mbps: float = 0.0
    speed_source: str = ""
    speed_error: str = ""
    purity: PurityInfo = field(default_factory=PurityInfo)
    sites: Dict[str, SiteResult] = field(default_factory=dict)
    score: float = 0.0
    display_name: str = ""
    tested_at: float = 0.0
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node": self.node.to_dict(),
            "alive": self.alive,
            "latency_ms": self.latency_ms,
            "speed_mbps": round(self.speed_mbps, 2),
            "speed_source": self.speed_source,
            "speed_error": self.speed_error,
            "purity": self.purity.to_dict(),
            "sites": {k: v.to_dict() for k, v in self.sites.items()},
            "score": round(self.score, 2),
            "display_name": self.display_name,
            "tested_at": self.tested_at,
            "error": self.error,
        }
