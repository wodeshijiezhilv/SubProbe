from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, quote, unquote, urlparse

import yaml

from .models import Node


def _b64decode_str(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    if pad:
        s += "=" * pad
    return base64.b64decode(s).decode("utf-8", errors="replace")


def _b64encode_str(s: str) -> str:
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def _node_id(protocol: str, server: str, port: int, params: Dict[str, Any]) -> str:
    key = json.dumps(
        {
            "p": protocol,
            "s": server,
            "pt": port,
            "u": params.get("uuid") or params.get("password") or "",
            "n": params.get("network", ""),
            "wp": params.get("ws_path", ""),
            "sni": params.get("sni", ""),
        },
        sort_keys=True,
    )
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]


def _clean_path(raw: str, default: str = "/") -> str:
    """Recursively unquote double/triple URL-encoded paths like '%252F%253Fed%253D2048' -> '/?ed=2048'."""
    s = (raw or "").strip()
    if not s:
        return default
    for _ in range(3):
        dec = unquote(s)
        if dec == s:
            break
        s = dec
    if s and not s.startswith("/"):
        s = "/" + s
    return s or default


def _parse_vmess(uri: str, source_sub: str) -> Optional[Node]:
    body = uri[len("vmess://"):].strip()
    try:
        data = json.loads(_b64decode_str(body))
    except Exception:
        return None
    server = str(data.get("add", "")).strip()
    try:
        port = int(data.get("port", 0))
    except Exception:
        return None
    if not server or port <= 0:
        return None
    name = str(data.get("ps") or f"{server}:{port}").strip()
    tls = str(data.get("tls", "")).lower() in ("tls", "1", "true")
    alpn_raw = data.get("alpn", "")
    alpn = [x.strip() for x in str(alpn_raw).split(",") if x.strip()] if alpn_raw else []
    params = {
        "uuid": str(data.get("id", "")).strip(),
        "alter_id": int(data.get("aid", 0) or 0),
        "security": str(data.get("scy") or "auto"),
        "network": str(data.get("net") or "tcp").lower(),
        "header_type": str(data.get("type") or "none").lower(),
        "ws_host": unquote(str(data.get("host") or "")).strip(),
        "ws_path": _clean_path(str(data.get("path") or "/")),
        "grpc_service": unquote(str(data.get("path") or "")).strip(),
        "tls": tls,
        "sni": unquote(str(data.get("sni") or data.get("host") or "")).strip(),
        "fp": str(data.get("fp") or "").strip(),
        "alpn": alpn,
        "insecure": str(data.get("skip-cert-verify", "")).lower() in ("1", "true"),
    }
    nid = _node_id("vmess", server, port, params)
    return Node(nid, name, "vmess", server, port, uri.strip(), params, source_sub)


def _parse_vless(uri: str, source_sub: str) -> Optional[Node]:
    u = urlparse(uri.strip())
    if not u.hostname or not u.port:
        return None
    qs = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
    name = unquote(u.fragment).strip() or f"{u.hostname}:{u.port}"
    sec = qs.get("security", "none").lower()
    alpn = [x.strip() for x in qs.get("alpn", "").split(",") if x.strip()]
    params = {
        "uuid": unquote(u.username or ""),
        "flow": qs.get("flow", ""),
        "encryption": qs.get("encryption", "none") or "none",
        "network": qs.get("type", "tcp").lower(),
        "header_type": qs.get("headerType", "none").lower(),
        "ws_host": unquote(qs.get("host", "")).strip(),
        "ws_path": _clean_path(qs.get("path", "/")),
        "grpc_service": unquote(qs.get("serviceName", "")).strip(),
        "security_mode": sec,  # none | tls | reality
        "tls": sec in ("tls", "reality"),
        "reality": sec == "reality",
        "sni": unquote(qs.get("sni", "") or qs.get("host", "")).strip(),
        "fp": qs.get("fp", "chrome" if sec == "reality" else ""),
        "pbk": qs.get("pbk", ""),
        "sid": qs.get("sid", ""),
        "alpn": alpn,
        "insecure": qs.get("allowInsecure", "0") in ("1", "true", "True"),
    }
    nid = _node_id("vless", u.hostname, u.port, params)
    return Node(nid, name, "vless", u.hostname, u.port, uri.strip(), params, source_sub)


def _parse_trojan(uri: str, source_sub: str) -> Optional[Node]:
    u = urlparse(uri.strip())
    if not u.hostname or not u.port:
        return None
    qs = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
    name = unquote(u.fragment).strip() or f"{u.hostname}:{u.port}"
    alpn = [x.strip() for x in qs.get("alpn", "").split(",") if x.strip()]
    params = {
        "password": unquote(u.username or ""),
        "network": qs.get("type", "tcp").lower(),
        "ws_host": unquote(qs.get("host", "")).strip(),
        "ws_path": _clean_path(qs.get("path", "/")),
        "grpc_service": unquote(qs.get("serviceName", "")).strip(),
        "tls": qs.get("security", "tls").lower() != "none",
        "sni": unquote(qs.get("sni", "") or qs.get("peer", "") or u.hostname).strip(),
        "fp": qs.get("fp", ""),
        "alpn": alpn,
        "insecure": qs.get("allowInsecure", "0") in ("1", "true", "True"),
    }
    nid = _node_id("trojan", u.hostname, u.port, params)
    return Node(nid, name, "trojan", u.hostname, u.port, uri.strip(), params, source_sub)


def _parse_ss(uri: str, source_sub: str) -> Optional[Node]:
    raw = uri.strip()
    body = raw[len("ss://"):]
    name = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        name = unquote(frag).strip()
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    method = ""
    password = ""
    server = ""
    port = 0
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        if ":" not in userinfo:
            try:
                userinfo = _b64decode_str(userinfo)
            except Exception:
                return None
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
        method = unquote(method)
        password = unquote(password)
        u = urlparse(f"ss://x@{hostport}")
        server = u.hostname or ""
        port = u.port or 0
    else:
        try:
            decoded = _b64decode_str(body)
        except Exception:
            return None
        if "@" not in decoded:
            return None
        userinfo, hostport = decoded.rsplit("@", 1)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
        u = urlparse(f"ss://x@{hostport}")
        server = u.hostname or ""
        port = u.port or 0

    if not server or port <= 0 or not method:
        return None
    qs = {k: v[0] for k, v in parse_qs(query).items()} if query else {}
    params = {
        "method": method,
        "password": password,
        "plugin": qs.get("plugin", ""),
    }
    nid = _node_id("ss", server, port, params)
    return Node(nid, name or f"{server}:{port}", "ss", server, port, raw, params, source_sub)


def _parse_hysteria2(uri: str, source_sub: str) -> Optional[Node]:
    norm = uri.strip()
    if norm.startswith("hy2://"):
        norm_parse = "hysteria2://" + norm[len("hy2://"):]
    else:
        norm_parse = norm
    u = urlparse(norm_parse)
    if not u.hostname or not u.port:
        return None
    qs = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
    name = unquote(u.fragment).strip() or f"{u.hostname}:{u.port}"
    alpn = [x.strip() for x in qs.get("alpn", "").split(",") if x.strip()]
    params = {
        "password": unquote(u.username or ""),
        "sni": qs.get("sni", "") or u.hostname,
        "obfs": qs.get("obfs", ""),
        "obfs_password": qs.get("obfs-password", ""),
        "insecure": qs.get("insecure", "0") in ("1", "true", "True"),
        "alpn": alpn,
        "mport": qs.get("mport", ""),
    }
    nid = _node_id("hysteria2", u.hostname, u.port, params)
    return Node(nid, name, "hysteria2", u.hostname, u.port, norm, params, source_sub)


def _parse_tuic(uri: str, source_sub: str) -> Optional[Node]:
    u = urlparse(uri.strip())
    if not u.hostname or not u.port:
        return None
    qs = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
    name = unquote(u.fragment).strip() or f"{u.hostname}:{u.port}"
    alpn = [x.strip() for x in qs.get("alpn", "h3").split(",") if x.strip()]
    params = {
        "uuid": unquote(u.username or ""),
        "password": unquote(u.password or ""),
        "sni": qs.get("sni", "") or u.hostname,
        "congestion_control": qs.get("congestion_control", "bbr"),
        "udp_relay_mode": qs.get("udp_relay_mode", "native"),
        "alpn": alpn,
        "insecure": qs.get("allow_insecure", "0") in ("1", "true", "True"),
    }
    nid = _node_id("tuic", u.hostname, u.port, params)
    return Node(nid, name, "tuic", u.hostname, u.port, uri.strip(), params, source_sub)


def parse_uri_line(line: str, source_sub: str = "") -> Optional[Node]:
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    low = s.lower()
    if low.startswith("vmess://"):
        return _parse_vmess(s, source_sub)
    if low.startswith("vless://"):
        return _parse_vless(s, source_sub)
    if low.startswith("trojan://"):
        return _parse_trojan(s, source_sub)
    if low.startswith("ss://"):
        return _parse_ss(s, source_sub)
    if low.startswith("hysteria2://") or low.startswith("hy2://"):
        return _parse_hysteria2(s, source_sub)
    if low.startswith("tuic://"):
        return _parse_tuic(s, source_sub)
    return None


def _clash_proxy_to_node(p: Dict[str, Any], source_sub: str) -> Optional[Node]:
    ptype = str(p.get("type", "")).lower()
    server = str(p.get("server", "")).strip()
    try:
        port = int(p.get("port", 0))
    except Exception:
        return None
    if not server or port <= 0:
        return None
    name = str(p.get("name") or f"{server}:{port}").strip()

    if ptype == "ss":
        params = {
            "method": str(p.get("cipher", "")),
            "password": str(p.get("password", "")),
            "plugin": "",
        }
        node = Node(_node_id("ss", server, port, params), name, "ss", server, port, "", params, source_sub)
        node.raw_uri = node_to_uri(node, name)
        return node

    if ptype == "vmess":
        net = str(p.get("network", "tcp")).lower()
        ws_opts = p.get("ws-opts") or {}
        grpc_opts = p.get("grpc-opts") or {}
        headers = ws_opts.get("headers") or {}
        params = {
            "uuid": str(p.get("uuid", "")),
            "alter_id": int(p.get("alterId", 0) or 0),
            "security": str(p.get("cipher") or "auto"),
            "network": net,
            "header_type": "none",
            "ws_host": str(headers.get("Host") or headers.get("host") or ""),
            "ws_path": str(ws_opts.get("path") or "/"),
            "grpc_service": str(grpc_opts.get("grpc-service-name") or ""),
            "tls": bool(p.get("tls", False)),
            "sni": str(p.get("servername") or ""),
            "fp": str(p.get("client-fingerprint") or ""),
            "alpn": list(p.get("alpn") or []),
            "insecure": bool(p.get("skip-cert-verify", False)),
        }
        node = Node(_node_id("vmess", server, port, params), name, "vmess", server, port, "", params, source_sub)
        node.raw_uri = node_to_uri(node, name)
        return node

    if ptype == "vless":
        net = str(p.get("network", "tcp")).lower()
        ws_opts = p.get("ws-opts") or {}
        grpc_opts = p.get("grpc-opts") or {}
        reality_opts = p.get("reality-opts") or {}
        headers = ws_opts.get("headers") or {}
        is_reality = bool(reality_opts.get("public-key"))
        tls = bool(p.get("tls", False)) or is_reality
        params = {
            "uuid": str(p.get("uuid", "")),
            "flow": str(p.get("flow") or ""),
            "encryption": "none",
            "network": net,
            "header_type": "none",
            "ws_host": str(headers.get("Host") or headers.get("host") or ""),
            "ws_path": str(ws_opts.get("path") or "/"),
            "grpc_service": str(grpc_opts.get("grpc-service-name") or ""),
            "security_mode": "reality" if is_reality else ("tls" if tls else "none"),
            "tls": tls,
            "reality": is_reality,
            "sni": str(p.get("servername") or ""),
            "fp": str(p.get("client-fingerprint") or ("chrome" if is_reality else "")),
            "pbk": str(reality_opts.get("public-key") or ""),
            "sid": str(reality_opts.get("short-id") or ""),
            "alpn": list(p.get("alpn") or []),
            "insecure": bool(p.get("skip-cert-verify", False)),
        }
        node = Node(_node_id("vless", server, port, params), name, "vless", server, port, "", params, source_sub)
        node.raw_uri = node_to_uri(node, name)
        return node

    if ptype == "trojan":
        net = str(p.get("network", "tcp")).lower()
        ws_opts = p.get("ws-opts") or {}
        grpc_opts = p.get("grpc-opts") or {}
        headers = ws_opts.get("headers") or {}
        params = {
            "password": str(p.get("password", "")),
            "network": net,
            "ws_host": str(headers.get("Host") or headers.get("host") or ""),
            "ws_path": str(ws_opts.get("path") or "/"),
            "grpc_service": str(grpc_opts.get("grpc-service-name") or ""),
            "tls": True,
            "sni": str(p.get("sni") or server),
            "fp": str(p.get("client-fingerprint") or ""),
            "alpn": list(p.get("alpn") or []),
            "insecure": bool(p.get("skip-cert-verify", False)),
        }
        node = Node(_node_id("trojan", server, port, params), name, "trojan", server, port, "", params, source_sub)
        node.raw_uri = node_to_uri(node, name)
        return node

    if ptype in ("hysteria2", "hy2"):
        params = {
            "password": str(p.get("password", "")),
            "sni": str(p.get("sni") or server),
            "obfs": str(p.get("obfs") or ""),
            "obfs_password": str(p.get("obfs-password") or ""),
            "insecure": bool(p.get("skip-cert-verify", False)),
            "alpn": list(p.get("alpn") or []),
            "mport": str(p.get("ports") or ""),
        }
        node = Node(_node_id("hysteria2", server, port, params), name, "hysteria2", server, port, "", params, source_sub)
        node.raw_uri = node_to_uri(node, name)
        return node

    if ptype == "tuic":
        params = {
            "uuid": str(p.get("uuid", "")),
            "password": str(p.get("password", "")),
            "sni": str(p.get("sni") or server),
            "congestion_control": str(p.get("congestion-controller") or "bbr"),
            "udp_relay_mode": str(p.get("udp-relay-mode") or "native"),
            "alpn": list(p.get("alpn") or ["h3"]),
            "insecure": bool(p.get("skip-cert-verify", False)),
        }
        node = Node(_node_id("tuic", server, port, params), name, "tuic", server, port, "", params, source_sub)
        node.raw_uri = node_to_uri(node, name)
        return node

    return None


def parse_subscription_content(content: str, source_sub: str = "", exclude_keywords: Optional[List[str]] = None) -> List[Node]:
    """Parse raw subscription text (Clash YAML, plain URI list, or Base64 URI list)."""
    text = content.strip()
    if not text:
        return []
    exclude_kw = [k.lower() for k in (exclude_keywords or []) if k.strip()]
    nodes: List[Node] = []

    # 1) Try Clash YAML if it looks like YAML with proxies:
    if "proxies:" in text:
        try:
            doc = yaml.safe_load(text)
            if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
                for item in doc["proxies"]:
                    if isinstance(item, dict):
                        n = _clash_proxy_to_node(item, source_sub)
                        if n:
                            nodes.append(n)
        except Exception:
            pass

    # 2) Plain URI lines
    if not nodes and "://" in text:
        for line in text.splitlines():
            n = parse_uri_line(line, source_sub)
            if n:
                nodes.append(n)

    # 3) Base64 encoded URI lines
    if not nodes:
        try:
            decoded = _b64decode_str(text)
            if "://" in decoded:
                for line in decoded.splitlines():
                    n = parse_uri_line(line, source_sub)
                    if n:
                        nodes.append(n)
        except Exception:
            pass

    # Filter info/traffic pseudo-nodes & deduplicate
    seen = set()
    filtered: List[Node] = []
    for n in nodes:
        low_name = n.name.lower()
        if any(kw in low_name for kw in exclude_kw):
            continue
        if n.id in seen:
            continue
        seen.add(n.id)
        filtered.append(n)
    return filtered


def node_to_uri(node: Node, display_name: Optional[str] = None) -> str:
    """Export Node back to a standard URI with updated display_name (for V2rayN / Throne)."""
    label = display_name or node.name
    p = node.params

    # If original raw_uri exists, preserve every original query parameter and only replace name
    if node.raw_uri:
        if node.protocol == "vmess":
            try:
                data = json.loads(_b64decode_str(node.raw_uri[len("vmess://"):]))
                data["ps"] = label
                return "vmess://" + _b64encode_str(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
            except Exception:
                pass
        else:
            base = node.raw_uri.split("#", 1)[0]
            return f"{base}#{quote(label, safe='')}"

    # Synthesize URI from parsed fields (e.g., when source was Clash YAML)
    if node.protocol == "vmess":
        obj = {
            "v": "2",
            "ps": label,
            "add": node.server,
            "port": str(node.port),
            "id": p.get("uuid", ""),
            "aid": str(p.get("alter_id", 0)),
            "scy": p.get("security", "auto"),
            "net": p.get("network", "tcp"),
            "type": p.get("header_type", "none"),
            "host": p.get("ws_host", ""),
            "path": p.get("grpc_service") if p.get("network") == "grpc" else p.get("ws_path", "/"),
            "tls": "tls" if p.get("tls") else "",
            "sni": p.get("sni", ""),
            "fp": p.get("fp", ""),
        }
        if p.get("alpn"):
            obj["alpn"] = ",".join(p["alpn"])
        return "vmess://" + _b64encode_str(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))

    if node.protocol == "ss":
        cred = _b64encode_str(f"{p.get('method','')}:{p.get('password','')}")
        return f"ss://{cred}@{node.server}:{node.port}#{quote(label, safe='')}"

    if node.protocol == "vless":
        q = [f"encryption={p.get('encryption', 'none')}", f"type={p.get('network', 'tcp')}"]
        if p.get("reality"):
            q.append("security=reality")
            if p.get("pbk"):
                q.append(f"pbk={quote(p['pbk'], safe='')}")
            if p.get("sid"):
                q.append(f"sid={quote(p['sid'], safe='')}")
        elif p.get("tls"):
            q.append("security=tls")
        if p.get("sni"):
            q.append(f"sni={quote(p['sni'], safe='')}")
        if p.get("fp"):
            q.append(f"fp={quote(p['fp'], safe='')}")
        if p.get("flow"):
            q.append(f"flow={quote(p['flow'], safe='')}")
        if p.get("network") == "ws":
            q.append(f"path={quote(p.get('ws_path', '/'), safe='/')}")
            if p.get("ws_host"):
                q.append(f"host={quote(p['ws_host'], safe='')}")
        elif p.get("network") == "grpc" and p.get("grpc_service"):
            q.append(f"serviceName={quote(p['grpc_service'], safe='')}")
        if p.get("insecure"):
            q.append("allowInsecure=1")
        return f"vless://{quote(p.get('uuid',''), safe='')}@{node.server}:{node.port}?{'&'.join(q)}#{quote(label, safe='')}"

    if node.protocol == "trojan":
        q = [f"type={p.get('network', 'tcp')}", "security=tls" if p.get("tls", True) else "security=none"]
        if p.get("sni"):
            q.append(f"sni={quote(p['sni'], safe='')}")
        if p.get("network") == "ws":
            q.append(f"path={quote(p.get('ws_path', '/'), safe='/')}")
            if p.get("ws_host"):
                q.append(f"host={quote(p['ws_host'], safe='')}")
        elif p.get("network") == "grpc" and p.get("grpc_service"):
            q.append(f"serviceName={quote(p['grpc_service'], safe='')}")
        if p.get("insecure"):
            q.append("allowInsecure=1")
        return f"trojan://{quote(p.get('password',''), safe='')}@{node.server}:{node.port}?{'&'.join(q)}#{quote(label, safe='')}"

    if node.protocol == "hysteria2":
        q = []
        if p.get("sni"):
            q.append(f"sni={quote(p['sni'], safe='')}")
        if p.get("obfs"):
            q.append(f"obfs={quote(p['obfs'], safe='')}")
        if p.get("obfs_password"):
            q.append(f"obfs-password={quote(p['obfs_password'], safe='')}")
        if p.get("insecure"):
            q.append("insecure=1")
        qs = ("?" + "&".join(q)) if q else ""
        return f"hysteria2://{quote(p.get('password',''), safe='')}@{node.server}:{node.port}{qs}#{quote(label, safe='')}"

    if node.protocol == "tuic":
        q = [
            f"congestion_control={p.get('congestion_control', 'bbr')}",
            f"udp_relay_mode={p.get('udp_relay_mode', 'native')}",
        ]
        if p.get("sni"):
            q.append(f"sni={quote(p['sni'], safe='')}")
        if p.get("insecure"):
            q.append("allow_insecure=1")
        return f"tuic://{quote(p.get('uuid',''), safe='')}:{quote(p.get('password',''), safe='')}@{node.server}:{node.port}?{'&'.join(q)}#{quote(label, safe='')}"

    return ""


def export_base64_sub(items: List[Tuple[Node, str]]) -> str:
    uris = [u for n, name in items if (u := node_to_uri(n, name))]
    return _b64encode_str("\n".join(uris))


def export_plain_sub(items: List[Tuple[Node, str]]) -> str:
    uris = [u for n, name in items if (u := node_to_uri(n, name))]
    return "\n".join(uris)


def export_clash_yaml(items: List[Tuple[Node, str]], group_name: str = "SubProbe") -> str:
    proxies: List[Dict[str, Any]] = []
    names: List[str] = []
    for n, label in items:
        p = n.params
        entry: Optional[Dict[str, Any]] = None
        if n.protocol == "ss":
            entry = {
                "name": label,
                "type": "ss",
                "server": n.server,
                "port": n.port,
                "cipher": p.get("method", "aes-256-gcm"),
                "password": p.get("password", ""),
                "udp": True,
            }
        elif n.protocol == "vmess":
            entry = {
                "name": label,
                "type": "vmess",
                "server": n.server,
                "port": n.port,
                "uuid": p.get("uuid", ""),
                "alterId": p.get("alter_id", 0),
                "cipher": p.get("security", "auto"),
                "tls": bool(p.get("tls", False)),
                "skip-cert-verify": bool(p.get("insecure", False)),
                "udp": True,
            }
            if p.get("sni"):
                entry["servername"] = p["sni"]
            if p.get("network") == "ws":
                entry["network"] = "ws"
                ws_opts: Dict[str, Any] = {"path": p.get("ws_path", "/")}
                if p.get("ws_host"):
                    ws_opts["headers"] = {"Host": p["ws_host"]}
                entry["ws-opts"] = ws_opts
            elif p.get("network") == "grpc":
                entry["network"] = "grpc"
                entry["grpc-opts"] = {"grpc-service-name": p.get("grpc_service", "")}
        elif n.protocol == "vless":
            entry = {
                "name": label,
                "type": "vless",
                "server": n.server,
                "port": n.port,
                "uuid": p.get("uuid", ""),
                "tls": bool(p.get("tls", False)),
                "skip-cert-verify": bool(p.get("insecure", False)),
                "udp": True,
            }
            if p.get("flow"):
                entry["flow"] = p["flow"]
            if p.get("sni"):
                entry["servername"] = p["sni"]
            if p.get("fp"):
                entry["client-fingerprint"] = p["fp"]
            if p.get("reality"):
                entry["reality-opts"] = {"public-key": p.get("pbk", ""), "short-id": p.get("sid", "")}
            if p.get("network") == "ws":
                entry["network"] = "ws"
                ws_opts = {"path": p.get("ws_path", "/")}
                if p.get("ws_host"):
                    ws_opts["headers"] = {"Host": p["ws_host"]}
                entry["ws-opts"] = ws_opts
            elif p.get("network") == "grpc":
                entry["network"] = "grpc"
                entry["grpc-opts"] = {"grpc-service-name": p.get("grpc_service", "")}
        elif n.protocol == "trojan":
            entry = {
                "name": label,
                "type": "trojan",
                "server": n.server,
                "port": n.port,
                "password": p.get("password", ""),
                "sni": p.get("sni") or n.server,
                "skip-cert-verify": bool(p.get("insecure", False)),
                "udp": True,
            }
            if p.get("network") == "ws":
                entry["network"] = "ws"
                ws_opts = {"path": p.get("ws_path", "/")}
                if p.get("ws_host"):
                    ws_opts["headers"] = {"Host": p["ws_host"]}
                entry["ws-opts"] = ws_opts
            elif p.get("network") == "grpc":
                entry["network"] = "grpc"
                entry["grpc-opts"] = {"grpc-service-name": p.get("grpc_service", "")}
        elif n.protocol == "hysteria2":
            entry = {
                "name": label,
                "type": "hysteria2",
                "server": n.server,
                "port": n.port,
                "password": p.get("password", ""),
                "sni": p.get("sni") or n.server,
                "skip-cert-verify": bool(p.get("insecure", False)),
            }
            if p.get("obfs"):
                entry["obfs"] = p["obfs"]
                entry["obfs-password"] = p.get("obfs_password", "")
        elif n.protocol == "tuic":
            entry = {
                "name": label,
                "type": "tuic",
                "server": n.server,
                "port": n.port,
                "uuid": p.get("uuid", ""),
                "password": p.get("password", ""),
                "sni": p.get("sni") or n.server,
                "skip-cert-verify": bool(p.get("insecure", False)),
                "congestion-controller": p.get("congestion_control", "bbr"),
            }

        if entry:
            proxies.append(entry)
            names.append(label)

    doc = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "proxies": proxies,
        "proxy-groups": [
            {"name": group_name, "type": "select", "proxies": names or ["DIRECT"]},
        ],
        "rules": [
            f"MATCH,{group_name}",
        ],
    }
    return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)
