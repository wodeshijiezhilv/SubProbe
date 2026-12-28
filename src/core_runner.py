from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from .models import Node


def find_free_ports(count: int, start_port: int = 24000) -> List[int]:
    """Allocate `count` available TCP ports on 127.0.0.1."""
    ports: List[int] = []
    port = start_port
    while len(ports) < count and port < 60000:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
                ports.append(port)
            except OSError:
                pass
        port += 1
    if len(ports) < count:
        raise RuntimeError(f"Unable to allocate {count} free local ports")
    return ports


# ---------------------------------------------------------------------------
# sing-box 1.12+ / 1.14+ outbound builder (zero deprecated fields)
# ---------------------------------------------------------------------------

def _singbox_tls(p: Dict[str, Any], server: str) -> Optional[Dict[str, Any]]:
    if not p.get("tls") and not p.get("reality"):
        return None
    tls: Dict[str, Any] = {
        "enabled": True,
        "server_name": p.get("sni") or server,
        "insecure": bool(p.get("insecure", False)),
    }
    if p.get("alpn"):
        tls["alpn"] = list(p["alpn"])
    if p.get("fp"):
        tls["utls"] = {"enabled": True, "fingerprint": p["fp"]}
    if p.get("reality"):
        tls["reality"] = {
            "enabled": True,
            "public_key": p.get("pbk", ""),
            "short_id": p.get("sid", ""),
        }
        if "utls" not in tls:
            tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
    return tls


def _normalize_ws_path(raw: str) -> str:
    s = (raw or "/").strip()
    for _ in range(3):
        dec = unquote(s)
        if dec == s:
            break
        s = dec
    if not s.startswith("/"):
        s = "/" + s
    return s


def _singbox_transport(p: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    net = p.get("network", "tcp")
    if net == "ws":
        raw_path = _normalize_ws_path(p.get("ws_path") or "/")
        ed_match = re.search(r"[?&]ed=(\d+)", raw_path)
        early_data = 0
        if ed_match:
            early_data = int(ed_match.group(1))
            # Strip ?ed=... or &ed=... cleanly
            clean_path = re.sub(r"([?&])ed=\d+&?", r"\1", raw_path).rstrip("?&") or "/"
        else:
            clean_path = raw_path

        t: Dict[str, Any] = {"type": "ws", "path": clean_path}
        if p.get("ws_host"):
            t["headers"] = {"Host": p["ws_host"]}
        if early_data > 0:
            t["max_early_data"] = early_data
            t["early_data_header_name"] = "Sec-WebSocket-Protocol"
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": p.get("grpc_service") or ""}
    if net in ("http", "h2"):
        t = {"type": "http", "path": _normalize_ws_path(p.get("ws_path") or "/")}
        if p.get("ws_host"):
            t["host"] = [p["ws_host"]]
        return t
    return None


def build_singbox_outbound(node: Node, tag: str) -> Optional[Dict[str, Any]]:
    p = node.params
    proto = node.protocol
    if proto == "ss":
        method = p.get("method", "")
        if not method:
            return None
        return {
            "type": "shadowsocks",
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
            "method": method,
            "password": p.get("password", ""),
        }

    if proto == "vmess":
        ob: Dict[str, Any] = {
            "type": "vmess",
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
            "uuid": p.get("uuid", ""),
            "security": p.get("security") or "auto",
            "alter_id": int(p.get("alter_id", 0) or 0),
        }
        tls = _singbox_tls(p, node.server)
        if tls:
            ob["tls"] = tls
        tr = _singbox_transport(p)
        if tr:
            ob["transport"] = tr
        return ob

    if proto == "vless":
        ob = {
            "type": "vless",
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
            "uuid": p.get("uuid", ""),
        }
        if p.get("flow"):
            ob["flow"] = p["flow"]
        tls = _singbox_tls(p, node.server)
        if tls:
            ob["tls"] = tls
        tr = _singbox_transport(p)
        if tr:
            ob["transport"] = tr
        return ob

    if proto == "trojan":
        ob = {
            "type": "trojan",
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
            "password": p.get("password", ""),
        }
        tls = _singbox_tls({**p, "tls": p.get("tls", True)}, node.server)
        if tls:
            ob["tls"] = tls
        tr = _singbox_transport(p)
        if tr:
            ob["transport"] = tr
        return ob

    if proto == "hysteria2":
        ob = {
            "type": "hysteria2",
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
            "password": p.get("password", ""),
            "tls": {
                "enabled": True,
                "server_name": p.get("sni") or node.server,
                "insecure": bool(p.get("insecure", False)),
            },
        }
        if p.get("alpn"):
            ob["tls"]["alpn"] = list(p["alpn"])
        if p.get("obfs"):
            ob["obfs"] = {"type": p["obfs"], "password": p.get("obfs_password", "")}
        return ob

    if proto == "tuic":
        ob = {
            "type": "tuic",
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
            "uuid": p.get("uuid", ""),
            "password": p.get("password", ""),
            "congestion_control": p.get("congestion_control", "bbr"),
            "udp_relay_mode": p.get("udp_relay_mode", "native"),
            "tls": {
                "enabled": True,
                "server_name": p.get("sni") or node.server,
                "insecure": bool(p.get("insecure", False)),
                "alpn": list(p.get("alpn") or ["h3"]),
            },
        }
        return ob

    return None


def build_singbox_config(node_ports: List[Tuple[Node, int]]) -> Tuple[Dict[str, Any], Dict[str, int]]:
    inbounds: List[Dict[str, Any]] = []
    outbounds: List[Dict[str, Any]] = []
    rules: List[Dict[str, Any]] = []
    mapping: Dict[str, int] = {}

    for idx, (node, port) in enumerate(node_ports):
        in_tag = f"in-{idx}"
        out_tag = f"out-{idx}"
        ob = build_singbox_outbound(node, out_tag)
        if not ob:
            continue
        inbounds.append(
            {
                "type": "socks",
                "tag": in_tag,
                "listen": "127.0.0.1",
                "listen_port": port,
            }
        )
        outbounds.append(ob)
        rules.append({"inbound": [in_tag], "outbound": out_tag})
        mapping[node.id] = port

    outbounds.append({"type": "direct", "tag": "direct"})
    cfg = {
        "log": {"level": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "direct"},
    }
    return cfg, mapping


# ---------------------------------------------------------------------------
# Xray outbound builder (Xray 1.8+ / 26.x)
# ---------------------------------------------------------------------------

def _xray_stream(p: Dict[str, Any], server: str) -> Dict[str, Any]:
    net = p.get("network", "tcp")
    stream: Dict[str, Any] = {"network": net}
    if p.get("reality"):
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": p.get("sni") or server,
            "fingerprint": p.get("fp") or "chrome",
            "publicKey": p.get("pbk", ""),
            "shortId": p.get("sid", ""),
        }
    elif p.get("tls"):
        stream["security"] = "tls"
        tls_set: Dict[str, Any] = {
            "serverName": p.get("sni") or server,
            "allowInsecure": bool(p.get("insecure", False)),
        }
        if p.get("alpn"):
            tls_set["alpn"] = list(p["alpn"])
        if p.get("fp"):
            tls_set["fingerprint"] = p["fp"]
        stream["tlsSettings"] = tls_set
    else:
        stream["security"] = "none"

    if net == "ws":
        ws: Dict[str, Any] = {"path": _normalize_ws_path(p.get("ws_path") or "/")}
        if p.get("ws_host"):
            ws["headers"] = {"Host": p["ws_host"]}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": p.get("grpc_service") or ""}
    return stream


def build_xray_outbound(node: Node, tag: str) -> Optional[Dict[str, Any]]:
    p = node.params
    proto = node.protocol
    if proto == "ss":
        return {
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": node.server,
                        "port": node.port,
                        "method": p.get("method", "aes-256-gcm"),
                        "password": p.get("password", ""),
                    }
                ]
            },
        }
    if proto == "vmess":
        return {
            "tag": tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": node.server,
                        "port": node.port,
                        "users": [
                            {
                                "id": p.get("uuid", ""),
                                "alterId": int(p.get("alter_id", 0) or 0),
                                "security": p.get("security") or "auto",
                            }
                        ],
                    }
                ]
            },
            "streamSettings": _xray_stream(p, node.server),
        }
    if proto == "vless":
        user: Dict[str, Any] = {
            "id": p.get("uuid", ""),
            "encryption": p.get("encryption") or "none",
        }
        if p.get("flow"):
            user["flow"] = p["flow"]
        return {
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": node.server, "port": node.port, "users": [user]}]},
            "streamSettings": _xray_stream(p, node.server),
        }
    if proto == "trojan":
        return {
            "tag": tag,
            "protocol": "trojan",
            "settings": {
                "servers": [{"address": node.server, "port": node.port, "password": p.get("password", "")}]
            },
            "streamSettings": _xray_stream({**p, "tls": p.get("tls", True)}, node.server),
        }
    return None


def build_xray_config(node_ports: List[Tuple[Node, int]]) -> Tuple[Dict[str, Any], Dict[str, int]]:
    inbounds: List[Dict[str, Any]] = []
    outbounds: List[Dict[str, Any]] = []
    rules: List[Dict[str, Any]] = []
    mapping: Dict[str, int] = {}

    for idx, (node, port) in enumerate(node_ports):
        in_tag = f"in-{idx}"
        out_tag = f"out-{idx}"
        ob = build_xray_outbound(node, out_tag)
        if not ob:
            continue
        inbounds.append(
            {
                "tag": in_tag,
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }
        )
        outbounds.append(ob)
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})
        mapping[node.id] = port

    outbounds.append({"tag": "direct", "protocol": "freedom"})
    cfg = {
        "log": {"loglevel": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }
    return cfg, mapping


# ---------------------------------------------------------------------------
# Process Runner Context Manager
# ---------------------------------------------------------------------------

class CoreBatchRunner:
    """Runs ONE sing-box or xray process exposing N local SOCKS5 ports for a node batch."""

    def __init__(
        self,
        nodes: List[Node],
        preferred: str = "auto",
        sing_box_path: str = "",
        xray_path: str = "",
        base_port: int = 24000,
    ):
        self.nodes = nodes
        self.preferred = preferred
        self.sing_box_path = sing_box_path
        self.xray_path = xray_path
        self.base_port = base_port

        self.core_used: str = ""
        self.proc: Optional[subprocess.Popen] = None
        self.cfg_path: Optional[Path] = None
        self.port_map: Dict[str, int] = {}
        self.last_error: str = ""

    def _choose_backend(self) -> Tuple[str, str]:
        sb_ok = bool(self.sing_box_path and Path(self.sing_box_path).is_file())
        xr_ok = bool(self.xray_path and Path(self.xray_path).is_file())
        if self.preferred == "sing-box":
            if sb_ok:
                return "sing-box", self.sing_box_path
            raise RuntimeError(f"sing-box.exe 未找到: {self.sing_box_path}")
        if self.preferred == "xray":
            if xr_ok:
                return "xray", self.xray_path
            raise RuntimeError(f"xray.exe 未找到: {self.xray_path}")
        # auto: prefer sing-box (wider protocol support: hy2/tuic/reality), fallback to xray
        if sb_ok:
            return "sing-box", self.sing_box_path
        if xr_ok:
            return "xray", self.xray_path
        raise RuntimeError("未找到可用的 sing-box.exe 或 xray.exe，请先在配置中指定路径或通过资源中心下载")

    def _check_config(self, backend: str, exe: str, cfg_file: Path) -> Tuple[bool, str]:
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        cmd = [exe, "check", "-c", str(cfg_file)] if backend == "sing-box" else [exe, "run", "-test", "-c", str(cfg_file)]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10, creationflags=flags)
        return r.returncode == 0, (r.stderr or r.stdout or "").strip()

    def _build_validated_config(self, backend: str, exe: str, node_ports: List[Tuple[Node, int]]) -> Tuple[Dict[str, Any], Dict[str, int]]:
        builder = build_singbox_config if backend == "sing-box" else build_xray_config
        cfg, mapping = builder(node_ports)
        if not mapping:
            return cfg, mapping

        tmp = Path(tempfile.mktemp(suffix=".json", prefix="subprobe_chk_"))
        try:
            tmp.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
            ok, err = self._check_config(backend, exe, tmp)
            if ok:
                return cfg, mapping

            # Isolate bad node(s) so 1 broken node doesn't break the whole batch
            self.last_error = err
            good_pairs: List[Tuple[Node, int]] = []
            for pair in node_ports:
                sub_cfg, sub_map = builder([pair])
                if not sub_map:
                    continue
                tmp.write_text(json.dumps(sub_cfg, ensure_ascii=False), encoding="utf-8")
                sub_ok, _ = self._check_config(backend, exe, tmp)
                if sub_ok:
                    good_pairs.append(pair)
            if not good_pairs:
                return cfg, {}
            return builder(good_pairs)
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except Exception:
                pass

    async def start(self) -> Dict[str, str]:
        """Start core process and return {node_id: 'socks5h://127.0.0.1:<port>'}."""
        if not self.nodes:
            return {}
        backend, exe = self._choose_backend()
        self.core_used = backend

        ports = find_free_ports(len(self.nodes), self.base_port)
        node_ports = list(zip(self.nodes, ports))

        cfg, mapping = await asyncio.to_thread(self._build_validated_config, backend, exe, node_ports)
        if not mapping:
            return {}

        self.port_map = mapping
        self.cfg_path = Path(tempfile.mktemp(suffix=".json", prefix="subprobe_run_"))
        self.cfg_path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")

        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        cmd = [exe, "run", "-c", str(self.cfg_path)]
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            creationflags=flags,
        )

        # Wait for first listening port to become ready
        first_port = next(iter(mapping.values()))
        ready = False
        for _ in range(40):
            if self.proc.poll() is not None:
                err_out = ""
                try:
                    err_out = (self.proc.stderr.read() or b"").decode("utf-8", errors="replace")
                except Exception:
                    pass
                self.last_error = f"{backend} 提前退出: {err_out[:400]}"
                raise RuntimeError(self.last_error)
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", first_port), timeout=0.15
                )
                writer.close()
                await writer.wait_closed()
                ready = True
                break
            except Exception:
                await asyncio.sleep(0.1)

        if not ready:
            self.stop()
            raise RuntimeError(f"{backend} 启动超时，端口 {first_port} 未就绪")

        return {nid: f"socks5h://127.0.0.1:{p}" for nid, p in mapping.items()}

    def stop(self) -> None:
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None
        if self.cfg_path is not None:
            try:
                self.cfg_path.unlink(missing_ok=True)
            except Exception:
                pass
            self.cfg_path = None

    async def __aenter__(self) -> Dict[str, str]:
        return await self.start()

    async def __aexit__(self, exc_type, exc, tb) -> None:
        self.stop()
