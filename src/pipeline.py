from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config_store import ConfigStore
from .core_runner import CoreBatchRunner
from .http_client import http_request
from .models import (
    PURITY_ORDER,
    Node,
    NodeProbeResult,
    PurityInfo,
    SiteResult,
    SiteRule,
)
from .parsers import parse_subscription_content
from .purity import PurityCache, fetch_egress_ip, query_ip_purity
from .site_probes import probe_sites_for_node
from .speedtest import run_anti403_speedtest


def compute_node_score(res: NodeProbeResult) -> float:
    if not res.alive:
        return 0.0
    score = 0.0
    # Purity weight (0 ~ 35)
    score += PURITY_ORDER.get(res.purity.grade, 0) * 7.0
    # AI site pass weight (0 ~ 40)
    if res.sites:
        passed = sum(1 for s in res.sites.values() if s.passed)
        score += (passed / len(res.sites)) * 40.0
    # Speed weight (0 ~ 15)
    if res.speed_mbps > 0:
        score += min(res.speed_mbps / 100.0, 1.0) * 15.0
    # Latency weight (0 ~ 10)
    if res.latency_ms > 0:
        score += max(0.0, (1500.0 - res.latency_ms) / 1500.0) * 10.0
    return round(score, 2)


def format_display_name(res: NodeProbeResult, rename_cfg: Dict[str, Any], site_rules: List[SiteRule]) -> str:
    if not rename_cfg.get("enabled", True):
        return res.node.name

    parts: List[str] = []
    # Country + Purity
    loc_tag = ""
    if rename_cfg.get("include_country", True) and res.purity.country_code:
        loc_tag = res.purity.country_code
    if rename_cfg.get("include_purity", True) and res.purity.grade != "U":
        loc_tag = f"{loc_tag}·{res.purity.grade}" if loc_tag else f"{res.purity.grade}级"
    if loc_tag:
        parts.append(loc_tag)

    # AI tags
    if rename_cfg.get("include_ai_tags", True) and res.sites:
        ai_names = {r.name for r in site_rules if r.enabled and r.is_ai}
        passed_tags = [
            sr.short_tag
            for name, sr in res.sites.items()
            if sr.passed and name in ai_names
        ]
        if passed_tags:
            parts.append(" ".join(passed_tags[:4]))

    # Speed or latency
    if rename_cfg.get("include_speed", True):
        if res.speed_mbps > 0:
            parts.append(f"{res.speed_mbps:.0f}M")
        elif res.latency_ms > 0:
            parts.append(f"{res.latency_ms}ms")

    if not parts:
        return res.node.name
    return f"[{'|'.join(parts)}] {res.node.name}"


async def probe_connectivity(proxy: str, timeout: float = 5.0) -> Tuple[bool, int, str]:
    """Stage 1: lightweight 204 connectivity + TTFB latency."""
    for url in ("https://www.gstatic.com/generate_204", "http://cp.cloudflare.com/generate_204"):
        r = await http_request(
            url,
            method="GET",
            proxy=proxy,
            timeout=timeout,
            max_bytes=1024,
            allow_redirects=False,
            impersonate_chrome=False,
        )
        if r.ok and r.status in (200, 204):
            return True, max(1, r.latency_ms), ""
    return False, -1, r.error or f"HTTP {r.status}"


class ScanEngine:
    def __init__(self, store: ConfigStore):
        self.store = store
        self.results_path = store.data_dir / "last_results.json"
        self.selected_path = store.data_dir / "selected_nodes.json"
        self.history_dir = store.data_dir / "history"
        self.history_dir.mkdir(parents=True, exist_ok=True)
        self.purity_cache = PurityCache(
            store.data_dir / "purity_cache.db",
            ttl_hours=int(store.config.get("scan", {}).get("purity_cache_hours", 24)),
        )
        self.results: List[NodeProbeResult] = []
        self.selected_ids: List[str] = self._load_selected_ids()
        self._task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()

        self.state: Dict[str, Any] = {
            "running": False,
            "phase": "idle",
            "batch_index": 0,
            "batch_total": 0,
            "total_nodes": 0,
            "scanned_nodes": 0,
            "alive_nodes": 0,
            "core_used": "",
            "started_at": 0.0,
            "finished_at": 0.0,
            "last_error": "",
            "last_custom_ids": [],
            "logs": [],
        }
        self._load_cached_results()

    def _log(self, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        logs = self.state["logs"]
        logs.append(line)
        if len(logs) > 200:
            del logs[:-200]

    def _load_cached_results(self) -> None:
        if not self.results_path.exists():
            return
        try:
            raw = json.loads(self.results_path.read_text(encoding="utf-8"))
            loaded: List[NodeProbeResult] = []
            for item in raw.get("results", []):
                node = Node(**item["node"])
                purity = PurityInfo(**item.get("purity", {}))
                sites = {k: SiteResult(**v) for k, v in item.get("sites", {}).items()}
                loaded.append(
                    NodeProbeResult(
                        node=node,
                        alive=bool(item.get("alive", False)),
                        latency_ms=int(item.get("latency_ms", -1)),
                        speed_mbps=float(item.get("speed_mbps", 0.0)),
                        speed_source=str(item.get("speed_source", "")),
                        speed_error=str(item.get("speed_error", "")),
                        purity=purity,
                        sites=sites,
                        score=float(item.get("score", 0.0)),
                        display_name=str(item.get("display_name") or node.name),
                        tested_at=float(item.get("tested_at", 0.0)),
                        error=str(item.get("error", "")),
                    )
                )
            self.results = loaded
            self.state["total_nodes"] = len(loaded)
            self.state["alive_nodes"] = sum(1 for x in loaded if x.alive)
            self.state["finished_at"] = float(raw.get("finished_at", 0.0))
        except Exception:
            pass

    def _load_selected_ids(self) -> List[str]:
        if not self.selected_path.exists():
            return []
        try:
            data = json.loads(self.selected_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return [str(x) for x in data]
        except Exception:
            pass
        return []

    def save_selected_ids(self, ids: List[str]) -> List[str]:
        # Preserve order and deduplicate
        seen = set()
        clean: List[str] = []
        for x in ids:
            s = str(x).strip()
            if s and s not in seen:
                seen.add(s)
                clean.append(s)
        self.selected_ids = clean
        self.selected_path.write_text(json.dumps(clean, ensure_ascii=False, indent=2), encoding="utf-8")
        return clean

    def _save_results(self) -> None:
        now = self.state["finished_at"] or time.time()
        payload = {
            "finished_at": now,
            "results": [r.to_dict() for r in self.results],
        }
        raw_text = json.dumps(payload, ensure_ascii=False, indent=2)
        self.results_path.write_text(raw_text, encoding="utf-8")
        # Also archive timestamped snapshot (keep last 20 scans)
        try:
            snap_name = time.strftime("scan_%Y%m%d_%H%M%S.json", time.localtime(now))
            (self.history_dir / snap_name).write_text(raw_text, encoding="utf-8")
            snaps = sorted(self.history_dir.glob("scan_*.json"))
            for old in snaps[:-20]:
                old.unlink(missing_ok=True)
        except Exception:
            pass

    async def fetch_all_nodes(self) -> List[Node]:
        cfg = self.store.config
        subs = cfg.get("subscriptions", [])
        exclude_kw = cfg.get("scan", {}).get("exclude_keywords", [])
        default_proxy = str(cfg.get("fetch_proxy") or "").strip() or None

        all_nodes: List[Node] = []
        seen_ids = set()

        for sub in subs:
            if not sub.get("enabled", True):
                continue
            name = str(sub.get("name") or "订阅")
            url = str(sub.get("url") or "").strip()
            if not url:
                continue

            content = ""
            if url.startswith("http://") or url.startswith("https://"):
                px = default_proxy if sub.get("use_proxy", False) else None
                self._log(f"拉取订阅 [{name}] ...")
                r = await http_request(
                    url,
                    proxy=px,
                    timeout=20.0,
                    max_bytes=10 * 1024 * 1024,
                    impersonate_chrome=True,
                )
                if not r.ok or r.status >= 400:
                    # Retry with/without proxy automatically if first attempt failed
                    alt_px = None if px else default_proxy
                    if alt_px != px:
                        self._log(f"订阅 [{name}] 首次失败 ({r.status or r.error})，尝试切换直连/代理重试...")
                        r = await http_request(
                            url,
                            proxy=alt_px,
                            timeout=20.0,
                            max_bytes=10 * 1024 * 1024,
                            impersonate_chrome=True,
                        )
                if r.ok and r.status < 400:
                    content = r.text
                else:
                    self._log(f"订阅 [{name}] 拉取失败: {r.error or f'HTTP {r.status}'}")
                    continue
            else:
                # Support local file path or raw URI paste
                p = Path(url)
                if p.is_file():
                    content = p.read_text(encoding="utf-8", errors="replace")
                elif "://" in url:
                    content = url

            parsed = parse_subscription_content(content, source_sub=name, exclude_keywords=exclude_kw)
            added = 0
            for n in parsed:
                if n.id not in seen_ids:
                    seen_ids.add(n.id)
                    all_nodes.append(n)
                    added += 1
            self._log(f"订阅 [{name}] 解析到 {added} 个有效节点")

        return all_nodes

    def is_running(self) -> bool:
        return bool(self._task and not self._task.done())

    def start_scan_background(self, skip_speedtest: bool = False) -> bool:
        if self.is_running():
            return False
        self._stop_event.clear()
        self._task = asyncio.create_task(self.run_scan(skip_speedtest=skip_speedtest))
        return True

    def start_custom_scan_background(
        self,
        raw_text: str,
        skip_speedtest: bool = False,
        merge_with_existing: bool = True,
    ) -> Tuple[bool, List[Node], str]:
        """Parse pasted V2rayN/URI/Base64/Clash nodes and scan them immediately without subscriptions."""
        if self.is_running():
            return False, [], "当前已有扫描任务正在运行，请等待完成或先点击停止。"
        nodes = parse_subscription_content(raw_text or "", source_sub="手动粘贴", exclude_keywords=[])
        if not nodes:
            return (
                False,
                [],
                "未识别到有效节点链接（支持 vmess / vless / trojan / ss / hysteria2 / tuic / Base64 / Clash YAML）。",
            )
        self._stop_event.clear()
        self._task = asyncio.create_task(
            self.run_scan(
                skip_speedtest=skip_speedtest,
                custom_nodes=nodes,
                merge_with_existing=merge_with_existing,
            )
        )
        return True, nodes, ""

    def start_speed_retest_background(self, node_ids: Optional[List[str]] = None) -> bool:
        if self.is_running():
            return False
        self._stop_event.clear()
        self._task = asyncio.create_task(self.run_speed_retest(node_ids=node_ids))
        return True

    def stop_scan(self) -> None:
        self._stop_event.set()

    async def run_speed_retest(self, node_ids: Optional[List[str]] = None) -> List[NodeProbeResult]:
        """Re-run multi-CDN speedtest ONLY on specified nodes (or all alive nodes missing speed)."""
        cfg = self.store.config
        scan_cfg = cfg.get("scan", {})
        core_cfg = cfg.get("core", {})
        rename_cfg = cfg.get("rename", {})
        site_rules = self.store.get_site_rules()
        speed_sources = cfg.get("speed_sources", [])

        id_set = set(node_ids or [])
        targets = [
            r for r in self.results
            if r.alive and ((r.node.id in id_set) if id_set else (r.speed_mbps <= 0.0))
        ]
        if not targets:
            self._log("没有需要补测带宽的存活节点。")
            return self.results

        batch_size = max(5, min(40, int(scan_cfg.get("batch_size", 25))))
        batches = [targets[i : i + batch_size] for i in range(0, len(targets), batch_size)]

        self.state.update(
            {
                "running": True,
                "phase": "retest_speed",
                "batch_index": 0,
                "batch_total": len(batches),
                "total_nodes": len(targets),
                "scanned_nodes": 0,
                "last_error": "",
                "started_at": time.time(),
            }
        )
        self._log(f"开始多源补测带宽：共 {len(targets)} 个节点，分 {len(batches)} 批（{len(speed_sources)} 个备选 CDN 源）...")

        done_cnt = 0
        try:
            sp_conc = max(1, int(scan_cfg.get("speedtest_concurrency", 4)))
            sp_timeout = float(scan_cfg.get("speedtest_timeout_sec", 10.0))

            for b_idx, batch in enumerate(batches, start=1):
                if self._stop_event.is_set():
                    self._log("收到停止指令，中止补测。")
                    break
                self.state["batch_index"] = b_idx
                self.state["phase"] = f"retest_batch_{b_idx}"
                runner = CoreBatchRunner(
                    nodes=[r.node for r in batch],
                    preferred=str(core_cfg.get("preferred", "auto")),
                    sing_box_path=str(core_cfg.get("sing_box_path", "")),
                    xray_path=str(core_cfg.get("xray_path", "")),
                    base_port=int(core_cfg.get("base_port", 24000)),
                )
                try:
                    async with runner as proxy_map:
                        self.state["core_used"] = runner.core_used
                        sem = asyncio.Semaphore(sp_conc)

                        async def _one(res_item: NodeProbeResult):
                            nonlocal done_cnt
                            if self._stop_event.is_set():
                                return
                            px = proxy_map.get(res_item.node.id)
                            if not px:
                                return
                            async with sem:
                                mbps, src, err = await run_anti403_speedtest(px, speed_sources, timeout=sp_timeout)
                                res_item.speed_mbps = mbps
                                res_item.speed_source = src
                                res_item.speed_error = err
                                res_item.score = compute_node_score(res_item)
                                res_item.display_name = format_display_name(res_item, rename_cfg, site_rules)
                                done_cnt += 1
                                self.state["scanned_nodes"] = done_cnt

                        await asyncio.gather(*(_one(r) for r in batch))
                        ok_n = sum(1 for r in batch if r.speed_mbps > 0)
                        self._log(f"补测第 {b_idx}/{len(batches)} 批完成：{ok_n}/{len(batch)} 测出有效带宽")
                except Exception as e:
                    self._log(f"补测第 {b_idx} 批异常: {e}")

                self.results.sort(key=lambda r: (not r.alive, -r.score, r.latency_ms))

            self.state["finished_at"] = time.time()
            self._save_results()
            self._log(f"补测带宽完成！已刷新排序与本地订阅。")
            return self.results
        finally:
            self.state["running"] = False
            self.state["phase"] = "idle"

    async def run_scan(
        self,
        skip_speedtest: bool = False,
        custom_nodes: Optional[List[Node]] = None,
        merge_with_existing: bool = False,
    ) -> List[NodeProbeResult]:
        cfg = self.store.config
        scan_cfg = cfg.get("scan", {})
        core_cfg = cfg.get("core", {})
        rename_cfg = cfg.get("rename", {})
        site_rules = self.store.get_site_rules()
        speed_sources = cfg.get("speed_sources", [])

        is_custom = custom_nodes is not None
        preserved_results: List[NodeProbeResult] = list(self.results) if (is_custom and merge_with_existing) else []

        self.state.update(
            {
                "running": True,
                "phase": "custom_init" if is_custom else "fetching",
                "batch_index": 0,
                "batch_total": 0,
                "total_nodes": 0,
                "scanned_nodes": 0,
                "alive_nodes": 0,
                "last_error": "",
                "last_custom_ids": [n.id for n in custom_nodes] if is_custom else [],
                "started_at": time.time(),
                "finished_at": 0.0,
            }
        )
        self.state["logs"].clear()
        self._log("开始手动粘贴节点即时检测..." if is_custom else "开始节点清洗任务...")

        try:
            if is_custom:
                nodes = list(custom_nodes or [])
            else:
                nodes = await self.fetch_all_nodes()
            if not nodes:
                msg = "未解析到任何有效节点链接。" if is_custom else "未获取到任何节点，请先在配置中添加有效订阅链接。"
                self._log(msg)
                self.state["last_error"] = msg
                return self.results

            def _combine_results(new_items: List[NodeProbeResult]) -> List[NodeProbeResult]:
                if not preserved_results:
                    combined = list(new_items)
                else:
                    merged_map: Dict[str, NodeProbeResult] = {r.node.id: r for r in preserved_results}
                    for r in new_items:
                        merged_map[r.node.id] = r
                    combined = list(merged_map.values())
                combined.sort(key=lambda r: (not r.alive, -r.score, r.latency_ms))
                return combined

            batch_size = max(5, min(50, int(scan_cfg.get("batch_size", 25))))
            batches = [nodes[i : i + batch_size] for i in range(0, len(nodes), batch_size)]
            self.state["total_nodes"] = len(nodes)
            self.state["batch_total"] = len(batches)
            self._log(f"共 {len(nodes)} 个去重节点，分为 {len(batches)} 批（每批最多 {batch_size} 个）")

            all_results: List[NodeProbeResult] = []
            do_speed = bool(scan_cfg.get("enable_speedtest", True)) and not skip_speedtest
            speed_budget = int(scan_cfg.get("speedtest_max_nodes", 40))  # 0 = unlimited
            speed_done_count = 0

            for b_idx, batch in enumerate(batches, start=1):
                if self._stop_event.is_set():
                    self._log("收到停止指令，中止后续批次。")
                    break

                self.state["batch_index"] = b_idx
                self.state["phase"] = f"batch_{b_idx}_core"
                self._log(f"=== 第 {b_idx}/{len(batches)} 批：启动本地核心 ({len(batch)} 节点) ===")

                runner = CoreBatchRunner(
                    nodes=batch,
                    preferred=str(core_cfg.get("preferred", "auto")),
                    sing_box_path=str(core_cfg.get("sing_box_path", "")),
                    xray_path=str(core_cfg.get("xray_path", "")),
                    base_port=int(core_cfg.get("base_port", 24000)),
                )

                try:
                    async with runner as proxy_map:
                        self.state["core_used"] = runner.core_used
                        if not proxy_map:
                            self._log(f"第 {b_idx} 批无可用出站节点，跳过。")
                            continue

                        # ---- Stage 1: Connectivity & Latency ----
                        self.state["phase"] = f"batch_{b_idx}_stage1_latency"
                        s1_timeout = float(scan_cfg.get("stage1_timeout_sec", 5.0))
                        max_lat = int(scan_cfg.get("max_latency_ms", 2500))
                        s1_sem = asyncio.Semaphore(int(scan_cfg.get("stage1_concurrency", 25)))

                        batch_res: Dict[str, NodeProbeResult] = {
                            n.id: NodeProbeResult(node=n, display_name=n.name, tested_at=time.time())
                            for n in batch
                        }

                        async def _stage1(node: Node):
                            px = proxy_map.get(node.id)
                            if not px:
                                batch_res[node.id].error = "核心不支持该协议/参数无效"
                                return
                            async with s1_sem:
                                ok, ms, err = await probe_connectivity(px, timeout=s1_timeout)
                                res = batch_res[node.id]
                                if ok and ms <= max_lat:
                                    res.alive = True
                                    res.latency_ms = ms
                                else:
                                    res.alive = False
                                    res.latency_ms = ms
                                    res.error = err or (f"延迟过高({ms}ms)" if ok else "连接超时")

                        await asyncio.gather(*(_stage1(n) for n in batch))
                        alive_nodes = [n for n in batch if batch_res[n.id].alive]
                        self._log(f"第 {b_idx} 批 Stage 1 连通存活: {len(alive_nodes)}/{len(batch)}")

                        # ---- Stage 2: Egress IP + Deduplicated Purity Grading ----
                        if alive_nodes and scan_cfg.get("enable_purity", True) and not self._stop_event.is_set():
                            self.state["phase"] = f"batch_{b_idx}_stage2_purity"
                            ip_sem = asyncio.Semaphore(12)
                            node_ip_hints: Dict[str, Tuple[str, str]] = {}

                            async def _get_ip(node: Node):
                                async with ip_sem:
                                    ip, cc = await fetch_egress_ip(proxy_map[node.id], timeout=6.0)
                                    node_ip_hints[node.id] = (ip, cc)

                            await asyncio.gather(*(_get_ip(n) for n in alive_nodes))

                            # Deduplicate unique egress IPs before querying purity APIs
                            unique_ips: Dict[str, str] = {}
                            for ip, cc in node_ip_hints.values():
                                if ip and ip not in unique_ips:
                                    unique_ips[ip] = cc

                            self._log(f"第 {b_idx} 批识别出口 IP: {len(unique_ips)} 个独立落地")
                            purity_map: Dict[str, PurityInfo] = {}
                            p_sem = asyncio.Semaphore(4)

                            async def _query_p(ip: str, cc: str):
                                async with p_sem:
                                    purity_map[ip] = await query_ip_purity(
                                        ip=ip,
                                        country_hint=cc,
                                        cache=self.purity_cache,
                                        direct_proxy=str(cfg.get("fetch_proxy") or "").strip() or None,
                                    )

                            await asyncio.gather(*(_query_p(ip, cc) for ip, cc in unique_ips.items()))

                            for n in alive_nodes:
                                ip, cc = node_ip_hints.get(n.id, ("", ""))
                                if ip and ip in purity_map:
                                    batch_res[n.id].purity = purity_map[ip]
                                elif ip:
                                    batch_res[n.id].purity = PurityInfo(ip=ip, country_code=cc)

                        # ---- Stage 3: Multi-site AI & Custom Unlock Probes ----
                        enabled_rules = [r for r in site_rules if r.enabled]
                        if alive_nodes and enabled_rules and not self._stop_event.is_set():
                            self.state["phase"] = f"batch_{b_idx}_stage3_sites"
                            site_timeout = float(scan_cfg.get("site_timeout_sec", 8.0))
                            site_sem = asyncio.Semaphore(int(scan_cfg.get("site_concurrency", 10)))

                            async def _probe_node_sites(node: Node):
                                if self._stop_event.is_set():
                                    return
                                async with site_sem:
                                    batch_res[node.id].sites = await probe_sites_for_node(
                                        proxy_map[node.id],
                                        enabled_rules,
                                        timeout=site_timeout,
                                    )

                            await asyncio.gather(*(_probe_node_sites(n) for n in alive_nodes))
                            self._log(f"第 {b_idx} 批 Stage 3 站点解锁探测完成 ({len(enabled_rules)} 个站点)")

                        # ---- Stage 4: Anti-403 Multi-CDN Speedtest ----
                        if alive_nodes and do_speed and speed_sources and not self._stop_event.is_set():
                            # Prioritize by purity + latency within batch
                            candidates = sorted(
                                alive_nodes,
                                key=lambda n: (
                                    -PURITY_ORDER.get(batch_res[n.id].purity.grade, 0),
                                    batch_res[n.id].latency_ms,
                                ),
                            )
                            if speed_budget > 0:
                                remain = max(0, speed_budget - speed_done_count)
                                candidates = candidates[:remain]

                            if candidates:
                                self.state["phase"] = f"batch_{b_idx}_stage4_speed"
                                sp_sem = asyncio.Semaphore(max(1, int(scan_cfg.get("speedtest_concurrency", 2))))
                                sp_timeout = float(scan_cfg.get("speedtest_timeout_sec", 12.0))

                                async def _speed(node: Node):
                                    if self._stop_event.is_set():
                                        return
                                    async with sp_sem:
                                        mbps, src, err = await run_anti403_speedtest(
                                            proxy_map[node.id],
                                            speed_sources,
                                            timeout=sp_timeout,
                                        )
                                        r = batch_res[node.id]
                                        r.speed_mbps = mbps
                                        r.speed_source = src
                                        r.speed_error = err

                                await asyncio.gather(*(_speed(n) for n in candidates))
                                speed_done_count += len(candidates)
                                ok_sp = sum(1 for n in candidates if batch_res[n.id].speed_mbps > 0)
                                self._log(f"第 {b_idx} 批 Stage 4 防403测速完成: {ok_sp}/{len(candidates)} 有有效速率")

                        for n in batch:
                            r = batch_res[n.id]
                            r.score = compute_node_score(r)
                            r.display_name = format_display_name(r, rename_cfg, site_rules)
                            all_results.append(r)

                except Exception as e:
                    self._log(f"第 {b_idx} 批核心执行异常: {e}")
                    self.state["last_error"] = str(e)
                    for n in batch:
                        all_results.append(NodeProbeResult(node=n, display_name=n.name, error=str(e)))

                self.state["scanned_nodes"] = len(all_results)
                self.state["alive_nodes"] = sum(1 for x in all_results if x.alive)
                # Update live results after each batch so UI & /sub see progress incrementally
                self.results = _combine_results(all_results)

            self.state["finished_at"] = time.time()
            self._save_results()
            self._log(
                f"{'即时检测' if is_custom else '扫描'}完成！本次存活 {self.state['alive_nodes']}/{self.state['total_nodes']} 个节点，列表与本地订阅已刷新。"
            )
            return self.results
        finally:
            self.state["running"] = False
            self.state["phase"] = "idle"

    def select_nodes(
        self,
        group: str = "all",
        site_name: str = "",
        min_purity: str = "",
        min_speed: float = 0.0,
        countries: Optional[List[str]] = None,
        strict_ai: bool = False,
    ) -> List[Tuple[Node, str]]:
        """Filter and return [(Node, display_name)] for subscription endpoints."""
        cfg = self.store.config
        site_rules = self.store.get_site_rules()
        enabled_ai = [r.name for r in site_rules if r.enabled and r.is_ai]
        min_fast = float(cfg.get("scan", {}).get("min_speed_mbps_fast", 15.0))
        country_set = {c.strip().upper() for c in (countries or []) if c.strip()}
        min_p_val = PURITY_ORDER.get(min_purity.upper(), 0) if min_purity else 0

        selected: List[NodeProbeResult] = []
        for r in self.results:
            if not r.alive:
                continue
            if min_p_val and PURITY_ORDER.get(r.purity.grade, 0) < min_p_val:
                continue
            if min_speed > 0 and r.speed_mbps < min_speed:
                continue
            if country_set and r.purity.country_code.upper() not in country_set:
                continue

            if group == "all":
                selected.append(r)
            elif group == "selected":
                if r.node.id in self.selected_ids:
                    selected.append(r)
            elif group == "pure":
                if PURITY_ORDER.get(r.purity.grade, 0) >= PURITY_ORDER["A"]:
                    selected.append(r)
            elif group == "fast":
                if r.speed_mbps >= max(min_speed, min_fast):
                    selected.append(r)
            elif group == "ai":
                if not enabled_ai:
                    selected.append(r)
                else:
                    passed = sum(1 for s in enabled_ai if s in r.sites and r.sites[s].passed)
                    need = len(enabled_ai) if strict_ai else min(2, len(enabled_ai))
                    if passed >= need:
                        selected.append(r)
            elif group == "site" and site_name:
                target = site_name.strip().lower()
                matched = False
                for k, sr in r.sites.items():
                    if (k.lower() == target or sr.short_tag.lower() == target) and sr.passed:
                        matched = True
                        break
                if matched:
                    selected.append(r)

        selected.sort(key=lambda r: (-r.score, -r.speed_mbps, r.latency_ms))
        return [(r.node, r.display_name or r.node.name) for r in selected]
