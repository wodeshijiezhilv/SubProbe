from __future__ import annotations

import argparse
import asyncio
import sys
import webbrowser
from pathlib import Path

from aiohttp import web

from src.config_store import ConfigStore
from src.pipeline import ScanEngine
from src.web_server import create_web_app


async def _run_cli_scan(store: ConfigStore, skip_speed: bool) -> int:
    engine = ScanEngine(store)
    results = await engine.run_scan(skip_speedtest=skip_speed)
    alive = [r for r in results if r.alive]
    print(f"\n扫描完成: 存活 {len(alive)}/{len(results)}")
    for r in alive[:20]:
        sites_ok = [s.short_tag for s in r.sites.values() if s.passed]
        print(
            f"  [{r.purity.grade}] {r.latency_ms:4d}ms | {r.speed_mbps:6.1f}Mbps | "
            f"{r.purity.country_code or '--':2s} {r.purity.ip:15s} | "
            f"AI:{','.join(sites_ok) or '-':15s} | {r.node.name}"
        )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SubProbe - 节点纯净度、AI解锁与本地订阅清洗引擎")
    parser.add_argument("command", nargs="?", default="serve", choices=["serve", "scan"], help="运行模式: serve(默认) 或 scan")
    parser.add_argument("--config", type=str, default="", help="自定义 config.json 路径")
    parser.add_argument("--host", type=str, default="", help="覆盖监听地址")
    parser.add_argument("--port", type=int, default=0, help="覆盖监听端口")
    parser.add_argument("--open", action="store_true", help="启动服务后自动打开浏览器面板")
    parser.add_argument("--skip-speedtest", action="store_true", help="scan 模式下跳过测速")
    args = parser.parse_args()

    cfg_path = Path(args.config) if args.config else None
    store = ConfigStore(cfg_path)

    if args.command == "scan":
        return asyncio.run(_run_cli_scan(store, skip_speed=args.skip_speedtest))

    host = args.host or str(store.config.get("server", {}).get("host", "127.0.0.1"))
    port = args.port or int(store.config.get("server", {}).get("port", 18080))
    engine = ScanEngine(store)
    app = create_web_app(store, engine)

    url = f"http://{host}:{port}/"
    print(f"SubProbe 本地服务已启动: {url}")
    print(f"  - V2rayN 通用订阅: {url}sub/all")
    print(f"  - AI 解锁分组订阅: {url}sub/ai")
    print(f"  - S/A 纯净度订阅 : {url}sub/pure")
    print(f"  - 配置文件路径   : {store.config_path}")

    if args.open:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    web.run_app(app, host=host, port=port, print=None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
