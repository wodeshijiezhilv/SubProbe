# SubProbe · 节点纯净度、AI 解锁与本地订阅清洗引擎

完全独立的 Python 后台引擎（可打包为免 Python 环境的独立 `.zip`），专为解决 V2rayN 测速假 `0.0` / CF `403` 误杀、出口 IP `none`、无纯净度分级以及缺少 AI 平台解锁检测等痛点设计。

## 核心能力
- **零外部插件依赖**：首次运行自动生成独立的 `config.json`，自带主流 AI 站点探针（ChatGPT、OpenAI-API、Claude、Gemini、Grok、Muse、GitHub），并可在 Web 面板随时增删自定义站点。
- **免订阅单节点 / 剪贴板即时检测**：无需配置订阅源，直接从 V2rayN `Ctrl+C` 复制 1 条或多条节点链接（支持 VMess / VLESS / Trojan / SS / Hysteria2 / TUIC / Base64 / Clash YAML），点击「剪贴板粘贴并快测」或粘贴后按 `Ctrl+Enter` 即可秒级检测延迟、出口 IP 纯净度、AI 解锁与可选测速，并可合并到现有节点列表或一键复制打标节点。
- **单核多端口分批扫描**：针对 100+ 节点默认每批 25 个，只拉起 **1 个**临时 `sing-box.exe`（兼容 `1.12+/1.14+` 新语法）或 `xray.exe` 进程，且自带坏节点自动隔离校验。
- **IP 出口多源获取 + 去重 + 24h SQLite 缓存 + `S/A/B/C/D` 纯净度分级**：
  - `S·原生住宅` / `A·优质ISP` / `B·干净机房` / `C·普通机房` / `D·高危脏IP`
- **防误判站点解锁探测**：基于 `curl_cffi` 模拟 Chrome TLS 指纹，精准区分 `✓ 可用`、`⚠ CF风控(403)`、`✗ 地区封锁`、`✗ 不通`。
- **防 403 多 CDN 测速**：`AppleCDN → CacheFly → GoogleCDN → Cloudflare` 自动降级，不再因为 CF 403 直接归零。
- **GitHub Releases 自动检测更新**：支持启动静默检查、多通道（配置代理/系统代理/直连/镜像）回退、Fail-Closed SHA-256 强制校验与无损热覆盖升级（自动备份 `config.json` 与 `data/`）。
- **本地分组订阅服务**（直接填入 V2rayN 订阅设置定时更新）：
  - `http://127.0.0.1:18080/sub/all`（全部存活，按综合分排序并自动打标）
  - `http://127.0.0.1:18080/sub/ai`（主流 AI 综合解锁组）
  - `http://127.0.0.1:18080/sub/pure`（`S / A` 高纯净度组）
  - `http://127.0.0.1:18080/sub/fast`（高带宽下载组）
  - `http://127.0.0.1:18080/sub/site/Claude`（按任意站点名动态筛出解锁节点）
  - 可附加 `?format=base64|clash|plain&min_purity=B&min_speed=10&country=US,JP`

## 快速启动
```powershell
# 启动本地服务并自动打开浏览器面板
python subprobe.py serve --open

# 命令行单次扫描
python subprobe.py scan
```

## 打包为独立分发包（供右键工具箱资源下载中心使用）
```powershell
.\build_dist.ps1 -Version "0.2.3"
```
输出位于 `dist\SubProbe-v0.2.3-win64.zip`、`dist\SubProbe-win64.zip`、`dist\SHA256SUMS.txt` 与 `dist\manifest.json`。

## 下载（Windows 免 Python 环境）

- 最新版直链（推荐，工具箱/脚本引用请用这个）：https://github.com/wodeshijiezhilv/SubProbe/releases/latest/download/SubProbe-win64.zip
- 指定版本 v0.2.3：https://github.com/wodeshijiezhilv/SubProbe/releases/download/v0.2.3/SubProbe-v0.2.3-win64.zip
- 全部版本：https://github.com/wodeshijiezhilv/SubProbe/releases

解压后运行 `SubProbe.exe serve --open`，浏览器会自动打开本地面板（默认 http://127.0.0.1:18080/ ）。

## 使用前提

- 需要本机已有 `sing-box.exe`（1.12+/1.14+）或 `xray.exe` 核心，SubProbe 会自动探测常见路径，也可在面板/`config.json` 的 `core` 里手动指定。
- 首次运行自动生成 `config.json`，在面板里填入自己的订阅链接即可。

## 配置与隐私

`config.json` 含有你的真实订阅链接，`data/` 含有扫描结果与缓存。这两者已写入 `.gitignore`，请勿把它们提交到仓库或分享给他人。
