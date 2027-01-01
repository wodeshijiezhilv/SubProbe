"""SubProbe GitHub Releases 更新检查、SHA-256 强制校验与无损热升级模块。

设计要点：
1. 显式跟随 HTTPS 301/302/303/307/308 重定向，拒绝非 HTTPS 降级、0 字节空包与 HTML 错误页。
2. 严格资产匹配：匹配 SubProbe-v*-win64.zip / SubProbe-win64.zip，忽略侧车/插件/源码/未校验包。
3. Fail-Closed 校验：支持 SHA256SUMS.txt 与 SubProbe 自带 manifest.json，缺失摘要或哈希不一致时一律中止升级。
4. 多通道网络回退：SubProbe fetch_proxy（若配置） -> 系统代理 -> 直连绕过代理 -> gh-proxy.com / hk.gh-proxy.com 镜像。
5. 源码运行模式仅下载并校验至 dist/（不覆盖 .py）；PyInstaller 打包模式支持配置备份、Zip Slip 防护与回滚热更新。
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

from . import __version__ as APP_VERSION

DEFAULT_GITHUB_REPO = "wodeshijiezhilv/SubProbe"
_MIRROR_PREFIXES = ("https://gh-proxy.com/", "https://hk.gh-proxy.com/")
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_EXCLUDE_ASSET_TOKENS = ("_unverified", "addon", "plugin", "sidecar", "mcp", "source", "debug", "symbol")
_VERSIONED_ZIP_RE = re.compile(r"^subprobe[_-]v?\d[\w.]*[_-](?:win64|amd64)(?:[_-]bin)?\.zip$", re.IGNORECASE)
_GENERIC_ZIP_RE = re.compile(r"^subprobe[_-](?:win64|amd64)(?:[_-]bin)?\.zip$", re.IGNORECASE)


@dataclass
class UpdateCheckResult:
    has_update: bool
    current_version: str
    latest_version: str
    tag_name: str
    release_name: str
    release_notes: str
    html_url: str
    repo_slug: str
    used_source: str = ""
    zip_url: str = ""
    zip_name: str = ""
    zip_size: int = 0
    checksum_url: str = ""
    checksum_name: str = ""
    is_prerelease: bool = False
    is_draft: bool = False
    checked_at: int = field(default_factory=lambda: int(time.time()))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SelectedAssets:
    zip_asset: dict[str, Any] = field(default_factory=dict)
    checksum_asset: dict[str, Any] = field(default_factory=dict)


def normalize_repo_slug(raw: str) -> str:
    """规范化 GitHub 仓库标识为 owner/repo；占位符或非法格式返回空字符串。"""
    s = (raw or "").strip()
    if not s:
        return ""
    if s.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(s)
        if parsed.netloc.lower() not in ("github.com", "www.github.com"):
            return ""
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) < 2:
            return ""
        s = f"{parts[0]}/{parts[1]}"
    s = s.strip("/")
    if s.lower().endswith(".git"):
        s = s[:-4]
    if not _REPO_SLUG_RE.fullmatch(s):
        return ""
    owner, repo = s.split("/", 1)
    if owner.upper() in ("OWNER", "YOUR_USERNAME", "USERNAME", "EXAMPLE"):
        return ""
    if repo.lower() in ("repo", "repository"):
        return ""
    return f"{owner}/{repo}"


def parse_comparable_version(raw: str) -> tuple[int, int, int, int]:
    """解析语义化版本号为 4 元整数元组（忽略 v 前缀与 -rc/+build 后缀）。"""
    s = (raw or "").strip()
    if s.lower().startswith("v"):
        s = s[1:]
    for sep in ("-", "+"):
        idx = s.find(sep)
        if idx > 0:
            s = s[:idx]
    s = s.strip()
    if not s:
        return (0, 0, 0, 0)
    nums: list[int] = []
    for part in s.split(".")[:4]:
        m = re.match(r"^\d+", part.strip())
        nums.append(int(m.group(0)) if m else 0)
    while len(nums) < 4:
        nums.append(0)
    return (nums[0], nums[1], nums[2], nums[3])


def is_newer_version(latest: str, current: str) -> bool:
    return parse_comparable_version(latest) > parse_comparable_version(current)


def select_release_assets(assets: list[dict[str, Any]]) -> SelectedAssets:
    """严格筛选 SubProbe Release 资产（优先带版本号的 win64 zip 与 SHA256SUMS.txt，兼容 manifest.json）。"""
    sel = SelectedAssets()
    has_versioned_zip = False
    checksum_priority = 0  # 3: sha256sums.txt, 2: *.sha256/sha256sums, 1: manifest.json

    for asset in assets or []:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "").strip()
        url = str(asset.get("browser_download_url") or "").strip()
        if not name or not url:
            continue
        low = name.lower()

        if low == "sha256sums.txt":
            sel.checksum_asset = asset
            checksum_priority = 3
            continue
        if (low == "sha256sums" or low.endswith(".sha256")) and checksum_priority < 2:
            sel.checksum_asset = asset
            checksum_priority = 2
            continue
        if low == "manifest.json" and checksum_priority < 1:
            sel.checksum_asset = asset
            checksum_priority = 1
            continue

        if any(tok in low for tok in _EXCLUDE_ASSET_TOKENS):
            continue

        if _VERSIONED_ZIP_RE.fullmatch(name):
            sel.zip_asset = asset
            has_versioned_zip = True
        elif not has_versioned_zip and not sel.zip_asset and _GENERIC_ZIP_RE.fullmatch(name):
            sel.zip_asset = asset

    return sel


def parse_expected_sha256(sums_text: str, target_filename: str, checksum_filename: str = "") -> Optional[str]:
    """解析校验文件中的期望 SHA-256，兼容 SHA256SUMS.txt 与 SubProbe manifest.json。"""
    if not sums_text or not target_filename:
        return None
    clean_target = Path(target_filename.replace("\\", "/")).name.strip().lower()
    if not clean_target:
        return None

    stripped = sums_text.lstrip("\ufeff").strip()
    if checksum_filename.lower().endswith(".json") or stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
            if isinstance(doc, dict) and isinstance(doc.get("packages"), list):
                for pkg in doc["packages"]:
                    if not isinstance(pkg, dict):
                        continue
                    digest = str(pkg.get("sha256") or "").strip()
                    if not _HEX64_RE.fullmatch(digest):
                        continue
                    fname = Path(str(pkg.get("filename") or "").replace("\\", "/")).name.strip().lower()
                    if fname == clean_target:
                        return digest.lower()
                    urls = pkg.get("urls") or []
                    if isinstance(urls, list):
                        for u in urls:
                            uname = Path(urllib.parse.urlparse(str(u)).path).name.strip().lower()
                            if uname == clean_target:
                                return digest.lower()
        except Exception:
            pass
        return None

    for raw_line in sums_text.splitlines():
        line = raw_line.lstrip("\ufeff").strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"[\t ]+", line, maxsplit=1)
        if len(parts) != 2:
            continue
        digest, fname = parts[0].strip(), parts[1].strip()
        if fname.startswith("*"):
            fname = fname[1:].strip()
        base = Path(fname.replace("\\", "/")).name.strip().lower()
        if _HEX64_RE.fullmatch(digest) and base == clean_target:
            return digest.lower()
    return None


def compute_file_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def build_attempt_urls(url: str, fetch_proxy: str = "") -> list[tuple[str, str, Optional[str]]]:
    """生成 (URL, 通道标签, 代理配置) 尝试序列：
    1. 配置的 fetch_proxy（仅 http/https 代理，可选）
    2. 系统代理 (proxy_mode='system')
    3. 直连绕过代理 (proxy_mode='direct')
    4. 国内镜像加速 (proxy_mode='direct')
    """
    attempts: list[tuple[str, str, Optional[str]]] = []
    fp = (fetch_proxy or "").strip()
    if fp and fp.lower().startswith(("http://", "https://")):
        attempts.append((url, "配置代理", fp))
    attempts.append((url, "GitHub 系统代理", "__SYSTEM__"))
    attempts.append((url, "GitHub 直连", None))
    if url.startswith(("https://api.github.com/", "https://github.com/")):
        for prefix in _MIRROR_PREFIXES:
            attempts.append((prefix + url, "镜像加速", None))
    return attempts


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _build_opener(proxy_spec: Optional[str]) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if proxy_spec is None:
        handlers.append(urllib.request.ProxyHandler({}))
    elif proxy_spec != "__SYSTEM__":
        handlers.append(urllib.request.ProxyHandler({"http": proxy_spec, "https": proxy_spec}))
    return urllib.request.build_opener(*handlers)


def _http_open_follow_https(
    url: str,
    headers: dict[str, str],
    timeout: float,
    proxy_spec: Optional[str],
    max_hops: int = 8,
) -> http.client.HTTPResponse:
    """显式跟随 HTTPS 重定向（最多 8 跳），拒绝降级到 HTTP 与空 Location。"""
    cur_url = url
    opener = _build_opener(proxy_spec)
    initial_host = urllib.parse.urlparse(url).netloc.lower()

    for _ in range(max_hops):
        parsed = urllib.parse.urlparse(cur_url)
        if parsed.scheme.lower() != "https":
            raise ValueError(f"拒绝非 HTTPS 重定向或地址：{cur_url}")
        req_headers = dict(headers)
        if parsed.netloc.lower() != initial_host:
            req_headers.pop("Authorization", None)
        req = urllib.request.Request(cur_url, headers=req_headers, method="GET")
        try:
            return opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            if 300 <= code < 400:
                loc = exc.headers.get("Location") if exc.headers else None
                try:
                    exc.close()
                except Exception:
                    pass
                if not loc:
                    raise RuntimeError(f"HTTP {code} 重定向缺少 Location") from None
                cur_url = urllib.parse.urljoin(cur_url, loc)
                continue
            body_preview = ""
            try:
                body_preview = exc.read(512).decode("utf-8", errors="replace").strip()
            except Exception:
                pass
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            if code in (403, 429) and "rate limit" in body_preview.lower():
                raise RuntimeError(f"HTTP {code}: GitHub API 触发频率限制") from None
            raise RuntimeError(f"HTTP {code}") from None
    raise RuntimeError("重定向次数过多")


def http_get_bytes(
    url: str,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 12.0,
    fetch_proxy: str = "",
) -> tuple[bytes, str]:
    """多通道 GET 小文件/JSON，拒绝 0 字节响应，返回 (bytes, used_source)。"""
    hdrs = {"User-Agent": f"SubProbe/{APP_VERSION}"}
    if headers:
        hdrs.update(headers)
    last_err: Optional[Exception] = None
    saw_404 = False
    saw_rate_limit = False

    for target_url, label, proxy_spec in build_attempt_urls(url, fetch_proxy=fetch_proxy):
        try:
            resp = _http_open_follow_https(target_url, hdrs, timeout=timeout, proxy_spec=proxy_spec)
            try:
                data = resp.read()
            finally:
                resp.close()
            if not data:
                raise RuntimeError("返回内容为空（0 字节）")
            return data, label
        except Exception as exc:
            last_err = exc
            msg = str(exc)
            if "HTTP 404" in msg:
                saw_404 = True
            if "频率限制" in msg or "HTTP 429" in msg:
                saw_rate_limit = True

    if saw_404:
        raise RuntimeError("HTTP 404")
    if saw_rate_limit:
        raise RuntimeError("GitHub API 触发频率限制，请稍后再试或直接打开发行页")
    raise RuntimeError(str(last_err or "无法连接 GitHub Releases"))


def http_download_file(
    url: str,
    dest_path: Path,
    timeout: float = 45.0,
    fetch_proxy: str = "",
    on_progress: Optional[Callable[[int], None]] = None,
) -> str:
    """多通道流式下载文件，拒绝 0 字节与 HTML 错误页。"""
    hdrs = {"User-Agent": f"SubProbe/{APP_VERSION}"}
    last_err: Optional[Exception] = None
    dest_path.parent.mkdir(parents=True, exist_ok=True)

    for target_url, label, proxy_spec in build_attempt_urls(url, fetch_proxy=fetch_proxy):
        try:
            resp = _http_open_follow_https(target_url, hdrs, timeout=timeout, proxy_spec=proxy_spec)
            try:
                ctype = str(resp.headers.get("Content-Type") or "").lower()
                if "text/html" in ctype and not dest_path.name.lower().endswith((".html", ".htm")):
                    raise RuntimeError(f"下载目标返回了 HTML 页面（{ctype}），可能被拦截或镜像异常")
                total_raw = resp.headers.get("Content-Length")
                total = int(total_raw) if total_raw and total_raw.isdigit() else 0
                got = 0
                last_pct = -1
                with dest_path.open("wb") as out:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        out.write(chunk)
                        got += len(chunk)
                        if total > 0 and on_progress is not None:
                            pct = min(100, got * 100 // total)
                            if pct != last_pct:
                                last_pct = pct
                                on_progress(pct)
            finally:
                resp.close()
            if got <= 0:
                raise RuntimeError("下载结果为空文件（0 字节）")
            return label
        except Exception as exc:
            last_err = exc
            try:
                if dest_path.exists():
                    dest_path.unlink()
            except OSError:
                pass
    raise RuntimeError(f"下载更新包失败：{last_err or url}")


def check_latest_release(
    repo_slug: str = DEFAULT_GITHUB_REPO,
    current_version: str = APP_VERSION,
    fetch_proxy: str = "",
) -> UpdateCheckResult:
    """查询 GitHub Releases latest 接口并严格筛选资产。"""
    clean_repo = normalize_repo_slug(repo_slug)
    if not clean_repo:
        raise ValueError("尚未配置有效的 GitHub 仓库（格式：owner/repo）")

    api_url = f"https://api.github.com/repos/{clean_repo}/releases/latest"
    hdrs = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    try:
        raw, source = http_get_bytes(api_url, headers=hdrs, timeout=12.0, fetch_proxy=fetch_proxy)
    except RuntimeError as exc:
        if "HTTP 404" in str(exc):
            raise RuntimeError(
                f"仓库 {clean_repo} 尚未发布任何正式 Release（当前版本 v{current_version}）"
            ) from None
        raise RuntimeError(f"检查更新失败：{exc}") from None

    try:
        dto = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"GitHub API 返回内容无法解析：{exc}") from None

    if not isinstance(dto, dict) or not str(dto.get("tag_name") or "").strip():
        raise RuntimeError("GitHub Release 响应缺少 tag_name 字段")

    tag = str(dto["tag_name"]).strip()
    latest_clean = tag[1:] if tag.lower().startswith("v") else tag
    is_draft = bool(dto.get("draft"))
    is_pre = bool(dto.get("prerelease"))
    assets_raw = dto.get("assets")
    assets = assets_raw if isinstance(assets_raw, list) else []
    selected = select_release_assets(assets)

    html_url = str(dto.get("html_url") or f"https://github.com/{clean_repo}/releases").strip()
    notes = str(dto.get("body") or "").strip() or "该版本未附带更新说明。"
    rel_name = str(dto.get("name") or tag).strip()

    return UpdateCheckResult(
        has_update=is_newer_version(tag, current_version) and not is_draft and not is_pre,
        current_version=current_version,
        latest_version=latest_clean,
        tag_name=tag,
        release_name=rel_name,
        release_notes=notes,
        html_url=html_url,
        repo_slug=clean_repo,
        used_source=source,
        zip_url=str(selected.zip_asset.get("browser_download_url") or ""),
        zip_name=str(selected.zip_asset.get("name") or ""),
        zip_size=int(selected.zip_asset.get("size") or 0),
        checksum_url=str(selected.checksum_asset.get("browser_download_url") or ""),
        checksum_name=str(selected.checksum_asset.get("name") or ""),
        is_prerelease=is_pre,
        is_draft=is_draft,
    )


def safe_extract_zip(zip_path: Path, stage_dir: Path, required_file: str = "SubProbe.exe") -> Path:
    """安全解压更新 ZIP（拦截 Zip Slip 路径穿越）并返回包含主程序的根目录。"""
    stage_dir.mkdir(parents=True, exist_ok=True)
    root_resolved = stage_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            member_name = info.filename.replace("\\", "/")
            if not member_name or member_name.startswith("/") or ":" in member_name.split("/", 1)[0]:
                raise RuntimeError(f"更新包包含非法路径：{info.filename}")
            target = (stage_dir / member_name).resolve()
            try:
                target.relative_to(root_resolved)
            except ValueError:
                raise RuntimeError(f"更新包存在路径穿越风险：{info.filename}") from None
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)

    if required_file:
        if (stage_dir / required_file).is_file():
            return stage_dir
        matches = [p for p in stage_dir.rglob(required_file) if p.is_file()]
        if not matches:
            raise RuntimeError(f"更新压缩包中缺少核心主程序 {required_file}，已中止。")
        return matches[0].parent
    return stage_dir


def backup_configs_before_upgrade(base_dir: Path, version: str) -> Path:
    """升级前备份 config.json 与 data/ 目录。"""
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    dst = base_dir / "backups" / f"pre_upgrade_v{version}_{stamp}"
    dst.mkdir(parents=True, exist_ok=True)
    cfg = base_dir / "config.json"
    if cfg.is_file():
        try:
            shutil.copy2(cfg, dst / "config.json")
        except OSError:
            pass
    data_dir = base_dir / "data"
    if data_dir.is_dir():
        try:
            shutil.copytree(data_dir, dst / "data", dirs_exist_ok=True)
        except OSError:
            pass
    return dst


def download_and_verify_update(
    upd: UpdateCheckResult,
    work_root: Path,
    *,
    fetch_proxy: str = "",
    on_status: Optional[Callable[[str, int], None]] = None,
) -> Path:
    """下载更新包并强制校验 SHA-256（支持 SHA256SUMS.txt / manifest.json），失败则中止。"""
    if not upd.checksum_url:
        raise RuntimeError("该 Release 缺少 SHA256SUMS.txt / manifest.json 校验文件，为保障安全已中止自动更新。")
    if not upd.zip_url or not upd.zip_name:
        raise RuntimeError("该 Release 未包含可用的 SubProbe 更新压缩包（SubProbe-*-win64.zip）。")

    if on_status:
        on_status(f"正在获取校验文件 {upd.checksum_name}...", 8)
    sums_raw, _ = http_get_bytes(upd.checksum_url, timeout=20.0, fetch_proxy=fetch_proxy)
    try:
        sums_text = sums_raw.decode("utf-8")
    except UnicodeDecodeError:
        raise RuntimeError(f"{upd.checksum_name} 编码不是合法 UTF-8，已拒绝安装。") from None

    expected_sha = parse_expected_sha256(sums_text, upd.zip_name, upd.checksum_name)
    if not expected_sha:
        raise RuntimeError(
            f"{upd.checksum_name} 中未找到 {upd.zip_name} 的有效 64 位 SHA-256 摘要，已拒绝安装。"
        )

    work_root.mkdir(parents=True, exist_ok=True)
    pkg_path = work_root / Path(upd.zip_name).name
    if on_status:
        on_status(f"正在下载 {upd.zip_name}...", 15)

    def _on_pct(pct: int) -> None:
        if on_status:
            on_status(f"正在下载 {upd.zip_name} ({pct}%)...", 15 + pct * 60 // 100)

    http_download_file(upd.zip_url, pkg_path, timeout=45.0, fetch_proxy=fetch_proxy, on_progress=_on_pct)

    if on_status:
        on_status("正在强制校验 SHA-256 完整性...", 80)
    actual_sha = compute_file_sha256(pkg_path)
    if actual_sha.lower() != expected_sha.lower():
        try:
            pkg_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise RuntimeError(
            f"SHA-256 校验失败！预期 {expected_sha}，实际 {actual_sha}。文件可能已损坏或被篡改，已中止。"
        )
    return pkg_path


def launch_detached_zip_updater(app_src_dir: Path, install_dir: Path, work_root: Path, pid_to_wait: int) -> None:
    """拉起分离式 PowerShell 5.1 热覆盖升级脚本（含 .subprobe_bak 回滚与 config.json/data 保护）。"""
    ps_path = work_root / "apply_upgrade.ps1"
    script = r"""#requires -version 5.1
param([string]$StageDir, [string]$InstallDir, [string]$WorkRoot, [int]$WaitPid)
$ErrorActionPreference = 'Stop'

if ($WaitPid -gt 0) {
    for ($i = 0; $i -lt 50; $i++) {
        if (-not (Get-Process -Id $WaitPid -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 200
    }
}
Start-Sleep -Milliseconds 350

$backed = @()
$created = @()
try {
    $srcRoot = (Resolve-Path -LiteralPath $StageDir).Path.TrimEnd('\')
    foreach ($f in (Get-ChildItem -LiteralPath $srcRoot -Recurse -File)) {
        $rel = $f.FullName.Substring($srcRoot.Length).TrimStart('\')
        $relLow = $rel.ToLowerInvariant()
        if ($relLow -eq 'config.json' -or $relLow.StartsWith('data\') -or $relLow.StartsWith('backups\')) { continue }
        $dst = Join-Path $InstallDir $rel
        $dstParent = Split-Path -Parent $dst
        if (-not (Test-Path -LiteralPath $dstParent)) {
            New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
        }
        if (Test-Path -LiteralPath $dst) {
            $bak = $dst + '.subprobe_bak'
            Copy-Item -LiteralPath $dst -Destination $bak -Force
            $backed += ,@($dst, $bak)
        } else {
            $created += $dst
        }
        Copy-Item -LiteralPath $f.FullName -Destination $dst -Force
    }
    foreach ($pair in $backed) {
        if (Test-Path -LiteralPath $pair[1]) { Remove-Item -LiteralPath $pair[1] -Force -ErrorAction SilentlyContinue }
    }
} catch {
    foreach ($pair in $backed) {
        if (Test-Path -LiteralPath $pair[1]) { Copy-Item -LiteralPath $pair[1] -Destination $pair[0] -Force -ErrorAction SilentlyContinue }
    }
    foreach ($nf in $created) {
        if (Test-Path -LiteralPath $nf) { Remove-Item -LiteralPath $nf -Force -ErrorAction SilentlyContinue }
    }
    throw
}

$mainExe = Join-Path $InstallDir 'SubProbe.exe'
if (Test-Path -LiteralPath $mainExe) {
    Start-Process -FilePath $mainExe -ArgumentList 'serve','--open' -WorkingDirectory $InstallDir
}
try { Remove-Item -LiteralPath $WorkRoot -Recurse -Force -ErrorAction SilentlyContinue } catch {}
"""
    ps_path.write_text(script, encoding="utf-8-sig")
    subprocess.Popen(
        [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            str(ps_path),
            "-StageDir",
            str(app_src_dir),
            "-InstallDir",
            str(install_dir),
            "-WorkRoot",
            str(work_root),
            "-WaitPid",
            str(pid_to_wait),
        ],
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


class UpdateManager:
    """管理 SubProbe 的更新状态、后台静默检查与异步下载校验。"""

    def __init__(self, store: Any, on_before_restart: Optional[Callable[[], None]] = None):
        self.store = store
        self.on_before_restart = on_before_restart
        self.is_frozen = bool(getattr(sys, "frozen", False))
        self._lock = threading.Lock()
        self.last_result: Optional[UpdateCheckResult] = None
        self.state: dict[str, Any] = {
            "checking": False,
            "applying": False,
            "phase": "idle",  # idle | checking | downloading | restarting | downloaded | error
            "progress": 0,
            "message": "",
            "error": "",
            "downloaded_path": "",
        }

    def _update_cfg(self) -> dict[str, Any]:
        cfg = self.store.config.setdefault("update", {})
        if not cfg.get("github_repo"):
            cfg["github_repo"] = DEFAULT_GITHUB_REPO
        return cfg

    def get_status(self) -> dict[str, Any]:
        cfg = self._update_cfg()
        with self._lock:
            res_dict = self.last_result.to_dict() if self.last_result else None
            st = dict(self.state)
        skipped = str(cfg.get("skipped_version") or "").strip()
        notify_update = bool(
            res_dict
            and res_dict.get("has_update")
            and (not skipped or res_dict.get("latest_version") != skipped)
        )
        return {
            "current_version": APP_VERSION,
            "is_frozen": self.is_frozen,
            "github_repo": str(cfg.get("github_repo") or DEFAULT_GITHUB_REPO),
            "auto_check": bool(cfg.get("auto_check", True)),
            "skipped_version": skipped,
            "last_check_ts": int(cfg.get("last_check_ts") or 0),
            "notify_update": notify_update,
            "result": res_dict,
            **st,
        }

    def check_now(self, repo_override: str = "", save_repo: bool = True) -> dict[str, Any]:
        cfg = self._update_cfg()
        raw_repo = (repo_override or "").strip() or str(cfg.get("github_repo") or DEFAULT_GITHUB_REPO)
        clean_repo = normalize_repo_slug(raw_repo)
        if not clean_repo:
            err = "请填写有效的 GitHub 仓库（格式：owner/repo）"
            with self._lock:
                self.state.update({"checking": False, "phase": "error", "error": err, "message": err})
            return self.get_status()

        if save_repo and clean_repo != cfg.get("github_repo"):
            cfg["github_repo"] = clean_repo
            self.store.save()

        with self._lock:
            self.state.update({
                "checking": True,
                "phase": "checking",
                "error": "",
                "message": f"正在连接 GitHub 检查 {clean_repo} 最新版本...",
            })

        try:
            fetch_proxy = str(self.store.config.get("fetch_proxy") or "")
            res = check_latest_release(clean_repo, current_version=APP_VERSION, fetch_proxy=fetch_proxy)
            cfg["last_check_ts"] = int(time.time())
            self.store.save()
            with self._lock:
                self.last_result = res
                msg = (
                    f"发现新版本 {res.tag_name}（当前 v{res.current_version}）"
                    if res.has_update
                    else f"已是最新版本（当前 v{res.current_version}，GitHub 最新 {res.tag_name}）"
                )
                self.state.update({"checking": False, "phase": "idle", "error": "", "message": msg})
        except Exception as exc:
            err = str(exc)
            cfg["last_check_ts"] = int(time.time())
            self.store.save()
            with self._lock:
                self.state.update({"checking": False, "phase": "error", "error": err, "message": err})
        return self.get_status()

    def maybe_start_background_check(self) -> bool:
        """启动时若启用了自动检查且距上次检查超过 24 小时，则后台静默检查一次。"""
        cfg = self._update_cfg()
        if not bool(cfg.get("auto_check", True)):
            return False
        last_ts = int(cfg.get("last_check_ts") or 0)
        if last_ts > 0 and (time.time() - last_ts) < 24 * 3600:
            return False
        repo = normalize_repo_slug(str(cfg.get("github_repo") or DEFAULT_GITHUB_REPO))
        if not repo:
            return False

        def _bg() -> None:
            try:
                self.check_now(repo_override=repo, save_repo=False)
            except Exception:
                pass

        threading.Thread(target=_bg, daemon=True, name="subprobe-update-check").start()
        return True

    def skip_version(self, version: str) -> dict[str, Any]:
        clean = (version or "").strip()
        if clean.lower().startswith("v"):
            clean = clean[1:]
        cfg = self._update_cfg()
        cfg["skipped_version"] = clean
        self.store.save()
        with self._lock:
            self.state["message"] = f"已跳过 v{clean}（手动检查仍可查看）" if clean else "已清除跳过版本记录"
        return self.get_status()

    def start_apply_update(self) -> tuple[bool, str]:
        """后台下载、强制校验 SHA-256，并在打包模式下触发无损热覆盖重启。"""
        with self._lock:
            if self.state["applying"]:
                return False, "正在执行下载/升级，请稍候"
            upd = self.last_result
            if not upd or not upd.has_update:
                return False, "当前没有可用的新版本"
            if not upd.checksum_url:
                return False, "该 Release 缺少 SHA256SUMS.txt / manifest.json 校验文件，已禁用自动更新"
            if not upd.zip_url:
                return False, "该 Release 缺少可下载的 win64 更新包"
            self.state.update({
                "applying": True,
                "phase": "downloading",
                "progress": 2,
                "error": "",
                "downloaded_path": "",
                "message": "准备下载更新包...",
            })

        fetch_proxy = str(self.store.config.get("fetch_proxy") or "")

        def _on_status(msg: str, pct: int) -> None:
            with self._lock:
                self.state["message"] = msg
                self.state["progress"] = max(0, min(100, pct))

        def _worker() -> None:
            work_root = Path(tempfile.gettempdir()) / f"subprobe_upd_{os.getpid()}_{int(time.time())}"
            try:
                pkg_path = download_and_verify_update(
                    upd,
                    work_root,
                    fetch_proxy=fetch_proxy,
                    on_status=_on_status,
                )
                if not self.is_frozen:
                    dst_dir = self.store.app_dir / "dist"
                    dst_dir.mkdir(parents=True, exist_ok=True)
                    final_pkg = dst_dir / pkg_path.name
                    shutil.move(str(pkg_path), str(final_pkg))
                    shutil.rmtree(work_root, ignore_errors=True)
                    with self._lock:
                        self.state.update({
                            "applying": False,
                            "phase": "downloaded",
                            "progress": 100,
                            "downloaded_path": str(final_pkg),
                            "message": f"校验通过！已保存至：{final_pkg}（源码模式请使用 git pull 或解压运行）",
                        })
                    return

                _on_status("正在备份本机 config.json 与扫描数据...", 88)
                backup_configs_before_upgrade(self.store.app_dir, upd.latest_version)

                stage_dir = work_root / "stage"
                app_src_dir = safe_extract_zip(pkg_path, stage_dir, required_file="SubProbe.exe")
                install_dir = Path(sys.executable).resolve().parent
                _on_status("校验通过，正在触发无损热覆盖升级并自动重启...", 96)
                launch_detached_zip_updater(app_src_dir, install_dir, work_root, os.getpid())
                with self._lock:
                    self.state.update({
                        "applying": False,
                        "phase": "restarting",
                        "progress": 100,
                        "message": "校验通过，正在退出并应用新版，数秒后自动重启，请刷新页面...",
                    })

                def _delayed_exit() -> None:
                    time.sleep(1.2)
                    if self.on_before_restart:
                        try:
                            self.on_before_restart()
                        except Exception:
                            pass
                    os._exit(0)

                threading.Thread(target=_delayed_exit, daemon=True).start()
            except Exception as exc:
                with self._lock:
                    self.state.update({
                        "applying": False,
                        "phase": "error",
                        "progress": 0,
                        "error": str(exc),
                        "message": f"升级失败：{exc}",
                    })

        threading.Thread(target=_worker, daemon=True, name="subprobe-update-apply").start()
        return True, "已启动后台下载与 SHA-256 校验"
