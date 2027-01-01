from __future__ import annotations

import asyncio
import csv
import io
import json
import time
from typing import Optional

from aiohttp import web

from . import __version__ as APP_VERSION
from .config_store import ConfigStore
from .parsers import export_base64_sub, export_clash_yaml, export_plain_sub
from .pipeline import ScanEngine
from .updater import DEFAULT_GITHUB_REPO, UpdateManager, normalize_repo_slug


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>SubProbe - 节点纯净度 & AI解锁清洗面板</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #e2e8f0;
    --muted: #94a3b8; --accent: #38bdf8; --green: #22c55e; --yellow: #f59e0b; --red: #ef4444;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Segoe UI", "Microsoft YaHei", sans-serif; background: var(--bg); color: var(--text); }
  header { padding: 14px 24px; background: #0b1220; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
  header h1 { margin: 0; font-size: 18px; letter-spacing: 0.4px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }
  .b-S { background: #14532d; color: #86efac; }
  .b-A { background: #166534; color: #bbf7d0; }
  .b-B { background: #1e3a8a; color: #93c5fd; }
  .b-C { background: #78350f; color: #fcd34d; }
  .b-D { background: #7f1d1d; color: #fca5a5; }
  .b-U { background: #334155; color: #cbd5e1; }
  .container { max-width: 1440px; margin: 18px auto; padding: 0 20px 40px; }
  .tabs { display: flex; gap: 8px; margin-bottom: 14px; align-items: center; flex-wrap: wrap; position: sticky; top: 0; z-index: 20; background: var(--bg); padding: 8px 0; border-bottom: 1px solid rgba(51, 65, 85, 0.5); }
  .tab { padding: 8px 16px; border-radius: 8px; background: var(--card); border: 1px solid var(--border); color: var(--text); cursor: pointer; font-size: 14px; }
  .tab.active { background: #0284c7; border-color: #38bdf8; font-weight: 600; }
  .modal-mask { position: fixed; inset: 0; background: rgba(2, 6, 23, 0.72); display: flex; align-items: center; justify-content: center; z-index: 100; padding: 16px; }
  .modal-box { background: var(--card); border: 1px solid var(--border); border-radius: 12px; width: 100%; max-width: 600px; padding: 18px 20px; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.55); }
  .modal-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
  .modal-head h2 { margin: 0; font-size: 16px; }
  .upd-headline { font-weight: 700; font-size: 14px; margin: 10px 0 4px; color: #38bdf8; }
  .upd-headline.has-new { color: #4ade80; }
  .upd-headline.is-err { color: #f87171; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  button { padding: 8px 14px; border-radius: 7px; border: 1px solid var(--border); background: #2563eb; color: #fff; cursor: pointer; font-size: 13px; font-weight: 600; }
  button:hover { opacity: 0.92; }
  button.secondary { background: #334155; }
  button.danger { background: #dc2626; }
  button.success { background: #16a34a; }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  input, select, textarea { background: #0f172a; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; font-size: 13px; }
  .progress { height: 10px; background: #0f172a; border-radius: 99px; overflow: hidden; margin: 10px 0; }
  .progress > div { height: 100%; background: linear-gradient(90deg,#38bdf8,#22c55e); width: 0%; transition: width .3s; }
  .sub-links { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 10px; }
  .sub-item { background: #0f172a; border: 1px solid var(--border); border-radius: 8px; padding: 10px; display: flex; justify-content: space-between; align-items: center; gap: 8px; font-size: 12px; }
  .sub-item code { color: var(--accent); word-break: break-all; }
  .sub-item button { white-space: nowrap; flex-shrink: 0; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  th { color: var(--muted); font-weight: 600; position: sticky; top: 0; background: var(--card); }
  .site-ok { color: #4ade80; font-weight: 600; }
  .site-cf { color: #fbbf24; font-weight: 600; }
  .site-geo { color: #f87171; }
  .site-err { color: #94a3b8; }
  .logbox { background: #020617; border: 1px solid var(--border); border-radius: 8px; padding: 10px; height: 150px; overflow-y: auto; font-family: Consolas, monospace; font-size: 12px; color: #cbd5e1; white-space: pre-wrap; }
  .hidden { display: none !important; }
  .muted { color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
<header>
  <h1>⚡ SubProbe · 节点纯净度 & AI解锁清洗中心 <span id="verBadge" class="badge b-U" style="vertical-align:middle; margin-left:6px; font-weight:500;">v__APP_VERSION__</span></h1>
  <div class="row">
    <span id="coreBadge" class="badge b-B">核心: 检测中</span>
    <span id="statusBadge" class="badge b-U">空闲</span>
    <button id="btnScanFull" onclick="startScan(false)">▶ 开始全量扫描</button>
    <button id="btnScanFast" class="secondary" onclick="startScan(true)">⚡ 快速扫描(跳过测速)</button>
    <button id="btnStop" class="danger hidden" onclick="stopScan()">■ 停止</button>
    <button id="btnCheckUpdate" class="secondary" onclick="openUpdateModal()">🔄 检查更新</button>
  </div>
</header>

<div class="container">
  <div class="tabs">
    <div class="tab active" onclick="switchTab('nodes', this)">节点矩阵 & 订阅</div>
    <div class="tab" onclick="switchTab('config', this)">订阅源 & 自定义站点配置</div>
    <div id="configTopActions" class="row hidden" style="margin-left:10px;">
      <button id="btnSaveConfig" onclick="saveConfig()">💾 保存配置</button>
      <span id="saveMsg" class="muted"></span>
    </div>
  </div>

  <!-- TAB 1 -->
  <div id="tab-nodes">
    <div class="card">
      <div class="row" style="justify-content:space-between; margin-bottom:8px;">
        <strong>⚡ 粘贴节点即时检测（免订阅 · 直接从 V2rayN Ctrl+C 复制粘贴单条或多条节点）</strong>
        <span id="pasteHintBadge" class="badge b-B">支持 VMess / VLESS / Trojan / SS / Hy2 / TUIC / Base64 / Clash</span>
      </div>
      <textarea id="pasteNodesInput" rows="3" style="width:100%; resize:vertical; font-family:Consolas, monospace; font-size:12px;" placeholder="直接 Ctrl+V 粘贴从 V2rayN 复制的 1 条或多条节点链接（每行一条），或直接点击下方「剪贴板粘贴并快测」；支持 Ctrl+Enter 立即检测..."></textarea>
      <div class="row" style="margin-top:8px;">
        <button id="btnPasteClip" class="success" onclick="pasteFromClipboardAndScan(true)">📋 剪贴板粘贴并快测</button>
        <button id="btnPasteScanFast" onclick="startCustomNodeScan(true)">⚡ 快速检测(跳过测速)</button>
        <button id="btnPasteScanFull" class="secondary" onclick="startCustomNodeScan(false)">▶ 全量检测(含测速)</button>
        <button class="secondary" onclick="clearPasteBox()">清空</button>
        <label class="muted" style="margin-left:4px;"><input type="checkbox" id="pasteMerge" checked /> 保留下方原有节点列表</label>
        <span id="pasteMsg" class="muted" style="margin-left:auto;"></span>
      </div>
      <div id="pasteResultBox" class="hidden" style="margin-top:10px; padding:10px; background:#0f172a; border:1px solid #0284c7; border-radius:8px;">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <strong style="font-size:13px; color:#38bdf8;" id="pasteResultTitle">本次粘贴节点检测结果</strong>
          <div class="row">
            <button class="success" style="padding:4px 10px; font-size:12px;" onclick="copyCustomResults(this)">📋 复制打标节点</button>
            <button class="secondary" style="padding:4px 10px; font-size:12px;" onclick="hidePasteResults()">收起</button>
          </div>
        </div>
        <div style="overflow-x:auto;">
          <table>
            <thead>
              <tr>
                <th>节点</th>
                <th>延迟</th>
                <th>带宽</th>
                <th>出口 IP & 地区</th>
                <th>纯净度</th>
                <th>站点解锁</th>
                <th>综合分</th>
              </tr>
            </thead>
            <tbody id="pasteResultTbody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="row" style="justify-content:space-between;">
        <div id="progressText" class="muted">等待扫描...</div>
        <div id="summaryStats" class="muted"></div>
      </div>
      <div class="progress"><div id="progressBar"></div></div>
      <div id="logBox" class="logbox"></div>
    </div>

    <div class="card">
      <div class="row" style="justify-content:space-between; margin-bottom:10px;">
        <strong>本地分组订阅链接（直接填入 V2rayN 订阅设置并定时更新）</strong>
        <select id="subFmt" onchange="renderSubLinks()">
          <option value="base64">V2rayN / Throne (Base64)</option>
          <option value="clash">Clash / Mihomo (YAML)</option>
          <option value="plain">纯节点链接 (Plain)</option>
        </select>
      </div>
      <div id="subLinks" class="sub-links"></div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:10px;">
        <input id="filterSearch" placeholder="搜索节点名 / IP / 国家..." oninput="renderTable()" style="width:210px;" />
        <select id="filterAlive" onchange="renderTable()">
          <option value="alive">仅看存活节点</option>
          <option value="all">显示全部节点</option>
        </select>
        <select id="filterPurity" onchange="renderTable()">
          <option value="">全部纯净度</option>
          <option value="S">仅 S 级 (原生住宅)</option>
          <option value="A">A 级及以上</option>
          <option value="B">B 级及以上</option>
        </select>
        <select id="filterSite" onchange="renderTable()">
          <option value="">全部站点解锁</option>
        </select>
        <span id="tableCount" class="muted"></span>
      </div>
      <div class="row" style="margin-bottom:12px; padding:8px 10px; background:#0f172a; border:1px solid var(--border); border-radius:8px;">
        <strong style="font-size:12px; color:#93c5fd;">快捷筛选与导出：</strong>
        <button class="secondary" onclick="selectTopN(5)">勾前 5 名</button>
        <button class="secondary" onclick="selectTopN(10)">勾前 10 名</button>
        <button class="secondary" onclick="selectTopN(20)">勾前 20 名</button>
        <button class="secondary" onclick="clearSelection()">清空勾选</button>
        <span style="border-left:1px solid var(--border); height:20px; margin:0 2px;"></span>
        <button class="success" onclick="copySelectedUris(this)">📋 复制选中节点 (V2rayN Ctrl+V)</button>
        <button onclick="saveSelectedAsSub(this)">⭐ 保存为精选订阅 (/sub/selected)</button>
        <button class="secondary" id="btnRetestSpeed" onclick="retestSpeed()">🚀 补测带宽 (选中/未测)</button>
        <select id="exportFmt">
          <option value="csv">保存结果: CSV 表格</option>
          <option value="json">保存结果: JSON 报告</option>
          <option value="plain">保存节点: TXT 链接</option>
          <option value="base64">保存节点: Base64 订阅</option>
          <option value="clash">保存节点: Clash YAML</option>
        </select>
        <button class="secondary" onclick="downloadExport()">💾 保存/下载</button>
        <span id="selBadge" class="badge b-B" style="margin-left:auto;">已选 0 个</span>
      </div>
      <div style="overflow-x:auto; max-height:560px;">
        <table>
          <thead>
            <tr>
              <th style="width:36px; text-align:center;">
                <input type="checkbox" id="chkAll" title="全选 / 全不选（当前筛选结果）" onchange="toggleSelectAll(this.checked)" />
              </th>
              <th>节点</th>
              <th>延迟</th>
              <th>带宽 (防403)</th>
              <th>出口 IP & 地区</th>
              <th>IP 纯净度</th>
              <th>站点解锁 (✓可用 / ⚠CF / ✗区)</th>
              <th>综合分</th>
            </tr>
          </thead>
          <tbody id="nodeTbody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- TAB 2 -->
  <div id="tab-config" class="hidden">
    <div class="card">
      <div class="row" style="justify-content:space-between; margin-bottom:10px;">
        <strong>订阅源管理（支持 Base64 通用订阅 / Clash YAML / 本地文件）</strong>
        <button class="success" onclick="addSubRow()">+ 添加订阅</button>
      </div>
      <div id="subsEditor"></div>
    </div>

    <div class="card">
      <div class="row" style="justify-content:space-between; margin-bottom:10px;">
        <strong>自定义网站解锁探针（支持任意 AI 站与自定义关键字）</strong>
        <button class="success" onclick="addSiteRow()">+ 添加站点</button>
      </div>
      <div id="sitesEditor"></div>
    </div>

    <div class="card">
      <strong>核心与分批参数</strong>
      <div class="row" style="margin-top:10px;">
        <label>内核模式:
          <select id="cfgCorePref">
            <option value="auto">auto (优先 sing-box，回退 xray)</option>
            <option value="sing-box">仅 sing-box</option>
            <option value="xray">仅 xray</option>
          </select>
        </label>
        <label>每批节点数: <input id="cfgBatch" type="number" style="width:70px;" /></label>
        <label>测速并发: <input id="cfgSpConc" type="number" style="width:65px;" /></label>
        <label>最多测速节点数(0=全部): <input id="cfgSpMax" type="number" style="width:75px;" /></label>
        <label>拉取订阅代理(可选): <input id="cfgFetchProxy" placeholder="http://127.0.0.1:10808" style="width:200px;" /></label>
      </div>
      <div class="row" style="margin-top:10px;">
        <label style="flex:1;">sing-box.exe 路径: <input id="cfgSbPath" style="width:80%;" /></label>
        <label style="flex:1;">xray.exe 路径: <input id="cfgXrPath" style="width:80%;" /></label>
      </div>
      <div class="row" style="margin-top:10px;">
        <label>GitHub 更新仓库: <input id="cfgGithubRepo" placeholder="wodeshijiezhilv/SubProbe" style="width:240px;" /></label>
        <label class="muted"><input id="cfgAutoCheckUpdate" type="checkbox" /> 启动时静默检查更新（每 24 小时一次）</label>
      </div>
    </div>
  </div>
</div>

<!-- GitHub Update Modal -->
<div id="updateModal" class="modal-mask hidden" onclick="if(event.target===this) closeUpdateModal()">
  <div class="modal-box">
    <div class="modal-head">
      <h2>🔄 检查更新 — SubProbe</h2>
      <button class="secondary" style="padding:4px 10px;" onclick="closeUpdateModal()">✕</button>
    </div>
    <div class="row" style="margin-bottom:8px;">
      <label class="muted" style="white-space:nowrap;">GitHub 仓库:</label>
      <input id="updRepoInput" placeholder="owner/repo（例如：wodeshijiezhilv/SubProbe）" style="flex:1;" />
      <button id="btnUpdCheckNow" onclick="triggerUpdateCheck()">立即检查</button>
    </div>
    <div class="row" style="margin-bottom:6px;">
      <label class="muted"><input type="checkbox" id="updAutoChk" onchange="saveUpdatePrefs()" /> 启动时后台静默检查更新（每 24 小时最多一次）</label>
    </div>
    <div id="updHeadline" class="upd-headline">当前版本：v__APP_VERSION__</div>
    <div id="updHint" class="muted" style="margin-bottom:8px;">安全机制：强制校验 SHA256SUMS.txt / manifest.json，升级前自动备份 config.json 与 data/。</div>
    <div id="updMeta" class="muted" style="margin-bottom:8px;"></div>
    <div id="updNotes" class="logbox" style="height:170px; margin-bottom:10px;">点击「立即检查」从 GitHub Releases 获取最新版本信息...</div>
    <div id="updProgressWrap" class="progress hidden"><div id="updProgressBar"></div></div>
    <div id="updStatusMsg" class="muted" style="min-height:18px; margin-bottom:12px;"></div>
    <div class="row" style="justify-content:space-between;">
      <button class="secondary" onclick="openReleasePage()">🌐 打开发行页</button>
      <div class="row">
        <button id="btnUpdSkip" class="secondary" onclick="skipUpdateVersion()" disabled>跳过此版本</button>
        <button id="btnUpdApply" class="success" onclick="applyUpdateNow()" disabled>⬇ 立即升级</button>
        <button class="secondary" onclick="closeUpdateModal()">关闭</button>
      </div>
    </div>
  </div>
</div>

<script>
let gResults = [];
let gFilteredRows = [];
let gConfig = null;
let gSelectedIds = new Set();
let gLastCustomIds = [];
let gHidePasteResults = false;
let gUpdateStatus = null;
let gUpdatePollTimer = null;
const PURITY_ORD = {S:5, A:4, B:3, C:2, D:1, U:0};

function switchTab(name, el) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  el.classList.add('active');
  document.getElementById('tab-nodes').classList.toggle('hidden', name !== 'nodes');
  document.getElementById('tab-config').classList.toggle('hidden', name !== 'config');
  document.getElementById('configTopActions').classList.toggle('hidden', name !== 'config');
}

async function fetchStatus() {
  try {
    const r = await fetch('/api/status');
    const st = await r.json();
    const badge = document.getElementById('statusBadge');
    badge.textContent = st.running ? `扫描中 (${st.phase})` : '空闲';
    badge.className = 'badge ' + (st.running ? 'b-A' : 'b-U');
    document.getElementById('coreBadge').textContent = '核心: ' + (st.core_used || st.configured_core || '未检测');
    document.getElementById('btnScanFull').disabled = st.running;
    document.getElementById('btnScanFast').disabled = st.running;
    const btnRt = document.getElementById('btnRetestSpeed');
    if (btnRt) btnRt.disabled = st.running;
    ['btnPasteClip', 'btnPasteScanFast', 'btnPasteScanFull'].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.disabled = st.running;
    });
    document.getElementById('btnStop').classList.toggle('hidden', !st.running);
    if (Array.isArray(st.last_custom_ids)) {
      gLastCustomIds = st.last_custom_ids;
      renderPasteResults();
      const pMsg = document.getElementById('pasteMsg');
      if (pMsg && gLastCustomIds.length && !st.running && pMsg.textContent.includes('正在')) {
        pMsg.textContent = `✅ 检测完成（本次存活 ${st.alive_nodes}/${st.total_nodes}）`;
      }
    }

    const pct = st.total_nodes > 0 ? Math.round((st.scanned_nodes / st.total_nodes) * 100) : 0;
    document.getElementById('progressBar').style.width = (st.running ? Math.max(5, pct) : (st.total_nodes ? 100 : 0)) + '%';
    document.getElementById('progressText').textContent =
      st.running ? `批次 ${st.batch_index}/${st.batch_total} · 已扫描 ${st.scanned_nodes}/${st.total_nodes} · 存活 ${st.alive_nodes}`
                 : `上次结果: 存活 ${st.alive_nodes} / 总计 ${st.total_nodes}`;
    document.getElementById('logBox').textContent = (st.logs || []).join('\n');
    const lb = document.getElementById('logBox');
    lb.scrollTop = lb.scrollHeight;
  } catch (e) {}
}

async function fetchResults() {
  try {
    const r = await fetch('/api/results');
    const d = await r.json();
    gResults = d.results || [];
    renderTable();
    renderPasteResults();
  } catch (e) {}
}

function renderSiteBadgesHtml(r) {
  return Object.values(r.sites || {}).map(s => {
    let cls = 'site-err', icon = '✗';
    if (s.status === 'ok') { cls = 'site-ok'; icon = '✓'; }
    else if (s.status === 'cf_challenge') { cls = 'site-cf'; icon = '⚠CF'; }
    else if (s.status === 'geo_blocked') { cls = 'site-geo'; icon = '✗区'; }
    return `<span class="${cls}" title="${escapeHtml(s.site_name)}: ${escapeHtml(s.detail)}" style="margin-right:8px;">${escapeHtml(s.short_tag)}${icon}</span>`;
  }).join('') || (r.error ? `<span class="muted">${escapeHtml(r.error)}</span>` : '-');
}

function renderSpeedHtml(r) {
  return r.speed_mbps > 0
    ? `<strong>${r.speed_mbps} Mbps</strong> <span class="muted">(${escapeHtml(r.speed_source)})</span>`
    : (r.speed_error ? `<span style="color:#fbbf24;" title="${escapeHtml(r.speed_error)}">测速失败</span>` : '<span class="muted">未测速</span>');
}

function renderPasteResults() {
  const box = document.getElementById('pasteResultBox');
  const tbody = document.getElementById('pasteResultTbody');
  if (!box || !tbody) return;
  if (gHidePasteResults || !gLastCustomIds.length) {
    box.classList.add('hidden');
    return;
  }
  const idSet = new Set(gLastCustomIds);
  const rows = gResults.filter(r => idSet.has(r.node.id));
  if (!rows.length) {
    box.classList.add('hidden');
    return;
  }
  const aliveCnt = rows.filter(r => r.alive).length;
  document.getElementById('pasteResultTitle').textContent = `本次粘贴节点检测结果（存活 ${aliveCnt}/${rows.length}）`;
  tbody.innerHTML = rows.map(r => {
    const p = r.purity || {};
    return `<tr>
      <td><div style="font-weight:600;">${escapeHtml(r.node.name)}</div><div class="muted">${r.node.protocol.toUpperCase()} · ${escapeHtml(r.node.server)}:${r.node.port}</div></td>
      <td>${r.alive ? r.latency_ms + ' ms' : '<span style="color:#f87171;">超时</span>'}</td>
      <td>${renderSpeedHtml(r)}</td>
      <td><div>${escapeHtml(p.ip || '-')}</div><div class="muted">${escapeHtml(p.country_code || '')} ${escapeHtml(p.org || '')}</div></td>
      <td><span class="badge b-${p.grade || 'U'}">${escapeHtml(p.grade_label || 'U·未知')}</span></td>
      <td>${renderSiteBadgesHtml(r)}</td>
      <td><strong>${r.score}</strong></td>
    </tr>`;
  }).join('');
  box.classList.remove('hidden');
}

function hidePasteResults() {
  gHidePasteResults = true;
  document.getElementById('pasteResultBox').classList.add('hidden');
}

function clearPasteBox() {
  document.getElementById('pasteNodesInput').value = '';
  document.getElementById('pasteMsg').textContent = '';
}

async function pasteFromClipboardAndScan(skipSpeed) {
  const msg = document.getElementById('pasteMsg');
  try {
    if (!navigator.clipboard || !navigator.clipboard.readText) {
      msg.textContent = '⚠ 浏览器不支持自动读取剪贴板，请直接 Ctrl+V 粘贴到输入框';
      document.getElementById('pasteNodesInput').focus();
      return;
    }
    const text = (await navigator.clipboard.readText() || '').trim();
    if (!text) {
      msg.textContent = '⚠ 剪贴板为空，请先在 V2rayN 中选中节点按 Ctrl+C 复制';
      return;
    }
    document.getElementById('pasteNodesInput').value = text;
    await startCustomNodeScan(skipSpeed);
  } catch (e) {
    msg.textContent = '⚠ 未授予剪贴板读取权限，请直接 Ctrl+V 粘贴到上方输入框';
    document.getElementById('pasteNodesInput').focus();
  }
}

async function startCustomNodeScan(skipSpeed) {
  const input = document.getElementById('pasteNodesInput');
  const msg = document.getElementById('pasteMsg');
  const text = (input.value || '').trim();
  if (!text) {
    msg.textContent = '⚠ 请先粘贴至少 1 条节点链接';
    input.focus();
    return;
  }
  const merge = document.getElementById('pasteMerge').checked;
  msg.textContent = '正在解析并启动检测...';
  try {
    const r = await fetch('/api/scan-nodes', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({text, skip_speedtest: skipSpeed, merge})
    });
    const d = await r.json();
    if (!r.ok || !d.ok) {
      msg.textContent = '❌ ' + (d.error || '启动检测失败');
      return;
    }
    gHidePasteResults = false;
    gLastCustomIds = d.node_ids || [];
    msg.textContent = `✅ 已识别 ${d.count} 个节点，正在${skipSpeed ? '快速检测' : '全量检测'}...`;
    fetchStatus();
  } catch (e) {
    msg.textContent = '❌ 请求失败: ' + e;
  }
}

async function copyCustomResults(btn) {
  if (!gLastCustomIds.length) return;
  const r = await fetch('/api/export', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ids: gLastCustomIds, format: 'plain'})
  });
  const text = await r.text();
  if (!text.trim()) { alert('暂无可复制的节点链接'); return; }
  await navigator.clipboard.writeText(text);
  const old = btn.textContent;
  btn.textContent = '✅ 已复制';
  setTimeout(() => btn.textContent = old, 1600);
}

async function startScan(skipSpeed) {
  await fetch('/api/scan', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({skip_speedtest: skipSpeed})
  });
  fetchStatus();
}

async function stopScan() {
  await fetch('/api/stop', {method: 'POST'});
  fetchStatus();
}

async function retestSpeed() {
  const ids = Array.from(gSelectedIds);
  await fetch('/api/retest-speed', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ids})
  });
  fetchStatus();
}

function copyText(txt, btn) {
  navigator.clipboard.writeText(txt);
  const old = btn.textContent;
  btn.textContent = '已复制';
  setTimeout(() => btn.textContent = old, 1200);
}

function renderSubLinks() {
  const base = location.origin;
  const fmt = document.getElementById('subFmt').value;
  const q = fmt === 'base64' ? '' : `?format=${fmt}`;
  const items = [
    ['⭐ 我的精选勾选组', `${base}/sub/selected${q}`],
    ['全部存活(按综合分)', `${base}/sub/all${q}`],
    ['主流 AI 综合组', `${base}/sub/ai${q}`],
    ['高纯净度 (S/A级)', `${base}/sub/pure${q}`],
    ['高速下载组', `${base}/sub/fast${q}`],
  ];
  if (gConfig && gConfig.site_rules) {
    gConfig.site_rules.filter(s => s.enabled).forEach(s => {
      items.push([`仅 ${s.name} 解锁`, `${base}/sub/site/${encodeURIComponent(s.name)}${q}`]);
    });
  }
  const box = document.getElementById('subLinks');
  box.innerHTML = items.map(([label, url]) =>
    `<div class="sub-item"><div><div style="font-weight:600;margin-bottom:3px;">${label}</div><code>${url}</code></div>
     <button class="secondary" onclick="copyText('${url}', this)">复制</button></div>`
  ).join('');
}

function renderTable() {
  const kw = document.getElementById('filterSearch').value.trim().toLowerCase();
  const aliveOnly = document.getElementById('filterAlive').value === 'alive';
  const minP = document.getElementById('filterPurity').value;
  const siteNeed = document.getElementById('filterSite').value;

  const rows = gResults.filter(r => {
    if (aliveOnly && !r.alive) return false;
    if (minP && (PURITY_ORD[r.purity.grade] || 0) < (PURITY_ORD[minP] || 0)) return false;
    if (siteNeed && (!r.sites[siteNeed] || r.sites[siteNeed].status !== 'ok')) return false;
    if (kw) {
      const hay = `${r.node.name} ${r.display_name} ${r.purity.ip} ${r.purity.country_code} ${r.purity.org}`.toLowerCase();
      if (!hay.includes(kw)) return false;
    }
    return true;
  });

  gFilteredRows = rows;
  document.getElementById('tableCount').textContent = `显示 ${rows.length} / ${gResults.length} 条`;
  const tbody = document.getElementById('nodeTbody');
  tbody.innerHTML = rows.map(r => {
    const p = r.purity || {};
    const nid = r.node.id;
    const checked = gSelectedIds.has(nid) ? 'checked' : '';
    const siteHtml = Object.values(r.sites || {}).map(s => {
      let cls = 'site-err', icon = '✗';
      if (s.status === 'ok') { cls = 'site-ok'; icon = '✓'; }
      else if (s.status === 'cf_challenge') { cls = 'site-cf'; icon = '⚠CF'; }
      else if (s.status === 'geo_blocked') { cls = 'site-geo'; icon = '✗区'; }
      return `<span class="${cls}" title="${s.site_name}: ${s.detail}" style="margin-right:8px;">${s.short_tag}${icon}</span>`;
    }).join('') || (r.error ? `<span class="muted">${r.error}</span>` : '-');

    const spText = r.speed_mbps > 0
      ? `<strong>${r.speed_mbps} Mbps</strong> <span class="muted">(${escapeHtml(r.speed_source)})</span>`
      : (r.speed_error ? `<span style="color:#fbbf24;" title="${escapeHtml(r.speed_error)}">测速失败</span>` : '<span class="muted">未测速</span>');
    return `<tr>
      <td style="text-align:center;"><input type="checkbox" ${checked} onchange="toggleRow('${nid}', this.checked)" /></td>
      <td><div style="font-weight:600;">${escapeHtml(r.node.name)}</div><div class="muted">${r.node.protocol.toUpperCase()} · ${escapeHtml(r.node.server)}:${r.node.port}</div></td>
      <td>${r.alive ? r.latency_ms + ' ms' : '<span style="color:#f87171;">超时</span>'}</td>
      <td>${spText}</td>
      <td><div>${escapeHtml(p.ip || '-')}</div><div class="muted">${escapeHtml(p.country_code || '')} ${escapeHtml(p.org || '')}</div></td>
      <td><span class="badge b-${p.grade || 'U'}">${escapeHtml(p.grade_label || 'U·未知')}</span></td>
      <td>${siteHtml}</td>
      <td><strong>${r.score}</strong></td>
    </tr>`;
  }).join('');
  updateSelectionUi();
}

function toggleRow(id, checked) {
  if (checked) gSelectedIds.add(id);
  else gSelectedIds.delete(id);
  updateSelectionUi();
}

function toggleSelectAll(checked) {
  gFilteredRows.forEach(r => {
    if (checked) gSelectedIds.add(r.node.id);
    else gSelectedIds.delete(r.node.id);
  });
  renderTable();
}

function selectTopN(n) {
  gSelectedIds.clear();
  gFilteredRows.slice(0, n).forEach(r => gSelectedIds.add(r.node.id));
  renderTable();
}

function clearSelection() {
  gSelectedIds.clear();
  renderTable();
}

function updateSelectionUi() {
  document.getElementById('selBadge').textContent = `已选 ${gSelectedIds.size} 个`;
  const chkAll = document.getElementById('chkAll');
  if (chkAll) {
    const visibleCount = gFilteredRows.length;
    const selectedVisible = gFilteredRows.filter(r => gSelectedIds.has(r.node.id)).length;
    chkAll.checked = visibleCount > 0 && selectedVisible === visibleCount;
    chkAll.indeterminate = selectedVisible > 0 && selectedVisible < visibleCount;
  }
}

function getEffectiveIds() {
  if (gSelectedIds.size > 0) return Array.from(gSelectedIds);
  return gFilteredRows.map(r => r.node.id);
}

async function copySelectedUris(btn) {
  const ids = getEffectiveIds();
  if (!ids.length) { alert('当前没有可复制的节点'); return; }
  const r = await fetch('/api/export', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ids, format: 'plain'})
  });
  const text = await r.text();
  if (!text.trim()) { alert('未生成有效节点链接'); return; }
  await navigator.clipboard.writeText(text);
  const old = btn.textContent;
  btn.textContent = `✅ 已复制 ${ids.length} 个节点`;
  setTimeout(() => btn.textContent = old, 1800);
}

async function saveSelectedAsSub(btn) {
  const ids = Array.from(gSelectedIds);
  if (!ids.length) { alert('请先勾选至少 1 个节点，再保存为精选订阅'); return; }
  const r = await fetch('/api/selected', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ids})
  });
  const old = btn.textContent;
  btn.textContent = r.ok ? `✅ 已保存 ${ids.length} 个到 /sub/selected` : '❌ 保存失败';
  setTimeout(() => btn.textContent = old, 2000);
}

async function downloadExport() {
  const ids = getEffectiveIds();
  if (!ids.length) { alert('当前没有可保存的结果'); return; }
  const fmt = document.getElementById('exportFmt').value;
  const r = await fetch('/api/export', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ids, format: fmt})
  });
  const blob = await r.blob();
  const extMap = {csv: 'csv', json: 'json', plain: 'txt', base64: 'sub.txt', clash: 'yaml'};
  const ts = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19);
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `SubProbe_${ts}.${extMap[fmt] || 'txt'}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1500);
}

async function loadSavedSelection() {
  try {
    const r = await fetch('/api/selected');
    const d = await r.json();
    gSelectedIds = new Set(d.ids || []);
    updateSelectionUi();
  } catch (e) {}
}

function escapeHtml(s) {
  return String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function loadConfig() {
  const r = await fetch('/api/config');
  gConfig = await r.json();
  renderConfigEditors();
  renderSubLinks();
  const sel = document.getElementById('filterSite');
  sel.innerHTML = '<option value="">全部站点解锁</option>' +
    (gConfig.site_rules || []).filter(s => s.enabled).map(s => `<option value="${escapeHtml(s.name)}">必须解锁: ${escapeHtml(s.name)}</option>`).join('');
}

function renderConfigEditors() {
  const subs = gConfig.subscriptions || [];
  document.getElementById('subsEditor').innerHTML = subs.map((s, i) => `
    <div class="row" style="margin-bottom:8px;">
      <input type="checkbox" ${s.enabled !== false ? 'checked' : ''} onchange="gConfig.subscriptions[${i}].enabled=this.checked" />
      <input value="${escapeHtml(s.name)}" placeholder="名称" style="width:130px;" onchange="gConfig.subscriptions[${i}].name=this.value" />
      <input value="${escapeHtml(s.url)}" placeholder="订阅链接 https://... 或本地文件路径" style="flex:1;min-width:260px;" onchange="gConfig.subscriptions[${i}].url=this.value" />
      <label class="muted"><input type="checkbox" ${s.use_proxy ? 'checked' : ''} onchange="gConfig.subscriptions[${i}].use_proxy=this.checked" /> 走拉取代理</label>
      <button class="danger" onclick="gConfig.subscriptions.splice(${i},1);renderConfigEditors()">删</button>
    </div>`).join('') || '<div class="muted">暂无订阅，点击右上角「+ 添加订阅」</div>';

  const sites = gConfig.site_rules || [];
  document.getElementById('sitesEditor').innerHTML = sites.map((s, i) => `
    <div class="row" style="margin-bottom:8px;">
      <input type="checkbox" ${s.enabled !== false ? 'checked' : ''} onchange="gConfig.site_rules[${i}].enabled=this.checked" />
      <input value="${escapeHtml(s.name)}" placeholder="站点名" style="width:105px;" onchange="gConfig.site_rules[${i}].name=this.value" />
      <input value="${escapeHtml(s.short_tag||'')}" placeholder="简称" style="width:65px;" onchange="gConfig.site_rules[${i}].short_tag=this.value" />
      <input value="${escapeHtml(s.url)}" placeholder="https://..." style="flex:1;min-width:220px;" onchange="gConfig.site_rules[${i}].url=this.value" />
      <input value="${escapeHtml((s.block_keywords||[]).join(';'))}" placeholder="封锁关键词(分号分隔)" style="width:240px;" onchange="gConfig.site_rules[${i}].block_keywords=this.value.split(';').map(x=>x.trim()).filter(Boolean)" />
      <button class="danger" onclick="gConfig.site_rules.splice(${i},1);renderConfigEditors()">删</button>
    </div>`).join('');

  document.getElementById('cfgCorePref').value = gConfig.core.preferred || 'auto';
  document.getElementById('cfgSbPath').value = gConfig.core.sing_box_path || '';
  document.getElementById('cfgXrPath').value = gConfig.core.xray_path || '';
  document.getElementById('cfgBatch').value = gConfig.scan.batch_size || 25;
  document.getElementById('cfgSpConc').value = gConfig.scan.speedtest_concurrency || 2;
  document.getElementById('cfgSpMax').value = gConfig.scan.speedtest_max_nodes ?? 40;
  document.getElementById('cfgFetchProxy').value = gConfig.fetch_proxy || '';
  const upd = gConfig.update || {};
  document.getElementById('cfgGithubRepo').value = upd.github_repo || 'wodeshijiezhilv/SubProbe';
  document.getElementById('cfgAutoCheckUpdate').checked = upd.auto_check !== false;
}

function addSubRow() {
  gConfig.subscriptions.push({name: '新订阅', url: '', enabled: true, use_proxy: false});
  renderConfigEditors();
}

function addSiteRow() {
  gConfig.site_rules.push({
    name: '新站点', short_tag: 'NEW', url: 'https://', method: 'GET',
    expect_status: [200,301,302], block_keywords: ['not available in your country'],
    allow_keywords: [], redirect_block_patterns: [], cf_detect: true, enabled: true, is_ai: true
  });
  renderConfigEditors();
}

async function saveConfig() {
  gConfig.core.preferred = document.getElementById('cfgCorePref').value;
  gConfig.core.sing_box_path = document.getElementById('cfgSbPath').value.trim();
  gConfig.core.xray_path = document.getElementById('cfgXrPath').value.trim();
  gConfig.scan.batch_size = parseInt(document.getElementById('cfgBatch').value) || 25;
  gConfig.scan.speedtest_concurrency = parseInt(document.getElementById('cfgSpConc').value) || 2;
  gConfig.scan.speedtest_max_nodes = parseInt(document.getElementById('cfgSpMax').value) || 0;
  gConfig.fetch_proxy = document.getElementById('cfgFetchProxy').value.trim();
  gConfig.update = gConfig.update || {};
  gConfig.update.github_repo = document.getElementById('cfgGithubRepo').value.trim() || 'wodeshijiezhilv/SubProbe';
  gConfig.update.auto_check = document.getElementById('cfgAutoCheckUpdate').checked;

  const r = await fetch('/api/config', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(gConfig)
  });
  document.getElementById('saveMsg').textContent = r.ok ? '✅ 配置已保存' : '❌ 保存失败';
  await loadConfig();
  fetchUpdateStatus();
  setTimeout(() => document.getElementById('saveMsg').textContent = '', 2500);
}

async function fetchUpdateStatus() {
  try {
    const r = await fetch('/api/update/status');
    gUpdateStatus = await r.json();
    renderUpdateUi(gUpdateStatus);
  } catch (e) {}
}

function renderUpdateUi(st) {
  if (!st) return;
  const verBadge = document.getElementById('verBadge');
  if (verBadge && st.current_version) verBadge.textContent = 'v' + st.current_version;

  const btnHdr = document.getElementById('btnCheckUpdate');
  if (btnHdr) {
    if (st.notify_update && st.result) {
      btnHdr.className = 'success';
      btnHdr.textContent = `🆕 新版本 v${st.result.latest_version}`;
    } else {
      btnHdr.className = 'secondary';
      btnHdr.textContent = '🔄 检查更新';
    }
  }

  const repoInput = document.getElementById('updRepoInput');
  if (repoInput && document.activeElement !== repoInput && !repoInput.dataset.dirty) {
    repoInput.value = st.github_repo || '';
  }
  const autoChk = document.getElementById('updAutoChk');
  if (autoChk) autoChk.checked = st.auto_check !== false;

  const head = document.getElementById('updHeadline');
  const hint = document.getElementById('updHint');
  const meta = document.getElementById('updMeta');
  const notes = document.getElementById('updNotes');
  const msg = document.getElementById('updStatusMsg');
  const pWrap = document.getElementById('updProgressWrap');
  const pBar = document.getElementById('updProgressBar');
  const btnCheck = document.getElementById('btnUpdCheckNow');
  const btnSkip = document.getElementById('btnUpdSkip');
  const btnApply = document.getElementById('btnUpdApply');

  const busy = !!(st.checking || st.applying);
  if (btnCheck) btnCheck.disabled = busy;
  if (repoInput) repoInput.disabled = busy;
  if (btnApply) btnApply.textContent = st.is_frozen ? '⬇ 立即升级' : '⬇ 下载并校验';

  const res = st.result;
  if (st.checking) {
    head.className = 'upd-headline';
    head.textContent = `当前版本：v${st.current_version}（正在检查...）`;
  } else if (st.error && !res) {
    head.className = 'upd-headline is-err';
    head.textContent = `当前版本：v${st.current_version}（检查失败）`;
  } else if (res) {
    notes.textContent = res.release_notes || '该版本未附带更新说明。';
    const mb = res.zip_size > 0 ? (res.zip_size / (1024 * 1024)).toFixed(1) + ' MB' : '未知';
    const shaTxt = res.checksum_url ? `含 ${res.checksum_name}` : '⚠ 缺少 SHA256SUMS/manifest.json';
    meta.textContent = `通道：${res.used_source || 'GitHub'}  |  包大小：${mb}  |  校验：${shaTxt}`;
    if (res.has_update) {
      head.className = 'upd-headline has-new';
      head.textContent = `发现新版本：${res.release_name}（v${res.current_version} → v${res.latest_version}）`;
      if (!st.is_frozen) {
        hint.textContent = '当前为源码运行模式：点击「下载并校验」将保存并校验安装包至 dist/，或使用 git pull 更新源码。';
      } else if (!res.checksum_url) {
        hint.textContent = '⚠ 该 Release 缺少 SHA256SUMS.txt / manifest.json 校验文件，已禁用自动升级。';
      } else {
        hint.textContent = '安全机制：强制校验 SHA-256，升级前自动备份本机 config.json 与 data/，失败自动回滚。';
      }
    } else {
      head.className = 'upd-headline';
      head.textContent = `已是最新版本（当前 v${res.current_version}，GitHub 最新 ${res.tag_name}）`;
    }
  } else {
    head.className = 'upd-headline';
    head.textContent = `当前版本：v${st.current_version}`;
    meta.textContent = '';
  }

  const canApply = !busy && !!(res && res.has_update && res.zip_url && res.checksum_url);
  if (btnApply) btnApply.disabled = !canApply;
  if (btnSkip) btnSkip.disabled = busy || !(res && res.has_update);

  const showProg = st.applying || st.phase === 'restarting' || st.phase === 'downloaded';
  pWrap.classList.toggle('hidden', !showProg);
  pBar.style.width = (st.progress || 0) + '%';
  msg.textContent = st.message || st.error || '';
  msg.style.color = st.phase === 'error' ? '#f87171' : (st.phase === 'downloaded' || st.phase === 'restarting' ? '#4ade80' : 'var(--muted)');

  if (st.applying || st.checking) {
    ensureUpdatePolling();
  } else if (gUpdatePollTimer) {
    clearInterval(gUpdatePollTimer);
    gUpdatePollTimer = null;
  }
}

function ensureUpdatePolling() {
  if (gUpdatePollTimer) return;
  gUpdatePollTimer = setInterval(fetchUpdateStatus, 700);
}

async function openUpdateModal() {
  document.getElementById('updateModal').classList.remove('hidden');
  const repoInput = document.getElementById('updRepoInput');
  if (repoInput) delete repoInput.dataset.dirty;
  await fetchUpdateStatus();
  if (!gUpdateStatus || (!gUpdateStatus.result && !gUpdateStatus.checking)) {
    triggerUpdateCheck();
  }
}

function closeUpdateModal() {
  document.getElementById('updateModal').classList.add('hidden');
  if (gUpdatePollTimer) {
    clearInterval(gUpdatePollTimer);
    gUpdatePollTimer = null;
  }
}

async function saveUpdatePrefs() {
  const repo = document.getElementById('updRepoInput').value.trim();
  const auto_check = document.getElementById('updAutoChk').checked;
  const r = await fetch('/api/update/prefs', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({github_repo: repo, auto_check})
  });
  if (r.ok) {
    gUpdateStatus = await r.json();
    renderUpdateUi(gUpdateStatus);
    loadConfig();
  }
}

async function triggerUpdateCheck() {
  const repo = document.getElementById('updRepoInput').value.trim();
  document.getElementById('btnUpdCheckNow').disabled = true;
  document.getElementById('updStatusMsg').textContent = '正在连接 GitHub 检查最新版本...';
  try {
    const r = await fetch('/api/update/check', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({github_repo: repo})
    });
    gUpdateStatus = await r.json();
    delete document.getElementById('updRepoInput').dataset.dirty;
    renderUpdateUi(gUpdateStatus);
    loadConfig();
  } catch (e) {
    document.getElementById('updStatusMsg').textContent = '检查更新请求失败: ' + e;
    document.getElementById('btnUpdCheckNow').disabled = false;
  }
}

function openReleasePage() {
  const res = gUpdateStatus && gUpdateStatus.result;
  if (res && res.html_url) {
    window.open(res.html_url, '_blank', 'noopener');
    return;
  }
  const repo = (document.getElementById('updRepoInput').value || '').trim();
  if (repo && repo.includes('/')) {
    window.open(`https://github.com/${repo}/releases`, '_blank', 'noopener');
  }
}

async function skipUpdateVersion() {
  const res = gUpdateStatus && gUpdateStatus.result;
  if (!res || !res.latest_version) return;
  const r = await fetch('/api/update/skip', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({version: res.latest_version})
  });
  if (r.ok) {
    gUpdateStatus = await r.json();
    renderUpdateUi(gUpdateStatus);
  }
}

async function applyUpdateNow() {
  const r = await fetch('/api/update/apply', {method: 'POST'});
  const d = await r.json();
  if (!d.ok) {
    document.getElementById('updStatusMsg').textContent = d.message || '无法启动升级';
    return;
  }
  ensureUpdatePolling();
  fetchUpdateStatus();
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    const m = document.getElementById('updateModal');
    if (m && !m.classList.contains('hidden')) closeUpdateModal();
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
    const cfgTab = document.getElementById('tab-config');
    if (cfgTab && !cfgTab.classList.contains('hidden')) {
      e.preventDefault();
      saveConfig();
    }
  }
});

  document.getElementById('updRepoInput').addEventListener('input', (e) => {
  e.target.dataset.dirty = '1';
});

document.getElementById('pasteNodesInput').addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
    e.preventDefault();
    startCustomNodeScan(true);
  }
});

loadConfig();
loadSavedSelection();
fetchStatus();
fetchResults();
fetchUpdateStatus();
setInterval(() => { fetchStatus(); fetchResults(); }, 2500);
setInterval(() => { fetchUpdateStatus(); }, 30000);
</script>
</body>
</html>
"""


def create_web_app(
    store: ConfigStore,
    engine: ScanEngine,
    *,
    start_background_update_check: bool = True,
) -> web.Application:
    app = web.Application()
    update_mgr = UpdateManager(store, on_before_restart=engine.stop_scan)
    rendered_html = DASHBOARD_HTML.replace("__APP_VERSION__", APP_VERSION)

    async def index(_req: web.Request) -> web.Response:
        return web.Response(text=rendered_html, content_type="text/html", charset="utf-8")

    async def api_status(_req: web.Request) -> web.Response:
        core_cfg = store.config.get("core", {})
        configured = core_cfg.get("preferred", "auto")
        if core_cfg.get("sing_box_path"):
            configured += " (sing-box就绪)"
        elif core_cfg.get("xray_path"):
            configured += " (xray就绪)"
        else:
            configured += " (未找到核心)"
        data = dict(engine.state)
        data["configured_core"] = configured
        return web.json_response(data)

    async def api_results(_req: web.Request) -> web.Response:
        return web.json_response(
            {
                "total": len(engine.results),
                "alive": sum(1 for r in engine.results if r.alive),
                "results": [r.to_dict() for r in engine.results],
            }
        )

    async def api_scan(req: web.Request) -> web.Response:
        skip_speed = False
        try:
            body = await req.json()
            skip_speed = bool(body.get("skip_speedtest", False))
        except Exception:
            pass
        started = engine.start_scan_background(skip_speedtest=skip_speed)
        return web.json_response({"started": started, "running": engine.is_running()})

    async def api_scan_nodes(req: web.Request) -> web.Response:
        try:
            body = await req.json()
        except Exception:
            return web.json_response({"ok": False, "started": False, "error": "请求体必须为 JSON"}, status=400)
        raw_text = str(body.get("text") or "")
        skip_speed = bool(body.get("skip_speedtest", False))
        merge = bool(body.get("merge", True))

        if engine.is_running():
            return web.json_response(
                {"ok": False, "started": False, "running": True, "error": "当前已有扫描任务正在运行，请等待完成或先点击停止。"},
                status=409,
            )

        started, nodes, err = engine.start_custom_scan_background(
            raw_text,
            skip_speedtest=skip_speed,
            merge_with_existing=merge,
        )
        if not started:
            return web.json_response({"ok": False, "started": False, "running": engine.is_running(), "error": err}, status=400)

        return web.json_response(
            {
                "ok": True,
                "started": True,
                "running": engine.is_running(),
                "count": len(nodes),
                "node_ids": [n.id for n in nodes],
                "nodes": [
                    {"id": n.id, "name": n.name, "protocol": n.protocol, "server": n.server, "port": n.port}
                    for n in nodes
                ],
            }
        )

    async def api_stop(_req: web.Request) -> web.Response:
        engine.stop_scan()
        return web.json_response({"stopping": True})

    async def api_retest_speed(req: web.Request) -> web.Response:
        ids = []
        try:
            body = await req.json()
            ids = body.get("ids") or []
        except Exception:
            pass
        started = engine.start_speed_retest_background(node_ids=ids if ids else None)
        return web.json_response({"started": started, "running": engine.is_running()})

    async def api_get_config(_req: web.Request) -> web.Response:
        return web.json_response(store.config)

    async def api_save_config(req: web.Request) -> web.Response:
        body = await req.json()
        saved = store.save(body)
        return web.json_response({"ok": True, "config": saved})

    async def api_get_selected(_req: web.Request) -> web.Response:
        return web.json_response({"ids": engine.selected_ids})

    async def api_save_selected(req: web.Request) -> web.Response:
        body = await req.json()
        ids = body.get("ids") or []
        saved = engine.save_selected_ids(ids)
        return web.json_response({"ok": True, "count": len(saved), "ids": saved})

    async def api_export(req: web.Request) -> web.Response:
        body = await req.json()
        ids = set(str(x) for x in (body.get("ids") or []))
        fmt = str(body.get("format", "plain")).lower()
        rows = [r for r in engine.results if (not ids or r.node.id in ids)]
        items = [(r.node, r.display_name or r.node.name) for r in rows]

        if fmt == "json":
            return web.json_response(
                {
                    "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "count": len(rows),
                    "results": [r.to_dict() for r in rows],
                }
            )
        if fmt == "csv":
            buf = io.StringIO()
            # UTF-8 BOM for Excel Chinese compatibility
            buf.write("\ufeff")
            site_names = []
            for r in rows:
                for k in r.sites.keys():
                    if k not in site_names:
                        site_names.append(k)
            w = csv.writer(buf)
            w.writerow(
                ["节点名", "打标名", "协议", "服务器", "端口", "存活", "延迟(ms)", "带宽(Mbps)", "测速源", "出口IP", "国家", "运营商/组织", "纯净度等级", "综合分"]
                + site_names
            )
            for r in rows:
                p = r.purity
                base_cols = [
                    r.node.name,
                    r.display_name or r.node.name,
                    r.node.protocol,
                    r.node.server,
                    r.node.port,
                    "是" if r.alive else "否",
                    r.latency_ms,
                    round(r.speed_mbps, 2),
                    r.speed_source,
                    p.ip,
                    p.country_code,
                    p.org,
                    p.grade_label,
                    round(r.score, 2),
                ]
                site_cols = [r.sites[s].status if s in r.sites else "-" for s in site_names]
                w.writerow(base_cols + site_cols)
            return web.Response(text=buf.getvalue(), content_type="text/csv", charset="utf-8")
        if fmt == "clash":
            return web.Response(text=export_clash_yaml(items, group_name="SubProbe-Selected"), content_type="text/yaml", charset="utf-8")
        if fmt == "base64":
            return web.Response(text=export_base64_sub(items), content_type="text/plain", charset="utf-8")
        return web.Response(text=export_plain_sub(items), content_type="text/plain", charset="utf-8")

    async def sub_handler(req: web.Request) -> web.Response:
        site_name = req.match_info.get("site_name", "")
        group = "site" if site_name else req.match_info.get("group", "all").lower()
        fmt = req.query.get("format", "base64").lower()
        min_purity = req.query.get("min_purity", "")
        min_speed = float(req.query.get("min_speed", "0") or 0)
        strict_ai = req.query.get("strict", "0") in ("1", "true")
        countries = [c for c in req.query.get("country", "").split(",") if c.strip()]

        items = engine.select_nodes(
            group=group,
            site_name=site_name,
            min_purity=min_purity,
            min_speed=min_speed,
            countries=countries,
            strict_ai=strict_ai,
        )

        if fmt == "json":
            return web.json_response(
                [{"name": name, "protocol": n.protocol, "server": n.server, "port": n.port} for n, name in items]
            )
        if fmt == "clash":
            yaml_text = export_clash_yaml(items, group_name=f"SubProbe-{site_name or group}")
            return web.Response(text=yaml_text, content_type="text/yaml", charset="utf-8")
        if fmt == "plain":
            return web.Response(text=export_plain_sub(items), content_type="text/plain", charset="utf-8")
        # default: base64 for V2rayN / Throne
        return web.Response(text=export_base64_sub(items), content_type="text/plain", charset="utf-8")

    async def api_update_status(_req: web.Request) -> web.Response:
        return web.json_response(update_mgr.get_status())

    async def api_update_check(req: web.Request) -> web.Response:
        repo = ""
        try:
            body = await req.json()
            repo = str(body.get("github_repo") or "").strip()
        except Exception:
            pass
        st = await asyncio.to_thread(update_mgr.check_now, repo, True)
        return web.json_response(st)

    async def api_update_prefs(req: web.Request) -> web.Response:
        body = await req.json()
        cfg = store.config.setdefault("update", {})
        if "github_repo" in body:
            clean = normalize_repo_slug(str(body.get("github_repo") or ""))
            if clean:
                cfg["github_repo"] = clean
            elif not str(body.get("github_repo") or "").strip():
                cfg["github_repo"] = DEFAULT_GITHUB_REPO
        if "auto_check" in body:
            cfg["auto_check"] = bool(body.get("auto_check"))
        store.save()
        return web.json_response(update_mgr.get_status())

    async def api_update_skip(req: web.Request) -> web.Response:
        body = await req.json()
        ver = str(body.get("version") or "").strip()
        return web.json_response(update_mgr.skip_version(ver))

    async def api_update_apply(_req: web.Request) -> web.Response:
        ok, msg = update_mgr.start_apply_update()
        return web.json_response({"ok": ok, "message": msg, "status": update_mgr.get_status()})

    async def _scheduler_loop(app_ref: web.Application) -> None:
        while True:
            interval = int(store.config.get("server", {}).get("auto_scan_interval_minutes", 0) or 0)
            if interval > 0:
                await asyncio.sleep(interval * 60)
                if not engine.is_running() and store.config.get("subscriptions"):
                    engine.start_scan_background(skip_speedtest=False)
            else:
                await asyncio.sleep(30)

    scheduler_key: web.AppKey[asyncio.Task] = web.AppKey("scheduler", asyncio.Task)

    async def _on_startup(app_ref: web.Application) -> None:
        app_ref[scheduler_key] = asyncio.create_task(_scheduler_loop(app_ref))
        if start_background_update_check:
            update_mgr.maybe_start_background_check()

    async def _on_cleanup(app_ref: web.Application) -> None:
        task: Optional[asyncio.Task] = app_ref.get(scheduler_key)
        if task:
            task.cancel()
        engine.stop_scan()

    app.on_startup.append(_on_startup)
    app.on_cleanup.append(_on_cleanup)

    app.router.add_get("/", index)
    app.router.add_get("/api/status", api_status)
    app.router.add_get("/api/results", api_results)
    app.router.add_post("/api/scan", api_scan)
    app.router.add_post("/api/scan-nodes", api_scan_nodes)
    app.router.add_post("/api/retest-speed", api_retest_speed)
    app.router.add_post("/api/stop", api_stop)
    app.router.add_get("/api/config", api_get_config)
    app.router.add_post("/api/config", api_save_config)
    app.router.add_get("/api/selected", api_get_selected)
    app.router.add_post("/api/selected", api_save_selected)
    app.router.add_post("/api/export", api_export)
    app.router.add_get("/api/update/status", api_update_status)
    app.router.add_post("/api/update/check", api_update_check)
    app.router.add_post("/api/update/prefs", api_update_prefs)
    app.router.add_post("/api/update/skip", api_update_skip)
    app.router.add_post("/api/update/apply", api_update_apply)
    app.router.add_get("/sub/site/{site_name}", sub_handler)
    app.router.add_get("/sub/{group}", sub_handler)

    return app
