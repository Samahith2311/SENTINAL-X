/**
 * app.js — Sentinel-X Defense Center SPA controller.
 * Handles navigation, API calls, data rendering, and SSE stream.
 * All numbers are computed from the database. No invented statistics.
 */
'use strict';

const API = '';
let currentPage = 'dashboard';
let sseSource = null;
let metrics = {};

// ── Utility ─────────────────────────────────────────────────
function esc(str) {
  if (str == null) return '';
  const d = document.createElement('div');
  d.textContent = String(str);
  return d.innerHTML;
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function fmtDateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleDateString('en-GB', { day:'2-digit', month:'short' }) + ' ' + fmtTime(iso);
}

function severityHtml(sev) {
  if (!sev) return '<span class="severity info">none</span>';
  const s = String(sev).toLowerCase();
  const icon = s === 'critical' ? '⬤' : s === 'high' ? '▲' : s === 'medium' ? '◆' : '●';
  return `<span class="severity ${esc(s)}">${icon} ${esc(s)}</span>`;
}

function riskColor(score) {
  if (score >= 75) return 'var(--color-critical)';
  if (score >= 50) return 'var(--color-high)';
  if (score >= 25) return 'var(--color-medium)';
  return 'var(--color-low)';
}

function riskLevel(score) {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  return 'low';
}

async function api(path) {
  const res = await fetch(API + path);
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

// ── Navigation ──────────────────────────────────────────────
const PAGES = [
  { id: 'dashboard',     label: 'Dashboard',           section: 'operations',  icon: 'grid' },
  { id: 'incidents',     label: 'Incidents',            section: 'operations',  icon: 'alert-triangle' },
  { id: 'alerts',        label: 'Alerts',               section: 'operations',  icon: 'bell' },
  { id: 'events',        label: 'Events',               section: 'operations',  icon: 'activity' },
  { id: 'response',      label: 'Response',             section: 'operations',  icon: 'shield' },
  { id: 'assets',        label: 'Assets',               section: 'inventory',   icon: 'server' },
  { id: 'users',         label: 'Users',                section: 'inventory',   icon: 'users' },
  { id: 'threat-intel',  label: 'Threat Intelligence',  section: 'intelligence', icon: 'globe' },
  { id: 'attack',        label: 'ATT&CK Matrix',        section: 'intelligence', icon: 'crosshair' },
  { id: 'ai-analyst',    label: 'AI Analyst',           section: 'intelligence', icon: 'cpu' },
  { id: 'audit',         label: 'Audit Logs',           section: 'system',      icon: 'file-text' },
  { id: 'settings',      label: 'Settings',             section: 'system',      icon: 'settings' },
];

function buildSidebar() {
  const sb = document.getElementById('sidebar');
  let html = '';
  let lastSection = '';
  PAGES.forEach(p => {
    if (p.section !== lastSection) {
      lastSection = p.section;
      html += `<div class="nav-section">${esc(lastSection)}</div>`;
    }
    html += `<button class="nav-item${currentPage===p.id?' active':''}" data-page="${p.id}"
      onclick="navigate('${p.id}')">
      <svg width="16" height="16"><use href="#icon-${p.icon}"/></svg>
      <span>${esc(p.label)}</span>
      ${p.id === 'incidents' ? '<span class="nav-badge" id="navBadgeIncidents">0</span>' : ''}
      ${p.id === 'alerts' ? '<span class="nav-badge" id="navBadgeAlerts">0</span>' : ''}
    </button>`;
  });
  sb.innerHTML = html;
}

function navigate(pageId) {
  currentPage = pageId;
  document.querySelectorAll('.nav-item').forEach(el => {
    el.classList.toggle('active', el.dataset.page === pageId);
  });
  document.getElementById('pageTitle').textContent = PAGES.find(p=>p.id===pageId)?.label || pageId;
  renderPage(pageId);
}

// ── Page Rendering ──────────────────────────────────────────
async function renderPage(pageId) {
  const main = document.getElementById('pageContent');
  main.innerHTML = '<div style="padding:var(--sp-4);text-align:center;"><div class="loading-spinner"></div></div>';

  try {
    switch (pageId) {
      case 'dashboard':   await renderDashboard(main); break;
      case 'incidents':   await renderIncidents(main); break;
      case 'alerts':      await renderAlerts(main); break;
      case 'events':      await renderEvents(main); break;
      case 'response':    await renderResponse(main); break;
      case 'assets':      await renderAssets(main); break;
      case 'users':       await renderUsers(main); break;
      case 'threat-intel': await renderThreatIntel(main); break;
      case 'attack':      await renderAttack(main); break;
      case 'ai-analyst':  await renderAIAnalyst(main); break;
      case 'audit':       await renderAudit(main); break;
      case 'settings':    await renderSettings(main); break;
      default:            main.innerHTML = `<div class="empty-state"><p>Page not found</p></div>`;
    }
  } catch (err) {
    main.innerHTML = `<div class="empty-state" style="color:var(--color-error)">
      <p>Error loading page: ${esc(err.message)}</p>
      <button class="btn" onclick="renderPage('${pageId}')" style="margin-top:var(--sp-3)">Retry</button>
    </div>`;
  }
}

// ── Dashboard ───────────────────────────────────────────────
async function renderDashboard(el) {
  const data = await api('/api/dashboard/metrics');
  metrics = data;
  updateNavBadges(data);

  const totalAlerts = (data.critical_alerts||0) + (data.high_alerts||0) + (data.medium_alerts||0) + (data.low_alerts||0);

  el.innerHTML = `
    <div class="metrics-grid">
      <div class="metric-card">
        <div class="metric-label">Critical Alerts</div>
        <div class="metric-value critical">${data.critical_alerts||0}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">High Alerts</div>
        <div class="metric-value high">${data.high_alerts||0}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Active Incidents</div>
        <div class="metric-value accent">${data.active_incidents||0}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Blocked Sources</div>
        <div class="metric-value critical">${data.blocked_sources||0}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Events Received</div>
        <div class="metric-value">${data.events_received||0}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Detection Latency (med / p95)</div>
        <div class="metric-value" style="font-size:var(--text-lg);">
          ${data.detection_latency?.median_ms ?? '—'} / ${data.detection_latency?.p95_ms ?? '—'} ms
          <span style="font-size:var(--text-xs);color:var(--color-muted);display:block;">
            n=${data.detection_latency?.sample_count ?? 0}
          </span>
        </div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Current Risk</div>
        <div class="metric-value" style="color:${riskColor(data.current_risk_score||0)}">
          ${data.current_risk_score||0}
          <span style="font-size:var(--text-xs);display:block;">${esc(data.current_risk_level||'low')}</span>
        </div>
        <div class="risk-bar" style="margin-top:var(--sp-2);">
          <div class="risk-bar-fill" style="width:${data.current_risk_score||0}%;background:${riskColor(data.current_risk_score||0)};"></div>
        </div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Assets Monitored</div>
        <div class="metric-value accent">${data.assets_monitored||0}</div>
      </div>
    </div>

    <h3 style="font-size:var(--text-sm);font-weight:600;color:var(--color-muted);text-transform:uppercase;letter-spacing:0.04em;margin-bottom:var(--sp-3);">
      Live Event Stream
    </h3>
    <div class="data-table-wrap" style="max-height:420px;overflow-y:auto;">
      <table class="data-table" id="liveEventTable">
        <thead><tr>
          <th>Time</th><th>Source IP</th><th>Type</th><th>Endpoint</th><th>Method</th>
          <th>Severity</th><th>Rule</th><th>Action</th>
        </tr></thead>
        <tbody id="liveEventBody"></tbody>
      </table>
    </div>
  `;

  const recentEvents = await api('/api/dashboard/events/recent?limit=50');
  renderEventRows(document.getElementById('liveEventBody'), recentEvents);
}

function renderEventRows(tbody, events) {
  if (!events || events.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--color-muted);padding:var(--sp-6);">
      No events recorded. Run a REDLAB scenario to generate telemetry.</td></tr>`;
    return;
  }
  tbody.innerHTML = events.map(e => `
    <tr>
      <td class="mono">${fmtTime(e.timestamp)}</td>
      <td class="mono">${esc(e.source_ip)}</td>
      <td>${esc(e.event_type)}</td>
      <td class="mono" title="${esc(e.endpoint)}">${esc(e.endpoint)}</td>
      <td>${esc(e.method)}</td>
      <td>${severityHtml(e.severity)}</td>
      <td class="mono">${esc(e.detection_rule||'—')}</td>
      <td>${esc(e.action||'—')}</td>
    </tr>
  `).join('');
}

// ── Incidents ───────────────────────────────────────────────
async function renderIncidents(el) {
  const data = await api('/api/incidents');
  if (!data.items || data.items.length === 0) {
    el.innerHTML = `<div class="empty-state"><svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/></svg><p>No incidents recorded. Incidents are created when detection rules fire and events are correlated.</p></div>`;
    return;
  }
  el.innerHTML = `
    <div class="data-table-wrap">
      <table class="data-table">
        <thead><tr>
          <th>Created</th><th>Source IP</th><th>Title</th><th>Severity</th>
          <th>Risk</th><th>Status</th><th>Actions</th>
        </tr></thead>
        <tbody>${data.items.map(i => `
          <tr>
            <td class="mono">${fmtDateTime(i.created_at)}</td>
            <td class="mono">${esc(i.source_ip)}</td>
            <td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;" title="${esc(i.title)}">${esc(i.title)}</td>
            <td>${severityHtml(i.severity)}</td>
            <td><span class="mono" style="color:${riskColor(i.risk_score)}">${i.risk_score}</span></td>
            <td><span class="severity ${i.status==='open'||i.status==='investigating'?'high':'info'}">${esc(i.status)}</span></td>
            <td><button class="btn" onclick="viewIncident('${esc(i.id)}')">Details</button></td>
          </tr>
        `).join('')}</tbody>
      </table>
    </div>
  `;
}

async function viewIncident(id) {
  const main = document.getElementById('pageContent');
  main.innerHTML = '<div style="padding:var(--sp-4);text-align:center;"><div class="loading-spinner"></div></div>';
  try {
    const inc = await api(`/api/incidents/${id}`);
    main.innerHTML = `
      <div style="margin-bottom:var(--sp-3);">
        <button class="btn" onclick="renderPage('incidents')">&larr; Back to Incidents</button>
      </div>

      <div class="detail-section">
        <h3>Incident Summary</h3>
        <div class="detail-row"><span class="detail-label">Title</span><span class="detail-value">${esc(inc.title)}</span></div>
        <div class="detail-row"><span class="detail-label">Source IP</span><span class="detail-value">${esc(inc.source_ip)}</span></div>
        <div class="detail-row"><span class="detail-label">Status</span><span>${severityHtml(inc.status)}</span></div>
        <div class="detail-row"><span class="detail-label">Severity</span><span>${severityHtml(inc.severity)}</span></div>
        <div class="detail-row"><span class="detail-label">Risk Score</span>
          <span class="detail-value" style="color:${riskColor(inc.risk_score)}">${inc.risk_score}/100</span></div>
        <div class="detail-row"><span class="detail-label">Created</span><span class="detail-value">${fmtDateTime(inc.created_at)}</span></div>
        <div class="detail-row"><span class="detail-label">Updated</span><span class="detail-value">${fmtDateTime(inc.updated_at)}</span></div>
        <div class="detail-row"><span class="detail-label">Campaign ID</span><span class="detail-value">${esc(inc.campaign_id)}</span></div>
      </div>

      ${inc.risk_factors && inc.risk_factors.length ? `
      <div class="detail-section">
        <h3>Risk Factors</h3>
        ${inc.risk_factors.map(f => `
          <div class="risk-factor">
            <span class="risk-factor-points">+${f.points}</span>
            <span>${esc(f.factor)}</span>
            <span class="risk-factor-detail">${esc(f.detail)}</span>
          </div>
        `).join('')}
      </div>` : ''}

      ${inc.techniques && inc.techniques.length ? `
      <div class="detail-section">
        <h3>ATT&CK Techniques</h3>
        <div class="data-table-wrap">
          <table class="data-table">
            <thead><tr><th>Technique ID</th><th>Detection Rule</th><th>Evidence</th></tr></thead>
            <tbody>${inc.techniques.map(t => `
              <tr>
                <td class="mono">${esc(t.technique_id)}</td>
                <td class="mono">${esc(t.detection_rule||'—')}</td>
                <td class="mono" style="white-space:pre-wrap;max-width:400px;">${esc(JSON.stringify(t.evidence||{},null,1))}</td>
              </tr>
            `).join('')}</tbody>
          </table>
        </div>
      </div>` : ''}

      ${inc.alerts && inc.alerts.length ? `
      <div class="detail-section">
        <h3>Alerts (${inc.alerts.length})</h3>
        <div class="data-table-wrap">
          <table class="data-table">
            <thead><tr><th>Time</th><th>Rule</th><th>Severity</th><th>Factors</th></tr></thead>
            <tbody>${inc.alerts.map(a => `
              <tr>
                <td class="mono">${fmtTime(a.timestamp)}</td>
                <td class="mono">${esc(a.rule_name)}</td>
                <td>${severityHtml(a.severity)}</td>
                <td class="mono" style="font-size:var(--text-xs);">${esc(JSON.stringify(a.risk_factors||[]))}</td>
              </tr>
            `).join('')}</tbody>
          </table>
        </div>
      </div>` : ''}

      ${inc.analyst_notes ? `
      <div class="detail-section">
        <h3>Analyst Notes</h3>
        <pre style="font-family:var(--font-mono);font-size:var(--text-xs);color:var(--color-text);white-space:pre-wrap;">${esc(inc.analyst_notes)}</pre>
      </div>` : ''}
    `;
  } catch (err) {
    main.innerHTML = `<div class="empty-state" style="color:var(--color-error)"><p>Error: ${esc(err.message)}</p></div>`;
  }
}

// ── Alerts ──────────────────────────────────────────────────
async function renderAlerts(el) {
  const data = await api('/api/alerts');
  if (!data.items || data.items.length === 0) {
    el.innerHTML = `<div class="empty-state"><svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg><p>No alerts generated. Run a REDLAB scenario to trigger detection rules.</p></div>`;
    return;
  }
  el.innerHTML = `
    <div class="data-table-wrap">
      <table class="data-table">
        <thead><tr><th>Time</th><th>Source IP</th><th>Rule</th><th>Severity</th><th>Risk</th><th>Incident</th></tr></thead>
        <tbody>${data.items.map(a => `
          <tr>
            <td class="mono">${fmtTime(a.timestamp)}</td>
            <td class="mono">${esc(a.source_ip)}</td>
            <td class="mono">${esc(a.rule_name)}</td>
            <td>${severityHtml(a.severity)}</td>
            <td class="mono" style="color:${riskColor(a.risk_score)}">${a.risk_score}</td>
            <td>${a.incident_id?`<button class="btn" onclick="viewIncident('${esc(a.incident_id)}')">View</button>`:'—'}</td>
          </tr>
        `).join('')}</tbody>
      </table>
    </div>`;
}

// ── Events ──────────────────────────────────────────────────
async function renderEvents(el) {
  const data = await api('/api/events');
  if (!data.items || data.items.length === 0) {
    el.innerHTML = `<div class="empty-state"><svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg><p>No raw events. Run a REDLAB scenario to generate telemetry.</p></div>`;
    return;
  }
  el.innerHTML = `
    <p style="font-size:var(--text-xs);color:var(--color-muted);margin-bottom:var(--sp-2);">
      ${data.total} total events (showing last ${data.items.length})
    </p>
    <div class="data-table-wrap" style="max-height:600px;overflow-y:auto;">
      <table class="data-table">
        <thead><tr><th>Time</th><th>Source IP</th><th>Type</th><th>Endpoint</th><th>Method</th>
          <th>Severity</th><th>Rule</th><th>Action</th><th>Risk</th></tr></thead>
        <tbody>${data.items.map(e => `
          <tr>
            <td class="mono">${fmtTime(e.timestamp)}</td>
            <td class="mono">${esc(e.source_ip)}</td>
            <td>${esc(e.event_type)}</td>
            <td class="mono" title="${esc(e.endpoint)}">${esc(e.endpoint)}</td>
            <td>${esc(e.method)}</td>
            <td>${severityHtml(e.severity)}</td>
            <td class="mono">${esc(e.detection_rule||'—')}</td>
            <td>${esc(e.action||'—')}</td>
            <td class="mono" style="color:${riskColor(e.risk_score||0)}">${e.risk_score||0}</td>
          </tr>
        `).join('')}</tbody>
      </table>
    </div>`;
}

// ── Response ────────────────────────────────────────────────
async function renderResponse(el) {
  const data = await api('/api/response/blocked');
  el.innerHTML = `
    <div style="margin-bottom:var(--sp-3);display:flex;gap:var(--sp-2);">
      <button class="btn btn-danger" onclick="showBlockModal()">Block IP</button>
    </div>
    ${data.items && data.items.length ? `
    <div class="data-table-wrap">
      <table class="data-table">
        <thead><tr><th>Source IP</th><th>Reason</th><th>Rule</th><th>Blocked At</th><th>Expires</th><th>Actions</th></tr></thead>
        <tbody>${data.items.map(b => `
          <tr>
            <td class="mono">${esc(b.source_ip)}</td>
            <td>${esc(b.reason)}</td>
            <td class="mono">${esc(b.rule_name||'manual')}</td>
            <td class="mono">${fmtDateTime(b.blocked_at)}</td>
            <td class="mono">${b.expires_at?fmtDateTime(b.expires_at):'permanent'}</td>
            <td><button class="btn" onclick="unblockIP('${esc(b.source_ip)}')">Unblock</button></td>
          </tr>
        `).join('')}</tbody>
      </table>
    </div>` : `
    <div class="empty-state">
      <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      </svg>
      <p>No blocked sources. Containment actions appear here when detection rules trigger automatic or manual blocks.</p>
    </div>`}
  `;
}

function showBlockModal() {
  const overlay = document.getElementById('modalOverlay');
  overlay.classList.remove('hidden');
  document.getElementById('modalContent').innerHTML = `
    <h2>Block Source IP</h2>
    <div style="margin-bottom:var(--sp-3);"><label class="form-label">IP Address</label><input class="form-input" id="blockIpInput" placeholder="e.g. 192.168.1.50"></div>
    <div style="margin-bottom:var(--sp-3);"><label class="form-label">Reason</label><input class="form-input" id="blockReasonInput" value="Manual block by analyst"></div>
    <div class="modal-footer">
      <button class="btn" onclick="closeModal()">Cancel</button>
      <button class="btn btn-danger" onclick="submitBlock()">Block</button>
    </div>`;
}

async function submitBlock() {
  const ip = document.getElementById('blockIpInput').value.trim();
  const reason = document.getElementById('blockReasonInput').value.trim();
  if (!ip) return;
  await fetch('/api/response/block', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({source_ip:ip,reason:reason}) });
  closeModal();
  renderPage('response');
}

async function unblockIP(ip) {
  await fetch('/api/response/unblock', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({source_ip:ip}) });
  renderPage('response');
}

function closeModal() {
  document.getElementById('modalOverlay').classList.add('hidden');
}

// ── Assets ──────────────────────────────────────────────────
async function renderAssets(el) {
  const data = await api('/api/assets');
  if (!data.items || data.items.length === 0) {
    el.innerHTML = `<div class="empty-state"><svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/></svg><p>No assets registered. Assets are created during lab setup or by the operator.</p></div>`;
    return;
  }
  el.innerHTML = `
    <div class="data-table-wrap">
      <table class="data-table">
        <thead><tr><th>Name</th><th>Type</th><th>IP</th><th>Hostname</th><th>Criticality</th><th>Status</th></tr></thead>
        <tbody>${data.items.map(a => `
          <tr>
            <td>${esc(a.name)}</td>
            <td>${esc(a.asset_type)}</td>
            <td class="mono">${esc(a.ip_address||'—')}</td>
            <td class="mono" style="max-width:200px;overflow:hidden;text-overflow:ellipsis;">${esc(a.hostname||'—')}</td>
            <td>${severityHtml(a.criticality)}</td>
            <td>${a.is_active ? '<span style="color:var(--color-success);">Active</span>' : '<span style="color:var(--color-muted);">Inactive</span>'}</td>
          </tr>
        `).join('')}</tbody>
      </table>
    </div>`;
}

// ── Users ───────────────────────────────────────────────────
async function renderUsers(el) {
  const data = await api('/api/users');
  if (!data.items || data.items.length === 0) {
    el.innerHTML = `<div class="empty-state"><svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/></svg><p>No user accounts. Create the first admin during initial setup.</p></div>`;
    return;
  }
  el.innerHTML = `
    <div class="data-table-wrap">
      <table class="data-table">
        <thead><tr><th>Username</th><th>Role</th><th>Email</th><th>Created</th><th>Last Login</th><th>Active</th></tr></thead>
        <tbody>${data.items.map(u => `
          <tr>
            <td class="mono">${esc(u.username)}</td>
            <td>${esc(u.role)}</td>
            <td>${esc(u.email||'—')}</td>
            <td class="mono">${fmtDateTime(u.created_at)}</td>
            <td class="mono">${u.last_login ? fmtDateTime(u.last_login) : '—'}</td>
            <td>${u.is_active ? '<span style="color:var(--color-success);">Yes</span>' : 'No'}</td>
          </tr>
        `).join('')}</tbody>
      </table>
    </div>`;
}

// ── Threat Intel ────────────────────────────────────────────
async function renderThreatIntel(el) {
  const data = await api('/api/threat-intel');
  if (!data.items || data.items.length === 0) {
    el.innerHTML = `<div class="empty-state"><svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg><p>No threat intelligence indicators loaded. Seed the database to populate indicators.</p></div>`;
    return;
  }
  el.innerHTML = `
    <div class="data-table-wrap">
      <table class="data-table">
        <thead><tr><th>Indicator</th><th>Type</th><th>Source</th><th>Confidence</th><th>First Seen</th><th>Last Seen</th><th>Tags</th></tr></thead>
        <tbody>${data.items.map(t => `
          <tr>
            <td class="mono" style="max-width:300px;overflow:hidden;text-overflow:ellipsis;" title="${esc(t.indicator)}">${esc(t.indicator)}</td>
            <td>${esc(t.indicator_type)}</td>
            <td>${esc(t.source)}</td>
            <td class="mono" style="color:${t.confidence>=80?'var(--color-critical)':t.confidence>=50?'var(--color-high)':'var(--color-muted)'};">${t.confidence}%</td>
            <td class="mono">${fmtDateTime(t.first_seen)}</td>
            <td class="mono">${fmtDateTime(t.last_seen)}</td>
            <td style="font-size:var(--text-xs);">${(t.tags||[]).map(tag=>`<span style="background:var(--color-raised);padding:1px 4px;border-radius:3px;margin-right:2px;">${esc(tag)}</span>`).join('')}</td>
          </tr>
        `).join('')}</tbody>
      </table>
    </div>`;
}

// ── ATT&CK Matrix ───────────────────────────────────────────
async function renderAttack(el) {
  const data = await api('/api/attack');
  if (!data.items || data.items.length === 0) {
    el.innerHTML = `<div class="empty-state"><svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="12" cy="12" r="10"/><line x1="22" y1="12" x2="18" y2="12"/><line x1="6" y1="12" x2="2" y2="12"/><line x1="12" y1="6" x2="12" y2="2"/><line x1="12" y1="22" x2="12" y2="18"/></svg><p>No ATT&CK techniques loaded. Seed the database to populate the ATT&CK matrix.</p></div>`;
    return;
  }

  // Group by tactic
  const byTactic = {};
  data.items.forEach(t => {
    if (!byTactic[t.tactic]) byTactic[t.tactic] = [];
    byTactic[t.tactic].push(t);
  });

  el.innerHTML = `
    <p style="font-size:var(--text-xs);color:var(--color-muted);margin-bottom:var(--sp-3);">
      ${data.total} techniques from ATT&CK Enterprise (${data.items[0]?.dataset_version||'—'}, ${data.items[0]?.dataset_date||'—'})
    </p>
    ${Object.entries(byTactic).map(([tactic, techs]) => `
      <div class="detail-section" style="margin-bottom:var(--sp-3);">
        <h3>${esc(tactic)}</h3>
        <div class="data-table-wrap">
          <table class="data-table">
            <thead><tr><th>ID</th><th>Name</th><th>Description</th></tr></thead>
            <tbody>${techs.map(t => `
              <tr>
                <td class="mono" style="color:var(--color-accent);">${esc(t.technique_id)}</td>
                <td>${esc(t.name)}</td>
                <td style="max-width:400px;white-space:normal;font-size:var(--text-xs);color:var(--color-muted);">${esc((t.description||'').substring(0,200))}${(t.description||'').length>200?'...':''}</td>
              </tr>
            `).join('')}</tbody>
          </table>
        </div>
      </div>
    `).join('')}
  `;
}

// ── AI Analyst ──────────────────────────────────────────────
async function renderAIAnalyst(el) {
  // Fetch incidents for selection
  let incidents = [];
  try {
    const data = await api('/api/incidents');
    incidents = data.items || [];
  } catch(e) {}

  el.innerHTML = `
    <div class="detail-section">
      <h3>Investigate Incident</h3>
      <p style="font-size:var(--text-xs);color:var(--color-muted);margin-bottom:var(--sp-3);">
        Select an incident to analyze. The AI Analyst retrieves stored evidence from the database and presents observed evidence separately from interpretation.
      </p>
      ${incidents.length ? `
        <select class="form-input" id="aiIncidentSelect" style="margin-bottom:var(--sp-3);">
          <option value="">Select an incident...</option>
          ${incidents.map(i => `<option value="${esc(i.id)}">[${esc(i.severity).toUpperCase()}] ${esc(i.title)}</option>`).join('')}
        </select>
        <button class="btn btn-primary" onclick="runAIAnalysis()">Investigate</button>
      ` : `<p style="color:var(--color-muted);">No incidents available for analysis.</p>`}
    </div>
    <div id="aiAnalysisResult"></div>
  `;
}

async function runAIAnalysis() {
  const incidentId = document.getElementById('aiIncidentSelect').value;
  if (!incidentId) return;
  const resultEl = document.getElementById('aiAnalysisResult');
  resultEl.innerHTML = '<div style="padding:var(--sp-4);text-align:center;"><div class="loading-spinner"></div><p style="color:var(--color-muted);margin-top:var(--sp-2);">Analyzing incident evidence...</p></div>';

  try {
    const res = await fetch(`/api/ai-analyst/investigate/${incidentId}`, { method: 'POST' });
    const data = await res.json();

    resultEl.innerHTML = `
      <div class="detail-section" style="border-left:3px solid var(--color-accent);">
        <h3>Observed Evidence</h3>
        <pre style="font-family:var(--font-mono);font-size:var(--text-xs);white-space:pre-wrap;color:var(--color-text);">${esc(data.observed_evidence || data.evidence || 'No evidence retrieved.')}</pre>
      </div>
      <div class="detail-section" style="border-left:3px solid var(--color-medium);">
        <h3>Interpretation <span style="font-size:var(--text-xs);color:var(--color-muted);">(inference, not proven facts)</span></h3>
        <pre style="font-family:var(--font-mono);font-size:var(--text-xs);white-space:pre-wrap;color:var(--color-text);">${esc(data.interpretation || data.analysis || 'No interpretation available.')}</pre>
      </div>
      ${data.recommended_actions && data.recommended_actions.length ? `
      <div class="detail-section" style="border-left:3px solid var(--color-high);">
        <h3>Recommended Actions <span style="font-size:var(--text-xs);color:var(--color-muted);">(requires human approval)</span></h3>
        ${data.recommended_actions.map((a,i) => `
          <div style="display:flex;align-items:center;gap:var(--sp-2);padding:var(--sp-2) 0;border-bottom:1px solid var(--color-border);">
            <span style="flex:1;font-size:var(--text-sm);">${esc(a.action || a)}</span>
            <button class="btn btn-primary" onclick="approveAction('${esc(incidentId)}', ${i})">Approve</button>
          </div>
        `).join('')}
      </div>` : ''}
    `;
  } catch(err) {
    resultEl.innerHTML = `<div class="empty-state" style="color:var(--color-error);"><p>Analysis failed: ${esc(err.message)}</p></div>`;
  }
}

async function approveAction(incidentId, actionIdx) {
  try {
    await fetch(`/api/ai-analyst/approve/${incidentId}/${actionIdx}`, { method: 'POST' });
    alert('Action approved and executed.');
    renderPage('ai-analyst');
  } catch(e) { alert('Error approving action: ' + e.message); }
}

// ── Audit Logs ──────────────────────────────────────────────
async function renderAudit(el) {
  const data = await api('/api/audit');
  if (!data.items || data.items.length === 0) {
    el.innerHTML = `<div class="empty-state"><svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg><p>No audit log entries.</p></div>`;
    return;
  }
  el.innerHTML = `
    <div class="data-table-wrap" style="max-height:600px;overflow-y:auto;">
      <table class="data-table">
        <thead><tr><th>Time</th><th>Action</th><th>Target</th><th>Source IP</th><th>Details</th></tr></thead>
        <tbody>${data.items.map(a => `
          <tr>
            <td class="mono">${fmtDateTime(a.timestamp)}</td>
            <td>${esc(a.action)}</td>
            <td class="mono">${esc(a.target_type||'')}:${esc(a.target_id||'')}</td>
            <td class="mono">${esc(a.source_ip||'—')}</td>
            <td class="mono" style="max-width:300px;overflow:hidden;text-overflow:ellipsis;" title="${esc(JSON.stringify(a.detail||{}))}">${esc(JSON.stringify(a.detail||{}))}</td>
          </tr>
        `).join('')}</tbody>
      </table>
    </div>`;
}

// ── Settings ────────────────────────────────────────────────
async function renderSettings(el) {
  const data = await api('/api/settings');
  el.innerHTML = `
    <div class="detail-section">
      <h3>Detection Thresholds</h3>
      ${Object.entries(data.detection || {}).map(([k,v]) => `
        <div class="detail-row"><span class="detail-label">${esc(k)}</span><span class="detail-value">${esc(String(v))}</span></div>
      `).join('')}
    </div>
    <div class="detail-section">
      <h3>Risk Weights</h3>
      ${Object.entries(data.risk_weights || {}).map(([k,v]) => `
        <div class="detail-row"><span class="detail-label">${esc(k)}</span><span class="detail-value">${v}</span></div>
      `).join('')}
    </div>
    <div class="detail-section">
      <h3>System</h3>
      ${Object.entries(data.system || {}).map(([k,v]) => `
        <div class="detail-row"><span class="detail-label">${esc(k)}</span><span class="detail-value">${esc(String(v))}</span></div>
      `).join('')}
    </div>
  `;
}

// ── SSE Stream ──────────────────────────────────────────────
function connectSSE() {
  const dot = document.getElementById('connDot');
  const label = document.getElementById('connLabel');

  if (sseSource) { sseSource.close(); }

  try {
    sseSource = new EventSource('/stream/events');

    sseSource.onopen = () => {
      dot.className = 'conn-dot connected';
      label.textContent = 'Live';
    };

    sseSource.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (data.type === 'keepalive') return;
        // Refresh dashboard if on it
        if (currentPage === 'dashboard') {
          refreshDashboardMetrics();
        }
      } catch(e) {}
    };

    sseSource.onerror = () => {
      dot.className = 'conn-dot error';
      label.textContent = 'Disconnected';
      setTimeout(connectSSE, 5000);
    };
  } catch(e) {
    dot.className = 'conn-dot error';
    label.textContent = 'Offline';
    setTimeout(connectSSE, 10000);
  }
}

async function refreshDashboardMetrics() {
  try {
    const data = await api('/api/dashboard/metrics');
    metrics = data;
    updateNavBadges(data);
    // If dashboard is showing, update metric cards without full re-render
    const cards = document.querySelectorAll('.metric-value');
    if (cards.length >= 8) {
      cards[0].textContent = data.critical_alerts || 0;
      cards[1].textContent = data.high_alerts || 0;
      cards[2].textContent = data.active_incidents || 0;
      cards[3].textContent = data.blocked_sources || 0;
      cards[4].textContent = data.events_received || 0;
    }
    // Refresh event table
    const tbody = document.getElementById('liveEventBody');
    if (tbody) {
      const recentEvents = await api('/api/dashboard/events/recent?limit=50');
      renderEventRows(tbody, recentEvents);
    }
  } catch(e) {}
}

function updateNavBadges(data) {
  const badgeInc = document.getElementById('navBadgeIncidents');
  const badgeAlt = document.getElementById('navBadgeAlerts');
  if (badgeInc) badgeInc.textContent = data.active_incidents || 0;
  if (badgeAlt) {
    const total = (data.critical_alerts||0) + (data.high_alerts||0);
    badgeAlt.textContent = total;
    badgeAlt.style.display = total > 0 ? '' : 'none';
  }
}

// Auto-refresh dashboard every 8 seconds when visible
setInterval(() => {
  if (currentPage === 'dashboard') refreshDashboardMetrics();
}, 8000);

// ── Init ────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  buildSidebar();
  navigate('dashboard');
  connectSSE();
});
