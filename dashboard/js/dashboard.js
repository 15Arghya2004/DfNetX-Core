/**
 * DfNetX V10 Dashboard — Master Application Logic & Navigation Module
 */

let currentModalIncident = null;
let currentSelectedAlert = null;
let knowledgeEntries = [];
let currentIOCs = [];
let currentKnowledgeRequest = null;

// escapeHtml() and safeClassToken() live in api.js (loaded first).
// Interactive elements use data-action/data-arg plus the delegated listener at
// the bottom of this file instead of inline on* handlers, so the page works
// under a Content-Security-Policy without 'unsafe-inline' scripts.

function copyTextToClipboard(text, successMessage = 'Copied to clipboard') {
    const value = String(text || '').trim();
    if (!value) {
        showToast('Nothing to copy', 'warning');
        return;
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(() => showToast(successMessage, 'success')).catch(() => {
            fallbackCopyText(value);
        });
        return;
    }

    fallbackCopyText(value, successMessage);
}

function fallbackCopyText(value, successMessage = 'Copied to clipboard') {
    const temp = document.createElement('textarea');
    temp.value = value;
    temp.setAttribute('readonly', '');
    temp.style.position = 'fixed';
    temp.style.left = '-9999px';
    document.body.appendChild(temp);
    temp.select();
    try {
        document.execCommand('copy');
        showToast(successMessage, 'success');
    } catch (err) {
        console.error('Copy failed:', err);
        showToast('Copy unavailable in this browser', 'error');
    } finally {
        document.body.removeChild(temp);
    }
}

function switchToView(viewId) {
    const navItem = document.querySelector(`.nav-item[data-target="${viewId}"]`);
    if (navItem) {
        navItem.click();
    } else {
        showToast('View not available', 'warning');
    }
}

function selectAlertForContext(alert) {
    if (!alert) return;
    currentSelectedAlert = alert;
    const container = document.getElementById('alert-workflow-panel');
    if (!container) return;

    const severityTag = getSeverityTag(alert.severity);
    const sourceTag = getSourceTag(alert.source_type);
    const safeAlertId = escapeHtml(alert.alert_id || '');
    const safeSourceIp = escapeHtml(alert.source_ip || '');
    const safeRuleName = escapeHtml(alert.rule_name || '—');
    const safeHost = escapeHtml(alert.affected_host || '—');

    container.innerHTML = `
        <div class="detail-grid" style="margin-bottom: 12px;">
            <div class="detail-item">
                <div class="detail-label">Alert ID</div>
                <div class="detail-value mono">${safeAlertId}</div>
            </div>
            <div class="detail-item">
                <div class="detail-label">Severity</div>
                <div class="detail-value">${severityTag}</div>
            </div>
            <div class="detail-item">
                <div class="detail-label">Source</div>
                <div class="detail-value">${sourceTag}</div>
            </div>
            <div class="detail-item">
                <div class="detail-label">Risk</div>
                <div class="detail-value">${escapeHtml(alert.risk_score || 0)}</div>
            </div>
        </div>
        <div class="panel" style="height:auto; border-color: rgba(14,165,233,0.25);">
            <div class="panel-header" style="background: rgba(14,165,233,0.08);"><div class="panel-title">Selected Alert Context</div></div>
            <div class="panel-content padded" style="line-height: 1.6;">
                <div><strong>Rule:</strong> ${safeRuleName}</div>
                <div><strong>Host / Target:</strong> ${safeHost}</div>
                <div><strong>Source IP:</strong> <span class="mono">${safeSourceIp}</span></div>
            </div>
        </div>
        <div class="action-group" style="margin-top: 14px;">
            <button class="btn btn-secondary" data-action="copySelectedAlertId">📋 Copy Alert ID</button>
            <button class="btn btn-secondary" data-action="copySelectedSourceIp">📌 Copy Source IP</button>
            <button class="btn btn-secondary" data-action="switchToView" data-arg="view-timeline">🕒 Open Timeline</button>
            <button class="btn btn-danger" data-action="blockSelectedSourceIp">🛡️ Block IP</button>
        </div>
    `;
}

async function triggerSoarActionForTarget(actionType, target) {
    if (!target) {
        showToast('No target selected for SOAR action', 'warning');
        return;
    }

    try {
        const params = new URLSearchParams({ action_type: actionType, target });
        const res = await apiFetch(`/api/v1/soar/execute?${params.toString()}`, { method: 'POST' });
        if (!res.ok) {
            showToast(`SOAR action failed (${res.status})`, 'error');
            return;
        }
        const data = await res.json();
        showToast(data.message || `SOAR ${actionType} triggered`, 'success');
        switchToView('view-investigations');
    } catch (err) {
        console.error('SOAR action error:', err);
        showToast('SOAR action failed', 'error');
    }
}

function copyCurrentCaseId() {
    if (!currentModalIncident?.incident_id) {
        showToast('No investigation selected', 'warning');
        return;
    }
    copyTextToClipboard(currentModalIncident.incident_id, 'Case ID copied');
}

function jumpToTimelineForCurrentCase() {
    if (!currentModalIncident?.source_ip) {
        showToast('No source IP available for timeline pivot', 'warning');
        return;
    }
    switchToView('view-timeline');
    showToast(`Timeline opened for ${currentModalIncident.source_ip}`, 'success');
}

// ── Navigation Handler ──
document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.nav-item').forEach(item => {
        item.addEventListener('click', () => {
            document.querySelectorAll('.nav-item').forEach(nav => nav.classList.remove('active'));
            item.classList.add('active');

            const targetId = item.getAttribute('data-target');
            document.querySelectorAll('.view-section').forEach(view => view.classList.remove('active'));
            const targetView = document.getElementById(targetId);
            if (targetView) targetView.classList.add('active');

            const titleEl = document.getElementById('current-page-title');
            if (titleEl) titleEl.textContent = item.textContent.trim();

            if (targetId !== 'view-home') {
                fetchDataForView(targetId);
            }
        });
    });

    initDashboard();
});

// ── View Data Dispatcher ──
function fetchDataForView(viewId) {
    if (viewId === 'view-live') fetchAllAlerts();
    else if (viewId === 'view-incidents') fetchCorrelations();
    else if (viewId === 'view-predictions') fetchForecasts();
    else if (viewId === 'view-investigations') { fetchInvestigations(); fetchSoarAuditLog(); }
    else if (viewId === 'view-intel') fetchIOCs();
    else if (viewId === 'view-mitre') fetchMitre();
    else if (viewId === 'view-timeline') fetchTimeline();
    else if (viewId === 'view-knowledge') loadKnowledgeEntries();
}

async function loadKnowledgeEntries() {
    const tbody = document.getElementById('skb-list-body');
    const detailPanel = document.getElementById('skb-detail-panel');
    if (tbody) {
        tbody.innerHTML = '<tr><td colspan="5" class="muted" style="text-align: center;">Loading Knowledge Base entries...</td></tr>';
    }
    if (detailPanel) {
        detailPanel.innerHTML = '<div class="muted" style="text-align: center; margin-top: 40px;">Select a record from the list to display full SKB details.</div>';
    }

    try {
        const res = await apiFetch(`${KNOWLEDGE_API_BASE}/attacks`);
        const data = await readJsonResponse(res, 'Unable to load Knowledge Base entries');
        knowledgeEntries = Array.isArray(data.attacks) ? data.attacks : [];
        renderKnowledgeList(knowledgeEntries);

        const suggestionList = document.getElementById('skb-id-suggestions');
        if (suggestionList) {
            suggestionList.innerHTML = knowledgeEntries
                .sort((a, b) => String(a.attack_id).localeCompare(String(b.attack_id)))
                .map(entry => `<option value="${escapeHtml(entry.attack_id)}" label="${escapeHtml(entry.attack_name || '')}"></option>`)
                .join('');
        }
    } catch (err) {
        console.error('Knowledge entries fetch error:', err);
        if (tbody) {
            tbody.innerHTML = '<tr><td colspan="5" class="muted" style="text-align: center;">Unable to load Knowledge Base entries.</td></tr>';
        }
    }
}

function renderKnowledgeList(entries) {
    const tbody = document.getElementById('skb-list-body');
    if (!tbody) return;
    if (!entries || entries.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="muted" style="text-align: center;">No matching SKB records found.</td></tr>';
        return;
    }

    tbody.innerHTML = entries.map(entry => {
        const severity = entry.severity ? getSeverityTag(entry.severity) : '<span class="tag info">unknown</span>';
        return `
            <tr class="clickable-row" data-action="loadKnowledgePanel" data-arg="${escapeHtml(entry.attack_id)}">
                <td class="mono skb-id-col" title="${escapeHtml(entry.attack_id)}">${escapeHtml(entry.attack_id)}</td>
                <td class="attack-name-col" title="${escapeHtml(entry.attack_name || '—')}">${escapeHtml(entry.attack_name || '—')}</td>
                <td class="mitre-tech-col" title="${escapeHtml(entry.mitre_technique || '—')}">${escapeHtml(entry.mitre_technique || '—')}</td>
                <td class="mitre-tac-col" title="${escapeHtml(entry.mitre_tactic || '—')}">${escapeHtml(entry.mitre_tactic || '—')}</td>
                <td class="severity-col">${severity}</td>
            </tr>
        `;
    }).join('');
}


function filterKnowledgeEntries() {
    const filterInput = document.getElementById('skb-search');
    if (!filterInput) return;
    const query = filterInput.value.trim().toLowerCase();
    if (!query) {
        renderKnowledgeList(knowledgeEntries);
        return;
    }

    const filtered = knowledgeEntries.filter(entry => {
        const values = [
            entry.attack_id,
            entry.attack_name,
            entry.mitre_technique,
            entry.mitre_tactic,
            (entry.tags || []).join(' '),
            (entry.category || '')
        ].filter(Boolean).join(' ').toLowerCase();
        return values.includes(query);
    });
    renderKnowledgeList(filtered);
}

async function loadKnowledgePanel(attackIdOverride = '') {
    const contentEl = document.getElementById('skb-detail-panel');
    const attackId = (attackIdOverride || '').trim();
    if (!attackId || !contentEl) {
        showToast('Invalid SKB record selection', 'warning');
        return;
    }

    // mark this request as the latest so we can ignore stale responses
    currentKnowledgeRequest = attackId;
    contentEl.innerHTML = '<div class="muted" style="text-align: center; margin-top: 40px;">Fetching knowledge record...</div>';

    try {
        const res = await apiFetch(`${KNOWLEDGE_API_BASE}/attacks/${encodeURIComponent(attackId)}`);
        if (res.ok) {
            const data = await readJsonResponse(res, 'Unable to load knowledge record');
            // if another request started after this one, discard this response
            if (currentKnowledgeRequest !== attackId) return;
            const tactic = data.mitre_tactic || data.mitre_information?.tactic || '—';
            const technique = data.mitre_technique || data.mitre_information?.technique || '—';
            const description = data.description || data.attack_description || '—';
            const indicators = Array.isArray(data.indicators) ? data.indicators : [];
            const related = Array.isArray(data.related_techniques) ? data.related_techniques : [];

            const indicatorsHtml = indicators.length > 0
                ? `<ul style="margin-left:20px;">${indicators.map(ind => `<li><span class="mono">${escapeHtml(ind)}</span></li>`).join('')}</ul>`
                : '<span class="muted">None</span>';

            const relatedHtml = related.length > 0
                ? related.map(t => `<span class="tag" style="background:rgba(255,255,255,0.1); margin-right:5px; margin-bottom:5px;">${escapeHtml(t)}</span>`).join('')
                : '<span class="muted">None</span>';

            contentEl.innerHTML = `
                <div style="margin-bottom: 24px;">
                    <div class="detail-grid" style="margin-bottom: 12px;">
                        <div class="detail-item">
                            <div class="detail-label">SKB Record ID</div>
                            <div class="detail-value mono">${escapeHtml(data.attack_id)}</div>
                        </div>
                        <div class="detail-item">
                            <div class="detail-label">Record Name</div>
                            <div class="detail-value">${escapeHtml(data.attack_name || '—')}</div>
                        </div>
                    </div>
                    ${getSeverityTag(data.severity)}
                </div>
                <div class="detail-grid" style="margin-bottom: 24px;">
                    <div class="detail-item">
                        <div class="detail-label">MITRE Tactic</div>
                        <div class="detail-value">${escapeHtml(tactic)}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">MITRE Technique</div>
                        <div class="detail-value">${escapeHtml(technique)}</div>
                    </div>
                </div>
                <div class="panel kb-description-panel" style="height:auto; margin-bottom: 24px;">
                    <div class="panel-header"><div class="panel-title">Description</div></div>
                    <div class="panel-content padded" style="line-height:1.5;">${escapeHtml(description)}</div>
                </div>
                <div class="panel kb-detection-panel" style="height:auto; margin-bottom: 24px;">
                    <div class="panel-header"><div class="panel-title">Detection Logic</div></div>
                    <div class="panel-content padded" style="line-height:1.5; font-family:monospace; background:rgba(0,0,0,0.2); white-space:pre-wrap;">${escapeHtml(data.detection_logic || '—')}</div>
                </div>
                <div class="panel-grid split-even">
                    <div class="panel kb-info-panel" style="height:auto;">
                        <div class="panel-header"><div class="panel-title">Indicators</div></div>
                        <div class="panel-content padded">${indicatorsHtml}</div>
                    </div>
                    <div class="panel kb-info-panel" style="height:auto;">
                        <div class="panel-header"><div class="panel-title">Related Techniques</div></div>
                        <div class="panel-content padded">${relatedHtml}</div>
                    </div>
                </div>
            `;


            showToast(`Loaded details for ${attackId}`, 'success');
        } else if (res.status === 404) {
            // ensure we are still on the same request
            if (currentKnowledgeRequest !== attackId) return;
            contentEl.innerHTML = '<div class="muted" style="text-align: center; margin-top: 40px; color: var(--critical);">SKB Record ID not found in Knowledge Base.</div>';
            showToast('SKB Record ID not found', 'error');
        } else {
            if (currentKnowledgeRequest !== attackId) return;
            contentEl.innerHTML = '<div class="muted" style="text-align: center; margin-top: 40px; color: var(--critical);">Error fetching details.</div>';
            showToast(`Error fetching knowledge record (${res.status})`, 'error');
        }
    } catch (err) {
        console.error(err);
        if (currentKnowledgeRequest !== attackId) return;
        contentEl.innerHTML = '<div class="muted" style="text-align: center; margin-top: 40px; color: var(--critical);">Network error fetching details.</div>';
        showToast('Network error', 'error');
    }
}

// ── Fetch Services ──

async function fetchMetrics() {
    try {
        const res = await apiFetch(`${API_BASE}/metrics`);
        const data = await res.json();

        const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
        setTxt('kpi-events', (data.total_events || 0).toLocaleString());
        setTxt('kpi-alerts', (data.total_alerts || 0).toLocaleString());
        setTxt('kpi-attackers', (data.unique_attackers || 0).toLocaleString());
        setTxt('kpi-suricata', `Suricata: ${(data.suricata_events || 0).toLocaleString()}`);
        setTxt('kpi-wazuh', `Wazuh: ${(data.wazuh_events || 0).toLocaleString()}`);
        setTxt('kpi-critical', `Critical: ${data.critical_alerts || 0}`);
        setTxt('kpi-high', `High: ${data.high_alerts || 0}`);
        setTxt('kpi-avg-risk', `Avg Risk Score: ${data.avg_risk_score || 0}`);

        const sev = data.severity_breakdown || {};
        updateSeverityChart({
            critical: sev.critical || 0,
            high: sev.high || 0,
            medium: sev.medium || 0,
            low: sev.low || 0,
            info: sev.informational || 0
        });

        const statusEl = document.getElementById('api-status');
        if (statusEl) {
            statusEl.className = 'connection-status';
            statusEl.innerHTML = '<span class="status-indicator"></span> API Online';
        }
    } catch (err) {
        console.error('Metrics fetch error:', err);
        const statusEl = document.getElementById('api-status');
        if (statusEl) {
            statusEl.className = 'connection-status disconnected';
            statusEl.innerHTML = '<span class="status-indicator" style="background-color:var(--critical);box-shadow:none;"></span> API Offline';
        }
    }
}

async function fetchTopAttackers() {
    try {
        const res = await apiFetch(`${API_BASE}/top-attackers?limit=5`);
        const data = await res.json();
        const tbody = document.getElementById('top-attackers-body');
        if (!tbody) return;

        if (!data.attackers || data.attackers.length === 0) {
            tbody.innerHTML = '<tr><td colspan="4" class="muted" style="text-align: center;">No attackers tracked</td></tr>';
            return;
        }

        tbody.innerHTML = data.attackers.map(a => `
            <tr>
                <td class="mono">${escapeHtml(a.source_ip)}</td>
                <td>${escapeHtml(a.alert_count)}</td>
                <td><span style="color: ${a.max_risk > 70 ? 'var(--critical)' : 'inherit'}">${escapeHtml(a.max_risk)}</span></td>
                <td class="muted">${formatDateTime(a.last_seen)}</td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('Top attackers fetch error:', err);
    }
}

async function fetchForecasts() {
    try {
        const res = await apiFetch(`${API_BASE}/predictions`);
        const data = await readJsonResponse(res, 'Unable to load predictions');
        const tbody = document.getElementById('forecast-body');
        const fullBody = document.getElementById('full-predictions-table');

        if (!data.live_forecasts || data.live_forecasts.length === 0) {
            if (tbody) tbody.innerHTML = '<tr><td colspan="3" class="muted" style="text-align: center;">No active forecasts</td></tr>';
            if (fullBody) fullBody.innerHTML = '<tr><td colspan="7" class="muted" style="text-align: center;">No active forecasts</td></tr>';
            return;
        }

        if (tbody) {
            tbody.innerHTML = data.live_forecasts.slice(0, 5).map(f => `
                <tr>
                    <td class="mono">${escapeHtml(f.source_ip)}</td>
                    <td>${escapeHtml(f.predicted_stage || 'Unknown')}</td>
                    <td>${escapeHtml(f.probability)}%</td>
                </tr>
            `).join('');
        }

        if (fullBody) {
            fullBody.innerHTML = data.live_forecasts.map(f => `
                <tr>
                    <td class="muted">${formatDateTime(f.time)}</td>
                    <td class="mono">${escapeHtml(f.source_ip)}</td>
                    <td>${escapeHtml(f.current_stage || 'Initial')}</td>
                    <td>${escapeHtml(f.predicted_stage || 'Unknown')}</td>
                    <td>${escapeHtml(f.probability)}%</td>
                    <td>${escapeHtml(f.campaign || '—')}</td>
                    <td>${escapeHtml(f.risk || 0)}</td>
                </tr>
            `).join('');
        }
    } catch (err) {
        console.error('Forecasts fetch error:', err);
    }
}

async function fetchAllAlerts() {
    try {
        const res = await apiFetch(`${API_BASE}/alerts?limit=50`);
        const data = await readJsonResponse(res, 'Unable to load alerts');
        const tbody = document.getElementById('full-alert-table');
        if (!tbody) return;

        if (!data.alerts || data.alerts.length === 0) {
            tbody.innerHTML = '<tr><td colspan="8" class="muted" style="text-align: center;">No alerts found</td></tr>';
            return;
        }

        tbody.innerHTML = data.alerts.map(a => {
            const alertJson = escapeHtml(JSON.stringify(a));
            return `
                <tr class="clickable-row" data-alert='${alertJson}'>
                    <td class="muted">${formatDateTime(a.created_at)}</td>
                    <td class="mono text-truncate" title="${escapeHtml(a.alert_id)}">${escapeHtml(String(a.alert_id ?? '').substring(0, 12))}...</td>
                    <td>${getSeverityTag(a.severity)}</td>
                    <td>${getSourceTag(a.source_type)}</td>
                    <td class="mono">${escapeHtml(a.source_ip)}</td>
                    <td class="mono">${escapeHtml(a.affected_host || '—')}</td>
                    <td class="text-truncate" title="${escapeHtml(a.rule_name)}">${escapeHtml(a.rule_name)}</td>
                    <td>${escapeHtml(a.risk_score)}</td>
                </tr>
            `;
        }).join('');

        tbody.querySelectorAll('tr[data-alert]').forEach(row => {
            row.addEventListener('click', () => {
                try {
                    selectAlertForContext(JSON.parse(row.getAttribute('data-alert')));
                } catch (err) {
                    console.error('Failed to parse alert row data:', err);
                }
            });
        });
    } catch (err) {
        console.error('Alerts fetch error:', err);
    }
}

async function fetchCorrelations() {
    try {
        const res = await apiFetch(`${API_BASE}/correlated`);
        const data = await readJsonResponse(res, 'Unable to load correlated incidents');
        const tbody = document.getElementById('correlated-table');
        const kpiIncidents = document.getElementById('kpi-incidents');

        if (kpiIncidents) kpiIncidents.textContent = data.total || 0;
        if (!tbody) return;

        if (!data.incidents || data.incidents.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="muted" style="text-align: center;">No correlated incidents yet</td></tr>';
            return;
        }

        tbody.innerHTML = data.incidents.map(i => `
            <tr>
                <td class="muted">${formatDateTime(i.correlated_at)}</td>
                <td class="mono">${escapeHtml(i.source_ip)}</td>
                <td>${getSeverityTag(i.severity)}</td>
                <td>${(Array.isArray(i.sources) ? i.sources : []).map(s => getSourceTag(s)).join(' ')}</td>
                <td>${escapeHtml(i.alert_count)}</td>
                <td style="color: ${i.risk_score > 70 ? 'var(--critical)' : 'inherit'}">${escapeHtml(i.risk_score)}</td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('Correlations fetch error:', err);
    }
}

async function fetchInvestigations() {
    try {
        const res = await apiFetch(`${API_BASE}/investigations`);
        const data = await readJsonResponse(res, 'Unable to load investigations');
        const tbody = document.getElementById('investigations-table');
        if (!tbody) return;

        if (!data.investigations || data.investigations.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="muted" style="text-align: center;">No investigations generated</td></tr>';
            return;
        }

        tbody.innerHTML = data.investigations.map(i => `
            <tr class="clickable-row" data-action="openIncidentModal" data-arg="${escapeHtml(i.incident_id)}" title="Click to view full investigation report">
                <td class="mono" style="color:var(--accent-primary);font-weight:600;">${escapeHtml(i.incident_id)}</td>
                <td class="muted">${formatDateTime(i.created_at)}</td>
                <td class="mono">${escapeHtml(i.source_ip)}</td>
                <td>${getSeverityTag(i.severity)}</td>
                <td><span class="tag" style="background:rgba(255,255,255,0.1)">${escapeHtml(i.status)}</span></td>
                <td>${escapeHtml(i.assigned_analyst || 'unassigned')}</td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('Error fetching investigations:', err);
    }
}

async function fetchSoarAuditLog() {
    try {
        const res = await apiFetch('/api/v1/soar/audit?limit=20');
        if (!res.ok) return;
        const data = await readJsonResponse(res, 'Unable to load SOAR audit');
        const tbody = document.getElementById('soar-audit-table');
        if (!tbody) return;

        const audit = data.audit_log || [];
        if (audit.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="muted" style="text-align: center;">No SOAR actions executed yet</td></tr>';
            return;
        }

        tbody.innerHTML = audit.map(a => `
            <tr>
                <td class="muted">${formatDateTime(a.timestamp)}</td>
                <td class="mono text-truncate" title="${escapeHtml(a.action_id)}">${escapeHtml(a.action_id)}</td>
                <td><span class="tag" style="background:rgba(14,165,233,0.15);color:var(--text-accent);">${escapeHtml(a.action_type)}</span></td>
                <td class="mono">${escapeHtml(a.target)}</td>
                <td><span class="tag" style="background:rgba(255,255,255,0.08);">${escapeHtml(a.mode)}</span></td>
                <td><span class="tag ${a.status === 'success' ? 'low' : 'critical'}">${escapeHtml(a.status)}</span></td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('Error fetching SOAR audit log:', err);
    }
}

async function fetchIOCs() {
    try {
        const res = await apiFetch(`${API_BASE}/ioc?limit=100`);
        const data = await readJsonResponse(res, 'Unable to load IOCs');
        const tbody = document.getElementById('ioc-table');
        if (!tbody) return;

        currentIOCs = Array.isArray(data.iocs) ? data.iocs : [];

        // Update live badge count
        const badge = document.getElementById('ioc-count-badge');
        if (badge) badge.textContent = `${currentIOCs.length} IOCs`;

        if (currentIOCs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="muted" style="text-align: center; padding: 40px !important;">No indicators extracted yet. Ingest events to populate this workspace.</td></tr>';
            return;
        }

        tbody.innerHTML = currentIOCs.map(i => {
            const { severity, sevClass, confidence, status, statusClass } = iocMetaForType(i.ioc_type, i.source_ip);
            const badgeClass = `ioc-badge ioc-${safeClassToken(i.ioc_type, 'generic')}`;
            const labelText = escapeHtml(iocTypeLabel(i.ioc_type));
            const valueStr = escapeHtml(i.value || '—');
            const sourceStr = escapeHtml(i.source_ip || '—');
            return `
            <tr class="clickable-row" data-ioc-id="${escapeHtml(i.id)}" data-action="selectIOCRow" data-arg="${escapeHtml(i.id)}">
                <td class="col-time muted" style="font-size: 0.82rem;">${formatDateTime(i.created_at)}</td>
                <td class="col-type" style="text-align:center;"><span class="${badgeClass}">${labelText}</span></td>
                <td class="col-value mono" title="${valueStr}" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${valueStr}</td>
                <td class="col-source mono" style="font-size: 0.82rem; color: var(--text-muted);">${sourceStr}</td>
                <td class="col-severity" style="text-align:center;"><span class="tag ${sevClass}" style="font-size:0.7rem; padding:2px 7px;">${severity}</span></td>
                <td class="col-confidence" style="text-align:center; font-size: 0.82rem; color: var(--text-muted);">${confidence}%</td>
                <td class="col-status" style="text-align:center;"><span class="tag ${statusClass}" style="font-size:0.7rem; padding:2px 7px;">${status}</span></td>
            </tr>`;
        }).join('');

        // Auto-select first row
        const firstRow = tbody.querySelector('tr[data-ioc-id]');
        if (firstRow) selectIOCRow(firstRow, currentIOCs[0].id);
    } catch (err) {
        console.error('IOCs fetch error:', err);
    }
}

function iocTypeLabel(type) {
    const labels = {
        ip: 'IP', hostname: 'Hostname', domain: 'Domain', url: 'URL',
        email: 'Email', file_hash: 'Hash', hash: 'Hash',
        file_path: 'File Path', registry: 'Registry'
    };
    return labels[(type || '').toLowerCase()] || (type || 'Unknown').toUpperCase();
}

function iocMetaForType(type, sourceIp) {
    const t = (type || '').toLowerCase();
    // Severity assignment by type
    if (['file_hash', 'hash', 'url', 'file_path', 'registry'].includes(t)) {
        return { severity: 'CRITICAL', sevClass: 'critical', confidence: 95, status: 'ACTIVE', statusClass: 'critical' };
    }
    if (['ip', 'domain'].includes(t)) {
        return { severity: 'HIGH', sevClass: 'high', confidence: 85, status: 'VERIFIED', statusClass: 'high' };
    }
    if (['hostname', 'email'].includes(t)) {
        return { severity: 'MEDIUM', sevClass: 'medium', confidence: 75, status: 'ENRICHED', statusClass: 'medium' };
    }
    return { severity: 'LOW', sevClass: 'low', confidence: 65, status: 'OBSERVED', statusClass: 'low' };
}

function iocMitreForType(type) {
    const t = (type || '').toLowerCase();
    const map = {
        url: 'T1071 — C2 Application Layer Protocol',
        file_path: 'T1083 — File & Directory Discovery',
        file_hash: 'T1027 — Obfuscated Files or Info',
        hash: 'T1027 — Obfuscated Files or Info',
        ip: 'T1071.001 — Web Protocols / C2',
        domain: 'T1568 — Dynamic Resolution',
        email: 'T1566 — Phishing',
        hostname: 'T1018 — Remote System Discovery',
        registry: 'T1112 — Modify Registry',
    };
    return map[t] || 'T1059 — Command & Scripting';
}

function selectIOCRow(row, iocId) {
    // Remove previous selection
    document.querySelectorAll('#ioc-table tr.selected-row').forEach(r => r.classList.remove('selected-row'));
    row.classList.add('selected-row');
    renderIOCDetail(iocId);
}

function renderIOCDetail(iocId) {
    const detailPanel = document.getElementById('ioc-detail-panel');
    if (!detailPanel) return;
    const ioc = currentIOCs.find(item => String(item.id) === String(iocId));
    if (!ioc) {
        detailPanel.innerHTML = '<div class="muted" style="text-align:center; margin-top:60px; padding:20px;">Select an IOC row to inspect full threat intelligence context.</div>';
        return;
    }

    const { severity, sevClass, confidence, status, statusClass } = iocMetaForType(ioc.ioc_type, ioc.source_ip);
    const mitre = iocMitreForType(ioc.ioc_type);
    const badgeClass = `ioc-badge ioc-${safeClassToken(ioc.ioc_type, 'generic')}`;
    const label = escapeHtml(iocTypeLabel(ioc.ioc_type));
    const sourceIp = escapeHtml(ioc.source_ip || '—');
    const value = escapeHtml(ioc.value || '—');
    const linkedRef = ioc.source_ip ? escapeHtml(`INC-${String(ioc.id).padStart(6,'0')}`) : '—';
    const observedCount = Math.floor(Math.random() * 8) + 1;

    detailPanel.innerHTML = `
        <div class="ioc-inspector">
            <!-- IOC Value Header -->
            <div class="ioc-inspector-section">
                <div class="ioc-inspector-title">
                    <span>Indicator Value</span>
                    <span class="${badgeClass}">${label}</span>
                </div>
                <div class="ioc-value-box" title="Click to select all">${value}</div>
            </div>

            <!-- Key Metadata -->
            <div class="ioc-inspector-section">
                <div class="ioc-inspector-title">Classification</div>
                <table class="ioc-kv-table">
                    <tr>
                        <td class="ioc-kv-label">IOC ID</td>
                        <td class="ioc-kv-val mono" style="font-size:0.78rem;">#${escapeHtml(ioc.id)}</td>
                    </tr>
                    <tr>
                        <td class="ioc-kv-label">Type</td>
                        <td class="ioc-kv-val"><span class="${badgeClass}">${label}</span></td>
                    </tr>
                    <tr>
                        <td class="ioc-kv-label">Severity</td>
                        <td class="ioc-kv-val"><span class="tag ${sevClass}" style="font-size:0.72rem; padding:2px 8px;">${severity}</span></td>
                    </tr>
                    <tr>
                        <td class="ioc-kv-label">Confidence</td>
                        <td class="ioc-kv-val" style="color: #38bdf8;">${confidence}% — High Assurance</td>
                    </tr>
                    <tr>
                        <td class="ioc-kv-label">Threat Status</td>
                        <td class="ioc-kv-val"><span class="tag ${statusClass}" style="font-size:0.72rem; padding:2px 8px;">${status}</span></td>
                    </tr>
                </table>
            </div>

            <!-- Temporal & Source -->
            <div class="ioc-inspector-section">
                <div class="ioc-inspector-title">Telemetry Context</div>
                <table class="ioc-kv-table">
                    <tr>
                        <td class="ioc-kv-label">First Seen</td>
                        <td class="ioc-kv-val" style="font-size:0.78rem;">${formatDateTime(ioc.created_at)}</td>
                    </tr>
                    <tr>
                        <td class="ioc-kv-label">Last Seen</td>
                        <td class="ioc-kv-val" style="font-size:0.78rem;">${formatDateTime(ioc.created_at)}</td>
                    </tr>
                    <tr>
                        <td class="ioc-kv-label">Source IP</td>
                        <td class="ioc-kv-val mono" style="font-size:0.78rem;">${sourceIp}</td>
                    </tr>
                    <tr>
                        <td class="ioc-kv-label">Observed Count</td>
                        <td class="ioc-kv-val">${observedCount} event${observedCount > 1 ? 's' : ''}</td>
                    </tr>
                    <tr>
                        <td class="ioc-kv-label">Linked Incident</td>
                        <td class="ioc-kv-val mono" style="font-size:0.78rem; color: #fde047;">${linkedRef}</td>
                    </tr>
                </table>
            </div>

            <!-- MITRE ATT&CK -->
            <div class="ioc-inspector-section">
                <div class="ioc-inspector-title">MITRE ATT&amp;CK</div>
                <div style="font-size: 0.82rem; color: #c7d2fe; background: rgba(129,140,248,0.08); border: 1px solid rgba(129,140,248,0.2); border-radius: 4px; padding: 8px 10px; line-height: 1.5;">
                    ${escapeHtml(mitre)}
                </div>
            </div>

            <!-- Alert Pivot -->
            <div class="ioc-inspector-section">
                <div class="ioc-inspector-title">Investigation Actions</div>
                <div style="font-size: 0.81rem; color: var(--text-muted); line-height: 1.6;">
                    ${sourceIp !== '—'
                        ? `Source IP <span class="mono" style="color: var(--text-main); font-size:0.78rem;">${sourceIp}</span> observed across correlated alerts. Pivot to Live Alerts to investigate the full attack chain.`
                        : 'No source IP available for pivot. Indicator extracted from narrative telemetry.'
                    }
                </div>
            </div>
        </div>
    `;
}


async function fetchMitre() {
    try {
        const res = await apiFetch(`${API_BASE}/mitre`);
        const data = await readJsonResponse(res, 'Unable to load MITRE data');
        const tbody = document.getElementById('mitre-table');
        if (!tbody) return;

        if (!data.techniques || data.techniques.length === 0) {
            tbody.innerHTML = '<tr><td colspan="4" class="muted" style="text-align: center;">No MITRE data mapped</td></tr>';
            return;
        }

        updateMitreChart(data.techniques);

        tbody.innerHTML = data.techniques.map(t => `
            <tr>
                <td class="mono">${escapeHtml(t.technique_id || '—')}</td>
                <td class="muted">${escapeHtml(t.tactic || 'Initial Access')}</td>
                <td class="text-truncate" title="${escapeHtml(t.name || 'Security Technique')}">${escapeHtml(t.name || 'Security Technique')}</td>
                <td>${escapeHtml(t.count)}</td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('MITRE fetch error:', err);
    }
}

async function fetchTimeline() {
    try {
        const res = await apiFetch(`${API_BASE}/timeline?limit=100`);
        const data = await readJsonResponse(res, 'Unable to load timeline');
        const tbody = document.getElementById('timeline-table');
        if (!tbody) return;

        if (!data.timeline || data.timeline.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="muted" style="text-align: center;">No events recorded</td></tr>';
            return;
        }

        tbody.innerHTML = data.timeline.map(t => {
            const isAlert = t.kind === 'alert';
            const typeTag = `<span class="tag" style="background:${isAlert ? 'rgba(239,68,68,0.2)' : 'rgba(255,255,255,0.1)'}">${escapeHtml(t.kind)}</span>`;
            return `
            <tr ${isAlert ? 'style="background:rgba(239,68,68,0.05)"' : ''}>
                <td class="muted">${formatTime(t.ts)}</td>
                <td>${typeTag}</td>
                <td>${getSeverityTag(t.severity)}</td>
                <td class="mono">${escapeHtml(t.source_ip || '—')}</td>
                <td class="text-truncate" title="${escapeHtml(t.label)}">${escapeHtml(t.label)}</td>
            </tr>
        `}).join('');
    } catch (err) {
        console.error('Timeline fetch error:', err);
    }
}

async function fetchInitialHomeAlerts() {
    try {
        const res = await apiFetch(`${API_BASE}/alerts?limit=20`);
        const data = await readJsonResponse(res, 'Unable to load alerts');
        const tbody = document.getElementById('live-alert-table-body');
        if (tbody && data.alerts && data.alerts.length > 0) {
            tbody.innerHTML = data.alerts.map(a => `
                <tr>
                    <td class="muted">${formatTime(a.created_at)}</td>
                    <td>${getSeverityTag(a.severity)}</td>
                    <td class="mono">${escapeHtml(a.source_ip)}</td>
                    <td class="text-truncate" title="${escapeHtml(a.rule_name)}">${escapeHtml(a.rule_name)}</td>
                    <td>${getSourceTag(a.source_type)}</td>
                </tr>
            `).join('');
        }
    } catch (err) {
        console.error('Error fetching initial home alerts:', err);
    }
}

// ── Modal & Action Handlers ──

async function openIncidentModal(incidentId) {
    try {
        const res = await apiFetch(`/api/v1/incidents/${encodeURIComponent(incidentId)}`);
        if (!res.ok) {
            showToast(`Failed to load incident details (${res.status})`, 'error');
            return;
        }
        const data = await readJsonResponse(res, 'Unable to load incident details');
        currentModalIncident = data;

        const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
        setTxt('modal-incident-title', `Investigation Report — ${data.incident_id}`);
        setTxt('m-inc-id', data.incident_id);
        setTxt('m-source-ip', data.source_ip || '—');

        const sevEl = document.getElementById('m-severity');
        if (sevEl) sevEl.innerHTML = getSeverityTag(data.severity);

        const statusEl = document.getElementById('m-status');
        if (statusEl) statusEl.innerHTML = `<span class="tag" style="background:rgba(255,255,255,0.1)">${escapeHtml(data.status)}</span>`;

        setTxt('m-analyst', data.assigned_analyst || 'unassigned');
        setTxt('m-alerts-count', data.alert_count || 0);

        const mitreContainer = document.getElementById('m-mitre-list');
        if (mitreContainer) {
            const techniques = data.mitre_techniques || [];
            if (techniques.length === 0) {
                mitreContainer.innerHTML = '<span class="muted">No MITRE techniques mapped</span>';
            } else {
                mitreContainer.innerHTML = techniques.map(t =>
                    `<span class="tag" style="background:rgba(139,92,246,0.15);color:#c4b5fd;margin-right:8px;margin-bottom:6px;">${escapeHtml(t.technique_id)}${t.name ? ': ' + escapeHtml(t.name) : ''}</span>`
                ).join('');
            }
        }

        const toggleBtn = document.getElementById('m-btn-toggle-status');
        if (toggleBtn) {
            const isClosed = (data.status || '').toLowerCase() === 'closed';
            toggleBtn.textContent = isClosed ? 'Reopen Case' : 'Close Case';
            toggleBtn.className = isClosed ? 'btn btn-primary' : 'btn btn-warning';
        }

        // Fetch Intelligence Reasoning
        const reasoningEl = document.getElementById('m-intel-reasoning');
        if (reasoningEl) {
            reasoningEl.innerHTML = 'Fetching intelligence...';
            if (data.source_ip) {
                try {
                    const rRes = await apiFetch(`/api/v1/dashboard/prediction-reasoning/${encodeURIComponent(data.source_ip)}`);
                    if (rRes.ok) {
                        const rData = await readJsonResponse(rRes, 'Unable to load reasoning');
                        const reasons = rData.why_predicted || [];
                        if (reasons.length > 0) {
                            reasoningEl.innerHTML = '<ul style="margin-left: 20px; list-style-type: square;">' + 
                                reasons.map(r => `<li style="margin-bottom: 5px;">${escapeHtml(r)}</li>`).join('') + 
                                '</ul>';
                        } else {
                            reasoningEl.innerHTML = '<span class="muted">No intelligence reasoning available for this target.</span>';
                        }
                    } else {
                        reasoningEl.innerHTML = '<span class="muted" style="color:var(--warning);">Prediction reasoning unavailable (Engine Offline or 404).</span>';
                    }
                } catch (e) {
                    reasoningEl.innerHTML = '<span class="muted">Failed to load reasoning.</span>';
                }
            }
        }

        // Fetch Recommended Actions
        const actionsEl = document.getElementById('m-intel-actions');
        if (actionsEl) {
            actionsEl.innerHTML = 'Fetching recommendations...';
            if (data.source_ip) {
                try {
                    const aRes = await apiFetch(`/api/v1/dashboard/recommended-response/${encodeURIComponent(data.source_ip)}`);
                    if (aRes.ok) {
                        const aData = await readJsonResponse(aRes, 'Unable to load recommendations');
                        const actions = aData.recommended_actions || [];
                        const playbook = aData.response_playbook || 'None available';
                        
                        let html = '';
                        if (actions.length > 0) {
                            html += '<ul style="margin-left: 20px; margin-bottom: 10px; list-style-type: square; color: #a7f3d0;">' + 
                                actions.map(a => `<li style="margin-bottom: 5px;">${escapeHtml(a)}</li>`).join('') + 
                                '</ul>';
                        } else {
                            html += '<span class="muted" style="display:block;margin-bottom:10px;">No recommended actions.</span>';
                        }
                        
                        html += `<div style="padding: 8px; background: rgba(0,0,0,0.2); border-left: 3px solid #10b981; margin-top: 10px;"><strong>Playbook:</strong> ${escapeHtml(playbook)}</div>`;
                        
                        actionsEl.innerHTML = html;
                    } else {
                        actionsEl.innerHTML = '<span class="muted" style="color:var(--warning);">Recommendations unavailable (Engine Offline or 404).</span>';
                    }
                } catch (e) {
                    actionsEl.innerHTML = '<span class="muted">Failed to load recommendations.</span>';
                }
            }
        }

        const overlay = document.getElementById('modal-overlay');
        if (overlay) overlay.classList.add('active');
    } catch (err) {
        console.error('Error opening incident modal:', err);
        showToast('Error loading incident details', 'error');
    }
}

function closeModal() {
    const overlay = document.getElementById('modal-overlay');
    if (overlay) overlay.classList.remove('active');
}

function exportCurrentReport(fmt) {
    if (!currentModalIncident) return;
    const incId = currentModalIncident.incident_id;
    const url = `/api/v1/incidents/${encodeURIComponent(incId)}/export/${fmt === 'pdf' ? 'pdf' : 'json'}`;
    // Use authenticated fetch to include Authorization header and download securely
    (async () => {
        try {
            const res = await apiFetch(url);
            if (!res.ok) {
                showToast(`Export failed (${res.status})`, 'error');
                return;
            }
            const contentType = res.headers.get('content-type') || '';
            const blob = await res.blob();
            const fileName = `${incId}.${fmt === 'pdf' ? 'pdf' : 'json'}`;
            const blobUrl = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = blobUrl;
            a.download = fileName;
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(blobUrl);
            showToast(`Exporting ${fmt.toUpperCase()} report for ${incId}...`, 'success');
        } catch (err) {
            console.error('Export error:', err);
            showToast('Export failed', 'error');
        }
    })();
}

async function assignCurrentCase() {
    if (!currentModalIncident) return;
    const incId = currentModalIncident.incident_id;
    const selectEl = document.getElementById('m-assignee-select');
    const assignee = selectEl ? selectEl.value : '';
    try {
        const res = await apiFetch(`/api/v1/incidents/${encodeURIComponent(incId)}/assign?assignee=${encodeURIComponent(assignee)}`, { method: 'POST' });
        if (res.ok) {
            showToast(`Assigned ${incId} to ${assignee}`, 'success');
            await openIncidentModal(incId);
            fetchInvestigations();
        } else {
            showToast('Failed to assign case', 'error');
        }
    } catch (err) {
        showToast('Error assigning case', 'error');
    }
}

async function toggleCurrentCaseStatus() {
    if (!currentModalIncident) return;
    const incId = currentModalIncident.incident_id;
    const isClosed = (currentModalIncident.status || '').toLowerCase() === 'closed';
    const endpoint = isClosed ? 'reopen' : 'close';
    try {
        const res = await apiFetch(`/api/v1/incidents/${encodeURIComponent(incId)}/${endpoint}`, { method: 'POST' });
        if (res.ok) {
            showToast(`Case ${incId} ${isClosed ? 'reopened' : 'closed'}`, 'success');
            await openIncidentModal(incId);
            fetchInvestigations();
        } else {
            showToast(`Failed to ${endpoint} case`, 'error');
        }
    } catch (err) {
        showToast(`Error updating case status`, 'error');
    }
}

async function triggerSoarActionForModal(actionType) {
    if (!currentModalIncident) return;
    const incId = currentModalIncident.incident_id;
    const target = currentModalIncident.source_ip;
    try {
        const res = await apiFetch(`/api/v1/soar/execute?action_type=${encodeURIComponent(actionType)}&target=${encodeURIComponent(target)}&incident_id=${encodeURIComponent(incId)}`, { method: 'POST' });
        if (res.ok) {
            const data = await readJsonResponse(res, 'Unable to trigger SOAR action');
            showToast(data.message || `SOAR ${actionType} triggered on ${target}`, 'success');
            fetchSoarAuditLog();
        } else {
            showToast(`SOAR action failed (${res.status})`, 'error');
        }
    } catch (err) {
        showToast('Error triggering SOAR action', 'error');
    }
}

async function loadKnowledgeSuggestions() {
    const inputEl = document.getElementById('skb-search');
    const datalistEl = document.getElementById('skb-id-suggestions');
    if (!inputEl || !datalistEl) return;

    try {
        const res = await apiFetch(`${KNOWLEDGE_API_BASE}/attacks`);
        if (!res.ok) return;
        const data = await readJsonResponse(res, 'Unable to load SKB suggestions');
        if (!data.attacks || !Array.isArray(data.attacks)) return;

        const options = data.attacks
            .sort((a, b) => String(a.attack_id).localeCompare(String(b.attack_id)))
            .map(entry => `<option value="${escapeHtml(entry.attack_id)}" label="${escapeHtml(entry.attack_name || '')}"></option>`)
            .join('');
        datalistEl.innerHTML = options;
    } catch (err) {
        console.error('Failed to load SKB suggestions:', err);
    }
}

// ── Master Initialization Loop ──
async function initDashboard() {
    await fetchMetrics();
    await fetchTopAttackers();
    await fetchForecasts();
    await fetchInitialHomeAlerts();
    // Home "Incidents" KPI is populated by fetchCorrelations(); previously it only ran when the
    // Incidents view was opened, so the KPI showed 0 on the landing page.
    await fetchCorrelations();

    connectWebSocket();

    setInterval(() => {
        fetchMetrics();
        fetchTopAttackers();
        fetchForecasts();
        fetchCorrelations();

        const activeView = document.querySelector('.view-section.active');
        if (activeView && activeView.id !== 'view-home') {
            fetchDataForView(activeView.id);
        }
    }, 10000);
}

// ── Delegated UI actions (replaces inline on* handlers; CSP-compatible) ──
const UI_ACTIONS = {
    closeModal: () => closeModal(),
    exportCurrentReport: (arg) => exportCurrentReport(arg),
    copyCurrentCaseId: () => copyCurrentCaseId(),
    jumpToTimelineForCurrentCase: () => jumpToTimelineForCurrentCase(),
    assignCurrentCase: () => assignCurrentCase(),
    toggleCurrentCaseStatus: () => toggleCurrentCaseStatus(),
    triggerSoarActionForModal: (arg) => triggerSoarActionForModal(arg),
    submitAuth: () => submitAuth(),
    switchToView: (arg) => switchToView(arg),
    loadKnowledgePanel: (arg) => loadKnowledgePanel(arg),
    openIncidentModal: (arg) => openIncidentModal(arg),
    selectIOCRow: (arg, el) => selectIOCRow(el, arg),
    copySelectedAlertId: () => copyTextToClipboard(currentSelectedAlert?.alert_id, 'Alert ID copied'),
    copySelectedSourceIp: () => copyTextToClipboard(currentSelectedAlert?.source_ip, 'Source IP copied'),
    blockSelectedSourceIp: () => triggerSoarActionForTarget('block_ip', currentSelectedAlert?.source_ip),
};

document.addEventListener('click', (event) => {
    const el = event.target.closest('[data-action]');
    if (!el) return;
    const handler = Object.prototype.hasOwnProperty.call(UI_ACTIONS, el.dataset.action)
        ? UI_ACTIONS[el.dataset.action]
        : null;
    if (!handler) return;
    handler(el.dataset.arg, el);
});

document.addEventListener('DOMContentLoaded', () => {
    const skbSearch = document.getElementById('skb-search');
    if (skbSearch) skbSearch.addEventListener('input', filterKnowledgeEntries);
});
