/**
 * DfNetX V10 Dashboard — Master Application Logic & Navigation Module
 */

let currentModalIncident = null;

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
    // knowledge view has no auto-fetch initially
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
                <td class="mono">${a.source_ip}</td>
                <td>${a.alert_count}</td>
                <td><span style="color: ${a.max_risk > 70 ? 'var(--critical)' : 'inherit'}">${a.max_risk}</span></td>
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
        const data = await res.json();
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
                    <td class="mono">${f.source_ip}</td>
                    <td>${f.predicted_stage || 'Unknown'}</td>
                    <td>${f.probability}%</td>
                </tr>
            `).join('');
        }

        if (fullBody) {
            fullBody.innerHTML = data.live_forecasts.map(f => `
                <tr>
                    <td class="muted">${formatDateTime(f.time)}</td>
                    <td class="mono">${f.source_ip}</td>
                    <td>${f.current_stage || 'Initial'}</td>
                    <td>${f.predicted_stage || 'Unknown'}</td>
                    <td>${f.probability}%</td>
                    <td>${f.campaign || '—'}</td>
                    <td>${f.risk || 0}</td>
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
        const data = await res.json();
        const tbody = document.getElementById('full-alert-table');
        if (!tbody) return;

        if (!data.alerts || data.alerts.length === 0) {
            tbody.innerHTML = '<tr><td colspan="8" class="muted" style="text-align: center;">No alerts found</td></tr>';
            return;
        }

        tbody.innerHTML = data.alerts.map(a => `
            <tr>
                <td class="muted">${formatDateTime(a.created_at)}</td>
                <td class="mono text-truncate" title="${a.alert_id}">${a.alert_id.substring(0, 12)}...</td>
                <td>${getSeverityTag(a.severity)}</td>
                <td>${getSourceTag(a.source_type)}</td>
                <td class="mono">${a.source_ip}</td>
                <td class="mono">${a.affected_host || '—'}</td>
                <td class="text-truncate" title="${a.rule_name}">${a.rule_name}</td>
                <td>${a.risk_score}</td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('Alerts fetch error:', err);
    }
}

async function fetchCorrelations() {
    try {
        const res = await apiFetch(`${API_BASE}/correlated`);
        const data = await res.json();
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
                <td class="mono">${i.source_ip}</td>
                <td>${getSeverityTag(i.severity)}</td>
                <td>${i.sources.map(s => getSourceTag(s)).join(' ')}</td>
                <td>${i.alert_count}</td>
                <td style="color: ${i.risk_score > 70 ? 'var(--critical)' : 'inherit'}">${i.risk_score}</td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('Correlations fetch error:', err);
    }
}

async function fetchInvestigations() {
    try {
        const res = await apiFetch(`${API_BASE}/investigations`);
        const data = await res.json();
        const tbody = document.getElementById('investigations-table');
        if (!tbody) return;

        if (!data.investigations || data.investigations.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="muted" style="text-align: center;">No investigations generated</td></tr>';
            return;
        }

        tbody.innerHTML = data.investigations.map(i => `
            <tr class="clickable-row" onclick="openIncidentModal('${i.incident_id}')" title="Click to view full investigation report">
                <td class="mono" style="color:var(--accent-primary);font-weight:600;">${i.incident_id}</td>
                <td class="muted">${formatDateTime(i.created_at)}</td>
                <td class="mono">${i.source_ip}</td>
                <td>${getSeverityTag(i.severity)}</td>
                <td><span class="tag" style="background:rgba(255,255,255,0.1)">${i.status}</span></td>
                <td>${i.assigned_analyst || 'unassigned'}</td>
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
        const data = await res.json();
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
                <td class="mono text-truncate" title="${a.action_id}">${a.action_id}</td>
                <td><span class="tag" style="background:rgba(14,165,233,0.15);color:var(--text-accent);">${a.action_type}</span></td>
                <td class="mono">${a.target}</td>
                <td><span class="tag" style="background:rgba(255,255,255,0.08);">${a.mode}</span></td>
                <td><span class="tag ${a.status === 'success' ? 'low' : 'critical'}">${a.status}</span></td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('Error fetching SOAR audit log:', err);
    }
}

async function fetchIOCs() {
    try {
        const res = await apiFetch(`${API_BASE}/ioc?limit=100`);
        const data = await res.json();
        const tbody = document.getElementById('ioc-table');
        if (!tbody) return;

        if (!data.iocs || data.iocs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="muted" style="text-align: center;">No IOCs extracted</td></tr>';
            return;
        }

        tbody.innerHTML = data.iocs.map(i => `
            <tr>
                <td class="muted">${formatDateTime(i.created_at)}</td>
                <td><span class="tag" style="background:rgba(255,255,255,0.1)">${i.ioc_type}</span></td>
                <td class="mono text-truncate" title="${i.value}">${i.value}</td>
                <td class="mono">${i.source_ip || '—'}</td>
                <td>—</td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('IOCs fetch error:', err);
    }
}

async function fetchMitre() {
    try {
        const res = await apiFetch(`${API_BASE}/mitre`);
        const data = await res.json();
        const tbody = document.getElementById('mitre-table');
        if (!tbody) return;

        if (!data.techniques || data.techniques.length === 0) {
            tbody.innerHTML = '<tr><td colspan="2" class="muted" style="text-align: center;">No MITRE data mapped</td></tr>';
            return;
        }

        updateMitreChart(data.techniques);

        tbody.innerHTML = data.techniques.map(t => `
            <tr>
                <td class="mono">${t.technique}</td>
                <td>${t.count}</td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('MITRE fetch error:', err);
    }
}

async function fetchTimeline() {
    try {
        const res = await apiFetch(`${API_BASE}/timeline?limit=100`);
        const data = await res.json();
        const tbody = document.getElementById('timeline-table');
        if (!tbody) return;

        if (!data.timeline || data.timeline.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="muted" style="text-align: center;">No events recorded</td></tr>';
            return;
        }

        tbody.innerHTML = data.timeline.map(t => {
            const isAlert = t.kind === 'alert';
            const typeTag = `<span class="tag" style="background:${isAlert ? 'rgba(239,68,68,0.2)' : 'rgba(255,255,255,0.1)'}">${t.kind}</span>`;
            return `
            <tr ${isAlert ? 'style="background:rgba(239,68,68,0.05)"' : ''}>
                <td class="muted">${formatTime(t.ts)}</td>
                <td>${typeTag}</td>
                <td>${getSeverityTag(t.severity)}</td>
                <td class="mono">${t.source_ip || '—'}</td>
                <td class="text-truncate" title="${t.label}">${t.label}</td>
            </tr>
        `}).join('');
    } catch (err) {
        console.error('Timeline fetch error:', err);
    }
}

async function fetchInitialHomeAlerts() {
    try {
        const res = await apiFetch(`${API_BASE}/alerts?limit=20`);
        const data = await res.json();
        const tbody = document.getElementById('live-alert-table-body');
        if (tbody && data.alerts && data.alerts.length > 0) {
            tbody.innerHTML = data.alerts.map(a => `
                <tr>
                    <td class="muted">${formatTime(a.created_at)}</td>
                    <td>${getSeverityTag(a.severity)}</td>
                    <td class="mono">${a.source_ip}</td>
                    <td class="text-truncate" title="${a.rule_name}">${a.rule_name}</td>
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
        const res = await apiFetch(`/api/v1/incidents/${incidentId}`);
        if (!res.ok) {
            showToast(`Failed to load incident details (${res.status})`, 'error');
            return;
        }
        const data = await res.json();
        currentModalIncident = data;

        const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
        setTxt('modal-incident-title', `Investigation Report — ${data.incident_id}`);
        setTxt('m-inc-id', data.incident_id);
        setTxt('m-source-ip', data.source_ip || '—');

        const sevEl = document.getElementById('m-severity');
        if (sevEl) sevEl.innerHTML = getSeverityTag(data.severity);

        const statusEl = document.getElementById('m-status');
        if (statusEl) statusEl.innerHTML = `<span class="tag" style="background:rgba(255,255,255,0.1)">${data.status}</span>`;

        setTxt('m-analyst', data.assigned_analyst || 'unassigned');
        setTxt('m-alerts-count', data.alert_count || 0);

        const mitreContainer = document.getElementById('m-mitre-list');
        if (mitreContainer) {
            const techniques = data.mitre_techniques || [];
            if (techniques.length === 0) {
                mitreContainer.innerHTML = '<span class="muted">No MITRE techniques mapped</span>';
            } else {
                mitreContainer.innerHTML = techniques.map(t =>
                    `<span class="tag" style="background:rgba(139,92,246,0.15);color:#c4b5fd;margin-right:8px;margin-bottom:6px;">${t.technique_id}${t.name ? ': ' + t.name : ''}</span>`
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
                    const rRes = await apiFetch(`/api/v1/dashboard/prediction-reasoning/${data.source_ip}`);
                    if (rRes.ok) {
                        const rData = await rRes.json();
                        const reasons = rData.why_predicted || [];
                        if (reasons.length > 0) {
                            reasoningEl.innerHTML = '<ul style="margin-left: 20px; list-style-type: square;">' + 
                                reasons.map(r => `<li style="margin-bottom: 5px;">${r}</li>`).join('') + 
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
                    const aRes = await apiFetch(`/api/v1/dashboard/recommended-response/${data.source_ip}`);
                    if (aRes.ok) {
                        const aData = await aRes.json();
                        const actions = aData.recommended_actions || [];
                        const playbook = aData.response_playbook || 'None available';
                        
                        let html = '';
                        if (actions.length > 0) {
                            html += '<ul style="margin-left: 20px; margin-bottom: 10px; list-style-type: square; color: #a7f3d0;">' + 
                                actions.map(a => `<li style="margin-bottom: 5px;">${a}</li>`).join('') + 
                                '</ul>';
                        } else {
                            html += '<span class="muted" style="display:block;margin-bottom:10px;">No recommended actions.</span>';
                        }
                        
                        html += `<div style="padding: 8px; background: rgba(0,0,0,0.2); border-left: 3px solid #10b981; margin-top: 10px;"><strong>Playbook:</strong> ${playbook}</div>`;
                        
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
    const url = `/api/v1/incidents/${incId}/export/${fmt}`;
    window.open(url, '_blank');
    showToast(`Exporting ${fmt.toUpperCase()} report for ${incId}...`, 'success');
}

async function assignCurrentCase() {
    if (!currentModalIncident) return;
    const incId = currentModalIncident.incident_id;
    const selectEl = document.getElementById('m-assignee-select');
    const assignee = selectEl ? selectEl.value : '';
    try {
        const res = await apiFetch(`/api/v1/incidents/${incId}/assign?assignee=${encodeURIComponent(assignee)}`, { method: 'POST' });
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
        const res = await apiFetch(`/api/v1/incidents/${incId}/${endpoint}`, { method: 'POST' });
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
            const data = await res.json();
            showToast(data.message || `SOAR ${actionType} triggered on ${target}`, 'success');
            fetchSoarAuditLog();
        } else {
            showToast(`SOAR action failed (${res.status})`, 'error');
        }
    } catch (err) {
        showToast('Error triggering SOAR action', 'error');
    }
}

async function loadKnowledgePanel() {
    const inputEl = document.getElementById('skb-search');
    const contentEl = document.getElementById('knowledge-panel-content');
    if (!inputEl || !contentEl) return;
    
    const attackId = inputEl.value.trim();
    if (!attackId) {
        showToast('Please enter an Attack ID', 'warning');
        return;
    }
    
    contentEl.innerHTML = '<div class="muted" style="text-align: center; margin-top: 40px;">Fetching intelligence...</div>';
    
    try {
        const res = await apiFetch(`${API_BASE}/knowledge-panel/${encodeURIComponent(attackId)}`);
        if (res.ok) {
            const data = await res.json();
            
            let indicatorsHtml = '<span class="muted">None</span>';
            if (data.indicators && data.indicators.length > 0) {
                indicatorsHtml = data.indicators.map(ind => `<li><span class="mono">${ind}</span></li>`).join('');
                indicatorsHtml = `<ul style="margin-left:20px;">${indicatorsHtml}</ul>`;
            }

            let relatedHtml = '<span class="muted">None</span>';
            if (data.related_techniques && data.related_techniques.length > 0) {
                relatedHtml = data.related_techniques.map(t => `<span class="tag" style="background:rgba(255,255,255,0.1); margin-right:5px; margin-bottom:5px;">${t}</span>`).join('');
            }

            contentEl.innerHTML = `
                <div style="margin-bottom: 24px;">
                    <h3 style="color:var(--text-accent); margin-bottom: 8px;">${data.attack_id}: ${data.attack_name}</h3>
                    ${getSeverityTag(data.severity)}
                </div>
                <div class="detail-grid" style="margin-bottom: 24px;">
                    <div class="detail-item">
                        <div class="detail-label">MITRE Tactic</div>
                        <div class="detail-value">${data.mitre_information?.tactic || '—'}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">MITRE Technique</div>
                        <div class="detail-value">${data.mitre_information?.technique || '—'}</div>
                    </div>
                </div>
                <div class="panel" style="height:auto; margin-bottom: 24px;">
                    <div class="panel-header"><div class="panel-title">Description</div></div>
                    <div class="panel-content padded" style="line-height:1.5;">${data.attack_description || '—'}</div>
                </div>
                <div class="panel" style="height:auto; margin-bottom: 24px;">
                    <div class="panel-header"><div class="panel-title">Detection Logic</div></div>
                    <div class="panel-content padded" style="line-height:1.5; font-family:monospace; background:rgba(0,0,0,0.2); white-space:pre-wrap;">${data.detection_logic || '—'}</div>
                </div>
                <div class="panel-grid split-even">
                    <div class="panel" style="height:auto;">
                        <div class="panel-header"><div class="panel-title">Indicators</div></div>
                        <div class="panel-content padded">${indicatorsHtml}</div>
                    </div>
                    <div class="panel" style="height:auto;">
                        <div class="panel-header"><div class="panel-title">Related Techniques</div></div>
                        <div class="panel-content padded">${relatedHtml}</div>
                    </div>
                </div>
            `;
            
            showToast(`Loaded details for ${attackId}`, 'success');
        } else if (res.status === 404) {
            contentEl.innerHTML = '<div class="muted" style="text-align: center; margin-top: 40px; color: var(--critical);">Attack ID not found in Knowledge Base.</div>';
            showToast('Attack ID not found', 'error');
        } else {
            contentEl.innerHTML = '<div class="muted" style="text-align: center; margin-top: 40px; color: var(--critical);">Error fetching details.</div>';
            showToast(`Error fetching knowledge panel (${res.status})`, 'error');
        }
    } catch (err) {
        console.error(err);
        contentEl.innerHTML = '<div class="muted" style="text-align: center; margin-top: 40px; color: var(--critical);">Network error fetching details.</div>';
        showToast('Network error', 'error');
    }
}

// ── Master Initialization Loop ──
async function initDashboard() {
    await fetchMetrics();
    await fetchTopAttackers();
    await fetchForecasts();
    await fetchInitialHomeAlerts();

    connectWebSocket();

    setInterval(() => {
        fetchMetrics();
        fetchTopAttackers();
        fetchForecasts();

        const activeView = document.querySelector('.view-section.active');
        if (activeView && activeView.id !== 'view-home') {
            fetchDataForView(activeView.id);
        }
    }, 10000);
}
