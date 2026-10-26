/**
 * DfNetX V10 Dashboard — WebSocket Live Push Feed Module
 */

let ws;

function connectWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host || 'localhost:8000';
    const token = getAuthToken();
    const tokenParam = token ? `?token=${encodeURIComponent(token)}` : '';
    const wsUrl = `${protocol}//${host}/ws/live${tokenParam}`;

    const led = document.getElementById('ws-status-led');
    const txt = document.getElementById('ws-status-text');

    if (led) led.style.backgroundColor = 'var(--medium)';
    if (txt) txt.textContent = 'WS Connecting...';

    ws = new WebSocket(wsUrl);

    ws.onopen = () => {
        if (led) {
            led.style.backgroundColor = 'var(--low)';
            led.style.boxShadow = '0 0 8px var(--low)';
        }
        if (txt) txt.textContent = 'Live Feed Connected';

        // Ping every 15s to maintain alive state
        setInterval(() => {
            if (ws && ws.readyState === WebSocket.OPEN) {
                ws.send(JSON.stringify({ action: 'ping' }));
            }
        }, 15000);
    };

    ws.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);
            if (data.type === 'update') {
                handleWsUpdate(data);
            }
        } catch (err) {
            console.error('[WS] Error parsing message:', err);
        }
    };

    ws.onclose = () => {
        if (led) {
            led.style.backgroundColor = 'var(--critical)';
            led.style.boxShadow = '0 0 8px var(--critical)';
        }
        if (txt) txt.textContent = 'Live Feed Disconnected';
        setTimeout(connectWebSocket, 5000); // Auto reconnect
    };

    ws.onerror = (err) => {
        console.error('[WS] WebSocket connection error:', err);
    };
}

function handleWsUpdate(data) {
    // Update KPI Metrics
    if (data.metrics) {
        const m = data.metrics;
        const setTxt = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.textContent = val;
        };
        setTxt('kpi-events', (m.total_events || 0).toLocaleString());
        setTxt('kpi-alerts', (m.total_alerts || 0).toLocaleString());
        setTxt('kpi-attackers', (m.unique_attackers || 0).toLocaleString());
        setTxt('kpi-critical', `Critical: ${m.critical_alerts || 0}`);
        setTxt('kpi-high', `High: ${m.high_alerts || 0}`);
        setTxt('kpi-avg-risk', `Avg Risk Score: ${m.avg_risk_score || 0}`);
    }

    // Update Live Alert Feed Table
    if (data.alerts && data.alerts.length > 0) {
        const tbody = document.getElementById('live-alert-table-body');
        if (tbody) {
            if (tbody.children.length === 1 && tbody.children[0].children.length === 1) {
                tbody.innerHTML = '';
            }

            data.alerts.forEach(a => {
                const tr = document.createElement('tr');
                tr.className = 'new-row';
                tr.innerHTML = `
                    <td class="muted">${escapeHtml(formatTime(a.created_at))}</td>
                    <td>${getSeverityTag(a.severity)}</td>
                    <td class="mono">${escapeHtml(a.source_ip)}</td>
                    <td class="text-truncate" title="${escapeHtml(a.rule_name)}">${escapeHtml(a.rule_name)}</td>
                    <td>${getSourceTag(a.source_type)}</td>
                `;
                tbody.insertBefore(tr, tbody.firstChild);
            });

            while (tbody.children.length > 10) {
                tbody.removeChild(tbody.lastChild);
            }
        }
    }
}
