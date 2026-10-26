/**
 * DfNetX V10 Dashboard — API & Formatting Helper Module
 */
const API_BASE = '/api/v1/dashboard';
const KNOWLEDGE_API_BASE = '/api/v1/knowledge';

// Auth Token Helper
function getAuthToken() {
    return sessionStorage.getItem('dfnetx_jwt_token') || '';
}

function setAuthToken(token) {
    if (token) {
        sessionStorage.setItem('dfnetx_jwt_token', token);
    } else {
        sessionStorage.removeItem('dfnetx_jwt_token');
    }
}

// Authenticated Fetch Wrapper
async function apiFetch(url, options = {}) {
    options.headers = options.headers || {};
    const token = getAuthToken();
    if (token) {
        options.headers['Authorization'] = `Bearer ${token}`;
    }
    const res = await fetch(url, options);

    // Check for auth failure
    if (res.status === 401 || res.status === 403) {
        showAuthModal();
    }

    return res;
}

async function readJsonResponse(res, fallbackMessage = 'Request failed') {
    if (!res.ok) {
        let detail = fallbackMessage;
        try {
            detail = await res.text();
        } catch (err) {
            detail = fallbackMessage;
        }
        throw new Error(detail || `${fallbackMessage} (${res.status})`);
    }

    try {
        return await res.json();
    } catch (err) {
        return {};
    }
}

function showAuthModal() {
    const modal = document.getElementById('auth-modal');
    if (modal) modal.classList.add('active');
}

function hideAuthModal() {
    const modal = document.getElementById('auth-modal');
    if (modal) modal.classList.remove('active');
}

async function submitAuth() {
    const apiKey = document.getElementById('auth-api-key').value;
    if (!apiKey) {
        showToast('Please enter an API key', 'error');
        return;
    }

    try {
        const res = await fetch('/api/v1/admin/auth/token', {
            method: 'POST',
            headers: {
                'X-API-Key': apiKey,
                'Content-Type': 'application/json'
            }
        });

        if (res.ok) {
            const data = await res.json();
            setAuthToken(data.access_token);
            hideAuthModal();
            showToast('Authentication successful', 'success');
            // Reconnect websocket with token
            if (typeof connectWebSocket === 'function') {
                if (ws) ws.close(); // let it reconnect naturally or call it
            }
            // Trigger a data reload
            if (typeof initDashboard === 'function') {
                initDashboard();
            }
        } else {
            showToast('Authentication failed: Invalid API Key', 'error');
        }
    } catch (err) {
        console.error('Auth error:', err);
        showToast('Error connecting to auth service', 'error');
    }
}

// ── Output encoding ──
// Every value that comes from the API is untrusted (rule names, hosts, labels and
// free-text fields can carry attacker-controlled strings). Anything interpolated
// into an HTML template MUST go through escapeHtml(); class names go through
// safeClassToken(). Prefer textContent when building single nodes.
function escapeHtml(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;')
        .replace(/`/g, '&#96;');
}

function safeClassToken(value, fallback = 'unknown') {
    const token = String(value ?? '').toLowerCase().replace(/[^a-z0-9_-]/g, '');
    return token || fallback;
}

// Formatting Utilities
function formatTime(isoStr) {
    if (!isoStr) return '—';
    const d = new Date(isoStr);
    return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function formatDateTime(isoStr) {
    if (!isoStr) return '—';
    const d = new Date(isoStr);
    return d.toLocaleString([], { hour12: false, month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function getSeverityTag(sev) {
    sev = String(sev || 'info').toLowerCase();
    return `<span class="tag ${safeClassToken(sev, 'info')}">${escapeHtml(sev)}</span>`;
}

function getSourceTag(src) {
    src = String(src || 'unknown').toLowerCase();
    return `<span class="tag source-${safeClassToken(src)}">${escapeHtml(src)}</span>`;
}

function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transition = 'opacity 0.3s ease';
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}
