/**
 * app.js — Frontend JavaScript para el NIDS SOC Dashboard.
 *
 * Conecta con la API FastAPI via REST y WebSockets:
 *   - WS /ws/telemetry → actualiza KPIs en tiempo real
 *   - WS /ws/alerts    → muestra alertas en tiempo real
 *   - REST /api/*      → incidentes, escaneo, control sniffer
 */

// ═══════════════════════════════════════════════
// CONFIG
// ═══════════════════════════════════════════════

const API_BASE = window.location.origin;
const WS_BASE = `ws://${window.location.host}`;

let currentPage = 1;
let totalPages = 1;
let wsTelemetry = null;
let wsAlerts = null;
let alertCount = 0;

// ═══════════════════════════════════════════════
// TAB NAVIGATION
// ═══════════════════════════════════════════════

function switchTab(tab) {
    const panels = ['monitor', 'incidents', 'audit'];
    panels.forEach(p => {
        document.getElementById(`panel-${p}`).classList.add('hidden');
        document.getElementById(`tab-${p}`).classList.remove('tab-active');
    });
    document.getElementById(`panel-${tab}`).classList.remove('hidden');
    document.getElementById(`tab-${tab}`).classList.add('tab-active');

    if (tab === 'incidents') {
        loadIncidents(1);
    }
}

// ═══════════════════════════════════════════════
// WEBSOCKET: TELEMETRY
// ═══════════════════════════════════════════════

function connectTelemetry() {
    if (wsTelemetry && wsTelemetry.readyState === WebSocket.OPEN) return;

    wsTelemetry = new WebSocket(`${WS_BASE}/ws/telemetry`);

    wsTelemetry.onopen = () => {
        console.log('📊 Telemetry WS connected');
        updateStatusBadge(true);
    };

    wsTelemetry.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);
            updateKPIs(data);
        } catch (e) {
            console.error('Telemetry parse error:', e);
        }
    };

    wsTelemetry.onclose = () => {
        console.log('📊 Telemetry WS disconnected, reconnecting in 3s...');
        updateStatusBadge(false);
        setTimeout(connectTelemetry, 3000);
    };

    wsTelemetry.onerror = () => {
        wsTelemetry.close();
    };
}

function updateKPIs(data) {
    document.getElementById('kpi-flows').textContent = (data.total_flows || 0).toLocaleString();
    document.getElementById('kpi-packets').textContent = (data.total_packets || 0).toLocaleString();

    const threats = data.total_threats || 0;
    const threatsEl = document.getElementById('kpi-threats');
    threatsEl.textContent = threats.toLocaleString();
    threatsEl.className = threats > 0 ? 'kpi-value text-red-400' : 'kpi-value text-emerald-400';

    const snifferEl = document.getElementById('kpi-sniffer');
    if (data.sniffer_active) {
        snifferEl.innerHTML = '<span class="text-emerald-400">● Activo</span>';
    } else {
        snifferEl.innerHTML = '<span class="text-gray-500">○ Inactivo</span>';
    }
}

function updateStatusBadge(connected) {
    const badge = document.getElementById('status-badge');
    const dot = document.getElementById('status-dot');
    const text = document.getElementById('status-text');

    if (connected) {
        badge.className = 'badge-online';
        dot.className = 'inline-block w-2.5 h-2.5 rounded-full bg-emerald-400 mr-2';
        text.textContent = 'SISTEMA EN LÍNEA';
    } else {
        badge.className = 'badge-offline';
        dot.className = 'inline-block w-2.5 h-2.5 rounded-full bg-red-500 mr-2 animate-pulse';
        text.textContent = 'DESCONECTADO';
    }
}

// ═══════════════════════════════════════════════
// WEBSOCKET: ALERTS
// ═══════════════════════════════════════════════

function connectAlerts() {
    if (wsAlerts && wsAlerts.readyState === WebSocket.OPEN) return;

    wsAlerts = new WebSocket(`${WS_BASE}/ws/alerts`);

    wsAlerts.onopen = () => {
        console.log('🚨 Alerts WS connected');
    };

    wsAlerts.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);
            if (data.type === 'alert' && data.incident) {
                addAlertCard(data.incident);
            }
        } catch (e) {
            console.error('Alert parse error:', e);
        }
    };

    wsAlerts.onclose = () => {
        console.log('🚨 Alerts WS disconnected, reconnecting in 3s...');
        setTimeout(connectAlerts, 3000);
    };

    wsAlerts.onerror = () => {
        wsAlerts.close();
    };
}

function addAlertCard(incident) {
    const container = document.getElementById('alerts-container');
    // Remove placeholder if present
    if (alertCount === 0) {
        container.innerHTML = '';
    }
    alertCount++;

    const severity = incident.severity || 'low';
    const severityClass = `alert-${severity}`;
    const ts = incident.timestamp ? new Date(incident.timestamp).toLocaleTimeString() : '--:--:--';
    const confidence = incident.confidence ? (incident.confidence * 100).toFixed(1) : '0.0';

    const card = document.createElement('div');
    card.className = `alert-card ${severityClass}`;
    card.innerHTML = `
        <div class="flex items-center justify-between mb-2">
            <div class="flex items-center gap-3">
                <span class="text-lg">🚨</span>
                <span class="font-semibold text-white">${incident.src_ip} → ${incident.dst_ip}:${incident.dst_port}</span>
                <span class="severity-${severity}">${severity.toUpperCase()}</span>
            </div>
            <span class="text-gray-500 text-xs">${ts}</span>
        </div>
        <div class="flex items-center gap-4 text-sm text-gray-400">
            <span>Proto: <strong class="text-gray-300">${incident.proto_name || 'TCP'}</strong></span>
            <span>Confianza: <strong class="text-gray-300">${confidence}%</strong></span>
            <span>Bytes: <strong class="text-gray-300">${(incident.total_bytes || 0).toLocaleString()}</strong></span>
        </div>
        ${incident.recommendation ? `<p class="text-xs text-gray-500 mt-2 leading-relaxed">${incident.recommendation}</p>` : ''}
    `;

    container.insertBefore(card, container.firstChild);

    // Limit visible alerts
    while (container.children.length > 50) {
        container.removeChild(container.lastChild);
    }
}

// ═══════════════════════════════════════════════
// REST: SNIFFER CONTROL
// ═══════════════════════════════════════════════

async function startSniffer() {
    const btn = document.getElementById('btn-start');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Iniciando...';

    try {
        const res = await fetch(`${API_BASE}/api/sniffer/start`, { method: 'POST' });
        const data = await res.json();
        if (data.status === 'started' || data.status === 'already_running') {
            btn.innerHTML = '✅ Activo';
        } else {
            btn.innerHTML = '⚠️ ' + (data.message || 'Error');
            setTimeout(() => { btn.innerHTML = '▶ Iniciar Captura'; btn.disabled = false; }, 3000);
        }
    } catch (e) {
        btn.innerHTML = '❌ Error de conexión';
        setTimeout(() => { btn.innerHTML = '▶ Iniciar Captura'; btn.disabled = false; }, 3000);
    }
}

async function stopSniffer() {
    try {
        const res = await fetch(`${API_BASE}/api/sniffer/stop`, { method: 'POST' });
        const data = await res.json();
        const btn = document.getElementById('btn-start');
        btn.innerHTML = '▶ Iniciar Captura';
        btn.disabled = false;
    } catch (e) {
        console.error('Stop sniffer error:', e);
    }
}

// ═══════════════════════════════════════════════
// REST: INCIDENTS (PAGINATED)
// ═══════════════════════════════════════════════

async function loadIncidents(page = 1) {
    if (page < 1) return;

    currentPage = page;
    const tbody = document.getElementById('incidents-tbody');
    tbody.innerHTML = '<tr><td colspan="8" class="text-center text-gray-500 py-8"><span class="spinner"></span> Cargando...</td></tr>';

    try {
        const res = await fetch(`${API_BASE}/api/incidents?page=${page}&size=20`);
        const data = await res.json();

        totalPages = data.total_pages || 1;
        document.getElementById('page-info').textContent = `Página ${data.page} de ${totalPages} (${data.total} incidentes)`;
        document.getElementById('btn-prev').disabled = page <= 1;
        document.getElementById('btn-next').disabled = page >= totalPages;

        if (!data.incidents || data.incidents.length === 0) {
            tbody.innerHTML = '<tr><td colspan="8" class="text-center text-gray-500 py-8">Sin incidentes registrados.</td></tr>';
            return;
        }

        tbody.innerHTML = data.incidents.map(inc => {
            const severity = inc.severity || 'low';
            const ts = inc.timestamp ? new Date(inc.timestamp).toLocaleString() : '--';
            const confidence = inc.confidence ? (inc.confidence * 100).toFixed(1) + '%' : 'N/A';

            return `
                <tr class="cursor-pointer" onclick="showIncidentDetail(${inc.id})">
                    <td class="py-3 px-4 text-gray-300">#${inc.id}</td>
                    <td class="py-3 px-4 text-gray-400 text-xs">${ts}</td>
                    <td class="py-3 px-4 text-white font-medium">${inc.src_ip}</td>
                    <td class="py-3 px-4 text-gray-300">${inc.dst_ip}</td>
                    <td class="py-3 px-4 text-gray-300">${inc.dst_port}</td>
                    <td class="py-3 px-4 text-gray-400">${inc.proto_name || 'TCP'}</td>
                    <td class="py-3 px-4 text-gray-300">${confidence}</td>
                    <td class="py-3 px-4"><span class="severity-${severity}">${severity.toUpperCase()}</span></td>
                </tr>
            `;
        }).join('');

    } catch (e) {
        tbody.innerHTML = '<tr><td colspan="8" class="text-center text-red-400 py-8">Error cargando incidentes</td></tr>';
    }
}

async function showIncidentDetail(id) {
    try {
        const res = await fetch(`${API_BASE}/api/incidents/${id}`);
        if (!res.ok) {
            alert(`Incidente #${id} no encontrado (HTTP ${res.status})`);
            return;
        }
        const inc = await res.json();
        const details = [
            `ID: #${inc.id}`,
            `Timestamp: ${inc.timestamp}`,
            `Origen: ${inc.src_ip}:${inc.src_port}`,
            `Destino: ${inc.dst_ip}:${inc.dst_port}`,
            `Protocolo: ${inc.proto_name}`,
            `Duración: ${inc.duration}s`,
            `Bytes: ${inc.orig_bytes} → ${inc.resp_bytes}`,
            `Paquetes: ${inc.orig_pkts} → ${inc.resp_pkts}`,
            `Confianza: ${(inc.confidence * 100).toFixed(1)}%`,
            `Severidad: ${(inc.severity || 'N/A').toUpperCase()}`,
            `\nRecomendación:\n${inc.recommendation || 'N/A'}`,
        ].join('\n');
        alert(details);
    } catch (e) {
        console.error('Error loading incident:', e);
    }
}

// ═══════════════════════════════════════════════
// REST: PORT SCAN
// ═══════════════════════════════════════════════

async function runScan() {
    const target = document.getElementById('scan-target').value.trim();
    if (!target) {
        alert('Ingresa una IP o subred objetivo.');
        return;
    }

    const scanType = document.getElementById('scan-type').value;
    const btn = document.getElementById('btn-scan');
    const results = document.getElementById('scan-results');

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Escaneando...';
    results.innerHTML = '<div class="text-center py-8"><span class="spinner"></span><p class="text-gray-400 mt-3">Escaneando, esto puede tomar unos minutos...</p></div>';

    try {
        const res = await fetch(`${API_BASE}/api/scan`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ target, scan_type: scanType }),
        });
        const data = await res.json();

        if (res.status === 503) {
            results.innerHTML = `<div class="alert-card alert-high"><p class="text-yellow-400 font-semibold">⚠️ Nmap no disponible</p><p class="text-gray-400 text-sm mt-1">${data.detail || 'Instala nmap en el sistema.'}</p></div>`;
            return;
        }

        if (data.error) {
            results.innerHTML = `<div class="alert-card alert-medium"><p class="text-yellow-400">${data.error}</p></div>`;
            return;
        }

        if (!data.hosts || data.hosts.length === 0) {
            results.innerHTML = '<div class="text-center text-gray-500 py-8">No se encontraron hosts activos.</div>';
            return;
        }

        results.innerHTML = data.hosts.map(host => {
            const portsHtml = host.open_ports && host.open_ports.length > 0
                ? host.open_ports.map(p => `
                    <div class="flex items-center justify-between py-1.5 border-b border-gray-700/30">
                        <div class="flex items-center gap-2">
                            <span class="risk-dot risk-${p.risk}"></span>
                            <span class="text-white font-medium">${p.port}/${p.protocol}</span>
                            <span class="text-gray-400">${p.service}</span>
                        </div>
                        <div class="flex items-center gap-3 text-xs">
                            <span class="text-gray-500">${p.version || ''} ${p.product || ''}</span>
                            <span class="severity-${p.risk}">${p.risk}</span>
                        </div>
                    </div>
                `).join('')
                : '<p class="text-gray-500 text-sm">No se encontraron puertos IoT abiertos.</p>';

            const summary = host.risk_summary || {};
            return `
                <div class="scan-host-card">
                    <div class="flex items-center justify-between mb-3">
                        <div>
                            <span class="text-white font-semibold text-lg">${host.ip}</span>
                            ${host.hostname ? `<span class="text-gray-500 ml-2">(${host.hostname})</span>` : ''}
                        </div>
                        <div class="flex gap-2 text-xs">
                            ${summary.critical ? `<span class="severity-critical">${summary.critical} críticos</span>` : ''}
                            ${summary.high ? `<span class="severity-high">${summary.high} altos</span>` : ''}
                            ${summary.medium ? `<span class="severity-medium">${summary.medium} medios</span>` : ''}
                        </div>
                    </div>
                    <div class="space-y-0">${portsHtml}</div>
                </div>
            `;
        }).join('');

    } catch (e) {
        results.innerHTML = `<div class="alert-card alert-high"><p class="text-red-400">Error de conexión con el servidor</p></div>`;
    } finally {
        btn.disabled = false;
        btn.innerHTML = '🔍 Escanear';
    }
}

// ═══════════════════════════════════════════════
// INITIALIZATION
// ═══════════════════════════════════════════════

document.addEventListener('DOMContentLoaded', () => {
    connectTelemetry();
    connectAlerts();
    // Poll status initially via REST
    fetch(`${API_BASE}/api/status`)
        .then(r => r.json())
        .then(data => {
            updateKPIs(data);
            updateStatusBadge(true);
        })
        .catch(() => updateStatusBadge(false));
});
