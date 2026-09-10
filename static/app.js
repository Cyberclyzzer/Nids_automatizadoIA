/**
 * app.js — Lógica del frontend del NIDS Dashboard.
 *
 * Gestiona conexiones WebSocket (alertas + telemetría), controles del sniffer,
 * escaneo de puertos, y actualización dinámica del DOM.
 *
 * Módulo expuesto globalmente como `NIDS`.
 */

const NIDS = (() => {
    'use strict';

    // ═══════════════════════════════════════════════════════════
    //  CONFIGURACIÓN
    // ═══════════════════════════════════════════════════════════

    const CONFIG = {
        API_BASE: `${window.location.protocol}//${window.location.host}`,
        WS_BASE: `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}`,
        RECONNECT_BASE_MS: 1000,
        RECONNECT_MAX_MS: 30000,
        MAX_ALERTS_DISPLAYED: 200,
        STATS_POLL_MS: 5000,
        PING_INTERVAL_MS: 15000,
    };

    // ═══════════════════════════════════════════════════════════
    //  ESTADO INTERNO
    // ═══════════════════════════════════════════════════════════

    let wsAlerts = null;
    let wsTelemetry = null;
    let alertReconnectDelay = CONFIG.RECONNECT_BASE_MS;
    let telemetryReconnectDelay = CONFIG.RECONNECT_BASE_MS;
    let alertPingInterval = null;
    let telemetryPingInterval = null;
    let statsInterval = null;
    let alertCount = 0;

    // ═══════════════════════════════════════════════════════════
    //  UTILIDADES DOM
    // ═══════════════════════════════════════════════════════════

    /** @param {string} id */
    const $ = (id) => document.getElementById(id);

    /**
     * Muestra un toast de notificación.
     * @param {string} message
     * @param {'success'|'error'|'info'|'warning'} type
     */
    function showToast(message, type = 'info') {
        const container = $('toast-container');
        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        toast.textContent = message;
        container.appendChild(toast);

        setTimeout(() => {
            toast.style.animation = 'toastOut 0.3s ease forwards';
            setTimeout(() => toast.remove(), 300);
        }, 4000);
    }

    /**
     * Formatea un timestamp ISO a hora local legible.
     * @param {string} iso
     * @returns {string}
     */
    function formatTime(iso) {
        try {
            const d = new Date(iso);
            return d.toLocaleTimeString('es-ES', {
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit',
            });
        } catch {
            return iso;
        }
    }

    /**
     * Formatea un número con separadores de miles.
     * @param {number} n
     * @returns {string}
     */
    function formatNumber(n) {
        return (n || 0).toLocaleString('es-ES');
    }

    /**
     * Mapea protocolo numérico a nombre.
     * @param {number} proto
     * @returns {string}
     */
    function protoName(proto) {
        const map = { 6: 'TCP', 17: 'UDP', 1: 'ICMP' };
        return map[proto] || `Proto ${proto}`;
    }

    /**
     * Devuelve las clases CSS para un nivel de severidad.
     * @param {string} severity
     * @returns {string}
     */
    function severityColor(severity) {
        const map = {
            critical: 'text-red-400',
            high: 'text-orange-400',
            medium: 'text-yellow-400',
            low: 'text-blue-400',
        };
        return map[severity] || 'text-gray-400';
    }

    /**
     * Devuelve un badge de severidad en HTML.
     * @param {string} severity
     * @returns {string}
     */
    function severityBadge(severity) {
        const colors = {
            critical: 'bg-red-500/20 text-red-400 border-red-500/30',
            high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
            medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
            low: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
        };
        const cls = colors[severity] || colors.low;
        return `<span class="inline-flex px-2 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider border ${cls}">${severity}</span>`;
    }

    // ═══════════════════════════════════════════════════════════
    //  INDICADORES DE ESTADO
    // ═══════════════════════════════════════════════════════════

    function updateStatusDot(dotId, labelId, active, activeText, inactiveText) {
        const dot = $(dotId);
        const label = $(labelId);
        if (dot) {
            dot.className = `w-2 h-2 rounded-full transition-colors duration-300 ${active ? 'bg-emerald-400 animate-pulse-slow' : 'bg-nids-muted'}`;
        }
        if (label) {
            label.textContent = active ? activeText : inactiveText;
            label.className = `text-xs font-medium transition-colors duration-300 ${active ? 'text-emerald-400' : 'text-nids-muted'}`;
        }
    }

    // ═══════════════════════════════════════════════════════════
    //  WEBSOCKET — ALERTAS
    // ═══════════════════════════════════════════════════════════

    function connectAlerts() {
        if (wsAlerts && wsAlerts.readyState <= 1) return;

        const url = `${CONFIG.WS_BASE}/ws/alerts`;
        console.log('[NIDS] Conectando WebSocket de alertas:', url);
        wsAlerts = new WebSocket(url);

        wsAlerts.onopen = () => {
            console.log('[NIDS] ✓ WebSocket de alertas conectado');
            alertReconnectDelay = CONFIG.RECONNECT_BASE_MS;
            updateStatusDot('ws-dot', 'ws-label', true, 'WS Conectado', 'WebSocket');
            showToast('Conectado al stream de alertas', 'success');

            // Ping keepalive
            if (alertPingInterval) clearInterval(alertPingInterval);
            alertPingInterval = setInterval(() => {
                if (wsAlerts && wsAlerts.readyState === WebSocket.OPEN) {
                    wsAlerts.send('ping');
                }
            }, CONFIG.PING_INTERVAL_MS);
        };

        wsAlerts.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);
                if (data.type === 'alert') {
                    renderAlert(data);
                } else if (data.type === 'connection') {
                    console.log('[NIDS] Mensaje del servidor:', data.message);
                }
            } catch (e) {
                console.warn('[NIDS] Error parseando mensaje WS:', e);
            }
        };

        wsAlerts.onclose = () => {
            console.log('[NIDS] WebSocket de alertas cerrado. Reconectando en', alertReconnectDelay, 'ms');
            updateStatusDot('ws-dot', 'ws-label', false, 'WS Conectado', 'WS Desconectado');
            if (alertPingInterval) clearInterval(alertPingInterval);
            setTimeout(connectAlerts, alertReconnectDelay);
            alertReconnectDelay = Math.min(alertReconnectDelay * 2, CONFIG.RECONNECT_MAX_MS);
        };

        wsAlerts.onerror = (err) => {
            console.error('[NIDS] Error en WebSocket de alertas:', err);
        };
    }

    // ═══════════════════════════════════════════════════════════
    //  WEBSOCKET — TELEMETRÍA
    // ═══════════════════════════════════════════════════════════

    function connectTelemetry() {
        if (wsTelemetry && wsTelemetry.readyState <= 1) return;

        const url = `${CONFIG.WS_BASE}/ws/telemetry`;
        console.log('[NIDS] Conectando WebSocket de telemetría:', url);
        wsTelemetry = new WebSocket(url);

        wsTelemetry.onopen = () => {
            console.log('[NIDS] ✓ WebSocket de telemetría conectado');
            telemetryReconnectDelay = CONFIG.RECONNECT_BASE_MS;

            if (telemetryPingInterval) clearInterval(telemetryPingInterval);
            telemetryPingInterval = setInterval(() => {
                if (wsTelemetry && wsTelemetry.readyState === WebSocket.OPEN) {
                    wsTelemetry.send('ping');
                }
            }, CONFIG.PING_INTERVAL_MS);
        };

        wsTelemetry.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);
                if (data.type === 'telemetry') {
                    updateTelemetry(data);
                }
            } catch (e) {
                console.warn('[NIDS] Error parseando telemetría:', e);
            }
        };

        wsTelemetry.onclose = () => {
            console.log('[NIDS] WebSocket de telemetría cerrado. Reconectando...');
            if (telemetryPingInterval) clearInterval(telemetryPingInterval);
            setTimeout(connectTelemetry, telemetryReconnectDelay);
            telemetryReconnectDelay = Math.min(telemetryReconnectDelay * 2, CONFIG.RECONNECT_MAX_MS);
        };

        wsTelemetry.onerror = () => {};
    }

    // ═══════════════════════════════════════════════════════════
    //  RENDERIZADO DE ALERTAS
    // ═══════════════════════════════════════════════════════════

    /**
     * Renderiza una alerta en el feed.
     * @param {Object} alert
     */
    function renderAlert(alert) {
        const feed = $('alert-feed');
        const emptyState = $('alert-empty-state');
        if (emptyState) emptyState.remove();

        alertCount++;

        const card = document.createElement('div');
        card.className = `alert-card severity-${alert.severity} new-alert`;
        card.innerHTML = `
            <div class="flex items-start justify-between gap-3 mb-2">
                <div class="flex items-center gap-2 flex-wrap">
                    ${severityBadge(alert.severity)}
                    <span class="text-[10px] text-nids-muted font-mono">${formatTime(alert.timestamp)}</span>
                    <span class="text-[10px] text-nids-muted">ID: ${alert.id}</span>
                </div>
                <span class="text-xs font-bold ${severityColor(alert.severity)} tabular-nums whitespace-nowrap">
                    ${(alert.confidence * 100).toFixed(1)}%
                </span>
            </div>
            <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 mb-2 text-xs">
                <div>
                    <span class="text-nids-muted">Origen:</span>
                    <span class="font-mono font-semibold text-nids-text-bright ml-1">${alert.src_ip}</span>
                    <span class="text-nids-muted">:${alert.src_port}</span>
                </div>
                <div>
                    <span class="text-nids-muted">Destino:</span>
                    <span class="font-mono font-semibold text-nids-text-bright ml-1">${alert.dst_ip}</span>
                    <span class="text-nids-muted">:${alert.dst_port}</span>
                </div>
                <div>
                    <span class="text-nids-muted">Proto:</span>
                    <span class="font-medium ml-1">${protoName(alert.protocol)}</span>
                </div>
                <div>
                    <span class="text-nids-muted">Duración:</span>
                    <span class="font-medium ml-1">${alert.flow_duration}s</span>
                </div>
            </div>
            <p class="text-xs text-nids-text leading-relaxed">${alert.action}</p>
        `;

        // Insertar al inicio
        feed.prepend(card);

        // Limitar el número de alertas mostradas
        while (feed.children.length > CONFIG.MAX_ALERTS_DISPLAYED) {
            feed.lastChild.remove();
        }

        // Actualizar contador
        $('stat-alerts-value').textContent = formatNumber(alertCount);

        // Remover clase de animación después de completar
        setTimeout(() => card.classList.remove('new-alert'), 800);
    }

    // ═══════════════════════════════════════════════════════════
    //  ACTUALIZACIÓN DE TELEMETRÍA
    // ═══════════════════════════════════════════════════════════

    /**
     * Actualiza los paneles del dashboard con datos de telemetría.
     * @param {Object} data
     */
    function updateTelemetry(data) {
        // Stats
        const sniffer = data.sniffer || {};
        $('stat-packets-value').textContent = formatNumber(sniffer.total_packets || 0);
        $('stat-flows-value').textContent = formatNumber(data.total_flows_analyzed || 0);
        $('stat-alerts-value').textContent = formatNumber(data.total_alerts || 0);
        $('stat-active-value').textContent = formatNumber(sniffer.active_flows || 0);
        alertCount = data.total_alerts || alertCount;

        // Sniffer status
        const snifferActive = sniffer.is_running || false;
        updateStatusDot('sniffer-dot', 'sniffer-label', snifferActive, 'Sniffer Activo', 'Sniffer Inactivo');
        $('btn-start-sniffer').disabled = snifferActive;
        $('btn-stop-sniffer').disabled = !snifferActive;

        // Severity bars
        const sevs = data.alerts_by_severity || {};
        const total = Object.values(sevs).reduce((a, b) => a + b, 0) || 1;
        for (const level of ['critical', 'high', 'medium', 'low']) {
            const count = sevs[level] || 0;
            const pct = Math.min((count / total) * 100, 100);
            const countEl = $(`sev-${level}-count`);
            const barEl = $(`sev-${level}-bar`);
            if (countEl) countEl.textContent = formatNumber(count);
            if (barEl) barEl.style.width = `${pct}%`;
        }
    }

    // ═══════════════════════════════════════════════════════════
    //  API REST
    // ═══════════════════════════════════════════════════════════

    /**
     * Realiza una petición a la API.
     * @param {string} endpoint
     * @param {Object} options
     * @returns {Promise<any>}
     */
    async function apiRequest(endpoint, options = {}) {
        try {
            const res = await fetch(`${CONFIG.API_BASE}${endpoint}`, {
                headers: { 'Content-Type': 'application/json' },
                ...options,
            });
            return await res.json();
        } catch (err) {
            console.error(`[NIDS] Error en API ${endpoint}:`, err);
            showToast(`Error de conexión con el servidor`, 'error');
            return null;
        }
    }

    /** Obtiene el estado del sistema y actualiza la UI. */
    async function fetchStatus() {
        const data = await apiRequest('/api/status');
        if (!data) return;

        updateStatusDot('model-dot', 'model-label', data.model_loaded, 'Modelo Cargado', 'Sin Modelo');

        const snifferActive = data.sniffer_active || false;
        updateStatusDot('sniffer-dot', 'sniffer-label', snifferActive, 'Sniffer Activo', 'Sniffer Inactivo');
        $('btn-start-sniffer').disabled = snifferActive;
        $('btn-stop-sniffer').disabled = !snifferActive;
    }

    /** Obtiene estadísticas y actualiza Top IPs. */
    async function fetchStats() {
        const data = await apiRequest('/api/stats');
        if (!data) return;

        // Top IPs
        const topIps = data.top_suspicious_ips || [];
        const listEl = $('top-ips-list');
        if (topIps.length === 0) {
            listEl.innerHTML = '<p class="text-xs text-nids-muted italic">Sin datos aún</p>';
        } else {
            listEl.innerHTML = topIps.map((item, i) => `
                <div class="ip-item">
                    <div class="flex items-center gap-2">
                        <span class="text-[10px] text-nids-muted w-4 text-right">${i + 1}.</span>
                        <span class="font-mono text-xs font-semibold text-nids-text-bright">${item.ip}</span>
                    </div>
                    <span class="text-xs font-bold text-red-400 tabular-nums">${item.alert_count}</span>
                </div>
            `).join('');
        }
    }

    // ═══════════════════════════════════════════════════════════
    //  CONTROLES DEL SNIFFER
    // ═══════════════════════════════════════════════════════════

    /** Inicia el sniffer de red. */
    async function startSniffer() {
        $('btn-start-sniffer').disabled = true;
        showToast('Iniciando captura de paquetes...', 'info');

        const data = await apiRequest('/api/sniffer/start', { method: 'POST' });
        if (data) {
            if (data.status === 'started' || data.status === 'already_running') {
                showToast('Sniffer activo — capturando paquetes', 'success');
                updateStatusDot('sniffer-dot', 'sniffer-label', true, 'Sniffer Activo', 'Sniffer Inactivo');
                $('btn-stop-sniffer').disabled = false;
            } else {
                showToast(data.message || 'Error iniciando sniffer', 'error');
                $('btn-start-sniffer').disabled = false;
            }
        } else {
            $('btn-start-sniffer').disabled = false;
        }
    }

    /** Detiene el sniffer de red. */
    async function stopSniffer() {
        $('btn-stop-sniffer').disabled = true;
        showToast('Deteniendo captura...', 'info');

        const data = await apiRequest('/api/sniffer/stop', { method: 'POST' });
        if (data) {
            showToast(data.message || 'Sniffer detenido', 'success');
            updateStatusDot('sniffer-dot', 'sniffer-label', false, 'Sniffer Activo', 'Sniffer Inactivo');
            $('btn-start-sniffer').disabled = false;
        } else {
            $('btn-stop-sniffer').disabled = false;
        }
    }

    // ═══════════════════════════════════════════════════════════
    //  ESCANEO DE PUERTOS
    // ═══════════════════════════════════════════════════════════

    /** Lanza un escaneo de puertos. */
    async function scanPorts() {
        const input = $('scan-target-input');
        const target = input.value.trim();

        if (!target) {
            showToast('Ingresa una IP para escanear', 'warning');
            input.focus();
            return;
        }

        const resultsEl = $('scan-results');
        resultsEl.innerHTML = '<div class="flex items-center gap-2"><div class="spinner"></div><span class="text-xs text-nids-muted">Escaneando...</span></div>';

        showToast(`Escaneando puertos de ${target}...`, 'info');

        const data = await apiRequest('/api/scan', {
            method: 'POST',
            body: JSON.stringify({
                target: target,
                detect_vulnerabilities: true,
            }),
        });

        if (!data || data.status === 'error' || data.status === 'unavailable') {
            resultsEl.innerHTML = `<p class="text-xs text-red-400">${data?.message || 'Error en el escaneo'}</p>`;
            showToast(data?.message || 'Error en el escaneo', 'error');
            return;
        }

        renderScanResults(data.result);
        showToast(`Escaneo de ${target} completado`, 'success');
    }

    /**
     * Renderiza los resultados del escaneo de puertos.
     * @param {Object} result
     */
    function renderScanResults(result) {
        const el = $('scan-results');
        if (!result) {
            el.innerHTML = '<p class="text-xs text-nids-muted italic">Sin resultados</p>';
            return;
        }

        let html = `
            <div class="flex items-center justify-between mb-3">
                <span class="font-mono text-xs font-semibold text-nids-text-bright">${result.ip}</span>
                <span class="text-[10px] px-2 py-0.5 rounded-full font-semibold uppercase
                    ${result.status === 'up' ? 'bg-emerald-500/15 text-emerald-400' : 'bg-red-500/15 text-red-400'}">
                    ${result.status}
                </span>
            </div>
        `;

        // Puertos abiertos
        if (result.open_ports && result.open_ports.length > 0) {
            html += '<div class="space-y-1 mb-3">';
            for (const port of result.open_ports) {
                html += `
                    <div class="port-row">
                        <div class="flex items-center gap-2">
                            <span class="font-mono text-xs font-bold text-nids-text-bright w-12 text-right">${port.port}</span>
                            <span class="text-xs text-nids-muted">${port.service || 'unknown'}</span>
                            ${port.version ? `<span class="text-[10px] text-nids-muted/60">${port.version}</span>` : ''}
                        </div>
                        <span class="port-badge ${port.state}">${port.state}</span>
                    </div>
                `;
            }
            html += '</div>';
        } else {
            html += '<p class="text-xs text-nids-muted italic mb-3">Sin puertos abiertos detectados</p>';
        }

        // Vulnerabilidades
        if (result.vulnerabilities && result.vulnerabilities.length > 0) {
            html += `<p class="text-[10px] font-semibold text-red-400 uppercase tracking-wider mb-2">⚠ Vulnerabilidades (${result.vulnerabilities.length})</p>`;
            html += '<div class="space-y-2">';
            for (const vuln of result.vulnerabilities) {
                html += `
                    <div class="vuln-card risk-${vuln.risk_level}">
                        <div class="flex items-center justify-between mb-1">
                            <span class="font-semibold text-nids-text-bright">Puerto ${vuln.port} — ${vuln.service}</span>
                            <span class="text-[10px] font-bold uppercase ${severityColor(vuln.risk_level)}">${vuln.risk_level}</span>
                        </div>
                        <p class="text-nids-muted leading-relaxed">${vuln.recommendation}</p>
                    </div>
                `;
            }
            html += '</div>';
        }

        el.innerHTML = html;
    }

    // ═══════════════════════════════════════════════════════════
    //  UTILIDADES PÚBLICAS
    // ═══════════════════════════════════════════════════════════

    /** Limpia el feed de alertas. */
    function clearAlerts() {
        const feed = $('alert-feed');
        feed.innerHTML = `
            <div id="alert-empty-state" class="flex flex-col items-center justify-center h-64 text-nids-muted">
                <svg class="w-16 h-16 mb-4 opacity-30" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/></svg>
                <p class="text-sm font-medium">Feed limpiado</p>
                <p class="text-xs mt-1">Las nuevas alertas aparecerán aquí</p>
            </div>
        `;
    }

    // ═══════════════════════════════════════════════════════════
    //  INICIALIZACIÓN
    // ═══════════════════════════════════════════════════════════

    function init() {
        console.log('[NIDS] Inicializando dashboard...');

        // Conectar WebSockets
        connectAlerts();
        connectTelemetry();

        // Estado inicial
        fetchStatus();

        // Polling de estadísticas
        statsInterval = setInterval(fetchStats, CONFIG.STATS_POLL_MS);

        console.log('[NIDS] ✓ Dashboard inicializado');
    }

    // Iniciar cuando el DOM esté listo
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    // ═══════════════════════════════════════════════════════════
    //  API PÚBLICA
    // ═══════════════════════════════════════════════════════════

    return {
        startSniffer,
        stopSniffer,
        scanPorts,
        clearAlerts,
    };
})();
