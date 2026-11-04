/**

 * app.js — Frontend JavaScript para el NIDS SOC Dashboard v2.0

 *

 * Features:

 *   - Autenticación JWT (login/logout/verificación de token)

 *   - WebSockets para telemetría y alertas en tiempo real

 *   - SweetAlert2 para todas las notificaciones

 *   - Exportación CSV de incidentes

 *   - Filtros de incidentes (todos/amenazas/normales)

 *   - Botones de información con SweetAlert2

 *   - Dashboard Analytics con gráficos Canvas

 *   - Mapa de red interactivo con Canvas

 *   - Threat Intelligence Feed animado

 */

// âââââââââââââââââââââââââââââââââââââââââââââââ

// CONFIG

// âââââââââââââââââââââââââââââââââââââââââââââââ

const API_BASE = window.location.origin;

const WS_BASE = `ws://${window.location.host}`;

let currentPage = 1;

let totalPages = 1;

let wsTelemetry = null;

let wsAlerts = null;

let alertCount = 0;

let currentUser = null;

// =========================================================================
// PORT_SECURITY_GUIDE: Catálogo de Acciones y Configuración por Puerto IoT
// =========================================================================
const PORT_SECURITY_GUIDE = {
    21: {
        name: 'FTP (File Transfer)',
        risk: 'high',
        summary: 'Transmisión de credenciales y datos en texto plano.',
        action: 'Deshabilitar FTP anónimo y migrar a SFTP (puerto 22) o FTPS con TLS.',
        config: 'En Linux: sudo systemctl stop vsftpd && sudo systemctl disable vsftpd | Bloqueo firewall: netsh advfirewall firewall add rule name="Block_FTP_21" dir=in action=block protocol=TCP localport=21'
    },
    22: {
        name: 'SSH (Secure Shell)',
        risk: 'medium',
        summary: 'Posible ataque de fuerza bruta o escaneo de llaves.',
        action: 'Deshabilitar login de root, activar autenticación por claves y usar Fail2ban.',
        config: 'En /etc/ssh/sshd_config: PermitRootLogin no & PasswordAuthentication no | Restringir por IP en firewall.'
    },
    23: {
        name: 'Telnet (Remote Terminal)',
        risk: 'critical',
        summary: 'Protocolo obsoleto sin cifrado, objetivo primordial de botnets como Mirai.',
        action: 'DESACTIVAR TELNET DE INMEDIATO. Reemplazar obligatoriamente por SSH cifrado.',
        config: 'En Linux: sudo systemctl stop telnet.socket && sudo systemctl disable telnet.socket | En Windows: Disable-WindowsOptionalFeature -Online -FeatureName TelnetClient | Firewall: iptables -A INPUT -p tcp --dport 23 -j DROP'
    },
    25: {
        name: 'SMTP (Mail Transfer)',
        risk: 'high',
        summary: 'Riesgo de Open Relay y emisión de spam/phishing.',
        action: 'Deshabilitar retransmisión abierta, exigir autenticación SASL y habilitar TLS.',
        config: 'En Postfix: smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination | Bloquear puerto 25 a IPs no autorizadas.'
    },
    53: {
        name: 'DNS (Domain Name System)',
        risk: 'low',
        summary: 'Consultas de resolución de nombres o posible amplificación DNS.',
        action: 'Deshabilitar recursión DNS abierta hacia el exterior. Usar DNS sobre HTTPS (DoH).',
        config: 'En BIND (named.conf): allow-recursion { localhost; 192.168.0.0/16; }; | Configurar DNS seguro en router.'
    },
    80: {
        name: 'HTTP (Web no seguro)',
        risk: 'medium',
        summary: 'Tráfico web no cifrado vulnerable a intercepción y robo de cookies/sesión.',
        action: 'Redirigir todo el tráfico a HTTPS (443), configurar certificado SSL/TLS y cabecera HSTS.',
        config: 'En Nginx: return 301 https://$host$request_uri; | En Apache: RewriteEngine On; RewriteRule ^(.*)$ https://%{HTTP_HOST}$1 [R=301,L]'
    },
    110: {
        name: 'POP3 (Correo)',
        risk: 'medium',
        summary: 'Descarga de correos y contraseñas transmitidas en texto claro.',
        action: 'Migrar al puerto seguro POP3S (puerto 995 con SSL/TLS) o IMAPS.',
        config: 'Deshabilitar puerto 110 en servidor de correo. Exigir cifrado SSL/TLS obligatorio para todos los clientes.'
    },
    135: {
        name: 'MSRPC (RPC Endpoint Mapper)',
        risk: 'high',
        summary: 'Servicio RPC de Windows objetivo frecuente de exploits de ejecución remota de código.',
        action: 'Bloquear puerto 135 en el firewall perimetral y perfiles públicos de Windows.',
        config: 'Firewall Windows: netsh advfirewall firewall add rule name="Block_MSRPC_135" dir=in action=block protocol=TCP localport=135'
    },
    139: {
        name: 'NetBIOS (Session Service)',
        risk: 'high',
        summary: 'Protocolo de red heredado susceptible a envenenamiento y divulgación de información.',
        action: 'Deshabilitar NetBIOS sobre TCP/IP en todas las interfaces de red.',
        config: 'Configuración de adaptador de red -> Propiedades IPv4 -> Avanzadas -> WINS -> Seleccionar "Deshabilitar NetBIOS sobre TCP/IP".'
    },
    143: {
        name: 'IMAP (Internet Message Access)',
        risk: 'medium',
        summary: 'Acceso a buzón de correo sin cifrado en tránsito.',
        action: 'Exigir conexión IMAPS sobre TLS (puerto 993). Cerrar puerto 143 no seguro.',
        config: 'En Dovecot: disable_plaintext_auth = yes & ssl = required | Bloquear puerto 143 en firewall perimetral.'
    },
        433: {
        name: 'HTTPS / NNSP Seguro',
        risk: 'low',
        summary: 'Trafico cifrado seguro estandar. No constituye un vector de ataque.',
        action: 'Trafico legitimo. No requiere bloqueo ni accion correctiva.',
        config: 'No bloquear. Mantener operacion estandar de la red.'
    },
    443: {
        name: 'HTTPS (Web Cifrado Seguro)',
        risk: 'low',
        summary: 'Trafico web cifrado seguro estandar. No constituye un vector de ataque.',
        action: 'Trafico legitimo. No requiere bloqueo ni accion correctiva.',
        config: 'Verificar certificado TLS valido y mantener protocolos seguros (TLS 1.2 o TLS 1.3).'
    },
    445: {
        name: 'SMB / CIFS (Compartición de Archivos)',
        risk: 'critical',
        summary: 'Vector de propagación de ransomware y gusanos de red (EternalBlue, WannaCry, NotPetya).',
        action: 'DESHABILITAR SMBv1 inmediatamente. Bloquear puerto 445 en firewall hacia el exterior.',
        config: 'PowerShell Admin: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force | Bloquear en Firewall: netsh advfirewall firewall add rule name="Block_SMB_445" dir=in action=block protocol=TCP localport=445'
    },
    502: {
        name: 'Modbus TCP (SCADA / Industrial IoT)',
        risk: 'critical',
        summary: 'Protocolo de automatización industrial sin autenticación ni cifrado, expone PLCs a manipulación física.',
        action: 'AISLAR DE INMEDIATO EN VLAN INDUSTRIAL. Whitelist estricta de IPs de ingeniería/SCADA.',
        config: 'Regla de Firewall: iptables -A INPUT -p tcp --dport 502 -s <IP_SCADA_AUTORIZADA> -j ACCEPT && iptables -A INPUT -p tcp --dport 502 -j DROP'
    },
    1433: {
        name: 'Microsoft SQL Server',
        risk: 'high',
        summary: 'Base de datos expuesta a inyecciones, escaneos masivos y ataques de fuerza bruta al usuario sa.',
        action: 'No exponer a Internet. Restringir a localhost o subred de servidores de aplicación.',
        config: 'En SQL Server Configuration Manager: Configurar TCP/IP para escuchar solo en 127.0.0.1 | Firewall: permitir solo IP del backend.'
    },
    1883: {
        name: 'MQTT (Broker IoT no cifrado)',
        risk: 'high',
        summary: 'Broker de telemetría IoT sin cifrado. Los sensores transmiten datos y credenciales legibles.',
        action: 'Habilitar autenticación con credenciales fuertes y migrar a MQTT sobre TLS (puerto 8883).',
        config: 'En mosquitto.conf: allow_anonymous false & password_file /etc/mosquitto/passwd | Para TLS: listener 8883 con certfile y keyfile.'
    },
    1900: {
        name: 'UPnP / SSDP (Descubrimiento IoT)',
        risk: 'high',
        summary: 'Permite a dispositivos abrir puertos automáticamente en el router; abusado para ataques DDoS reflejados.',
        action: 'Desactivar Universal Plug and Play (UPnP) en el router y dispositivos IoT.',
        config: 'En el router: Administrador -> Configuración WAN/Red -> Desactivar UPnP | Firewall local: iptables -A INPUT -p udp --dport 1900 -j DROP'
    },
    3306: {
        name: 'MySQL / MariaDB Database',
        risk: 'high',
        summary: 'Base de datos accesible externamente objetivo de extracción de datos y fuerza bruta root.',
        action: 'Configurar bind-address a localhost. Acceso remoto únicamente a través de túnel SSH o VPN.',
        config: 'En /etc/mysql/my.cnf: bind-address = 127.0.0.1 | Comando firewall: iptables -A INPUT -p tcp --dport 3306 ! -s 127.0.0.1 -j DROP'
    },
    3389: {
        name: 'RDP (Remote Desktop Protocol)',
        risk: 'critical',
        summary: 'Escritorio Remoto de Windows expuesto a ataques de fuerza bruta persistente y vulnerabilidades críticas.',
        action: 'NUNCA EXPONER RDP DIRECTAMENTE A INTERNET. Exigir VPN previa y activar Network Level Authentication (NLA).',
        config: 'Habilitar NLA: Propiedades del sistema -> Acceso remoto -> Permitir solo conexiones con autenticación a nivel de red | Bloqueo: netsh advfirewall firewall set rule group="remote desktop" new enable=No'
    },
    5672: {
        name: 'AMQP (RabbitMQ / Message Broker)',
        risk: 'medium',
        summary: 'Intercambio de mensajes de aplicaciones IoT en texto plano.',
        action: 'Activar TLS (puerto 5671), deshabilitar usuario guest remoto y configurar vhosts aislados.',
        config: 'En rabbitmq.conf: loopback_users.guest = true | ssl_listeners.default = 5671 con certificados TLS obligatorios.'
    },
    5683: {
        name: 'CoAP (Constrained Application Protocol)',
        risk: 'medium',
        summary: 'Protocolo IoT sobre UDP vulnerable a suplantación y ataques de amplificación reflejada.',
        action: 'Implementar CoAPS con DTLS en puerto 5684. Filtrar tráfico UDP entrante no autorizado.',
        config: 'Configurar certificados PSK/X.509 en endpoints CoAP y descartar datagramas UDP no autenticados en el gateway.'
    },
    5900: {
        name: 'VNC (Virtual Network Computing)',
        risk: 'critical',
        summary: 'Control remoto gráfico sin cifrado robusto por defecto, foco de escaneos automáticos de contraseña.',
        action: 'Desactivar VNC externo o encapsularlo en un túnel SSH seguro (ssh -L 5901:localhost:5900).',
        config: 'En el servidor VNC: Configurar solo interfaz de loopback (-localhost) | Firewall: Bloquear puerto 5900 TCP.'
    },
    6379: {
        name: 'Redis In-Memory Data Store',
        risk: 'high',
        summary: 'Instancias Redis sin contraseña son tomadas en minutos para minería de criptomonedas o ransomware.',
        action: 'Activar autenticación requirepass, activar protected-mode y enlazar únicamente a localhost.',
        config: 'En redis.conf: bind 127.0.0.1 ::1 & protected-mode yes & requirepass "ContraseñaComplejaMuySegura123!"'
    },
    8080: {
        name: 'HTTP-Alt / Proxies / Consolas Web',
        risk: 'medium',
        summary: 'Suele hospedar paneles de control administrativos sin HTTPS o proxies de desarrollo.',
        action: 'Proteger con autenticación multifactor, cifrar con HTTPS y verificar que no exponga servicios internos.',
        config: 'Configurar proxy reverso Nginx con SSL hacia el puerto 8080 o cerrar el puerto al tráfico de red externa.'
    },
    8883: {
        name: 'MQTT Seguro (TLS)',
        risk: 'low',
        summary: 'Comunicación IoT cifrada con TLS. Operación adecuada.',
        action: 'Monitorear fechas de expiración de certificados y auditar dispositivos conectados.',
        config: 'Verificar compatibilidad con TLS 1.3 y rotar claves privadas anualmente.'
    },
    9200: {
        name: 'Elasticsearch Cluster',
        risk: 'high',
        summary: 'Cluster de búsqueda expuesto a borrado de índices y robo de datos.',
        action: 'Habilitar seguridad X-Pack, configurar autenticación con usuario/contraseña y enlazar a red privada.',
        config: 'En elasticsearch.yml: xpack.security.enabled: true & network.host: 127.0.0.1'
    }
};

/**
 * Función auxiliar para obtener la guía de un puerto (o una genérica bien documentada)
 */
function getPortSecurityGuide(port) {
    if (PORT_SECURITY_GUIDE[port]) {
        return PORT_SECURITY_GUIDE[port];
    }
    return {
        name: `Puerto ${port}`,
        risk: 'medium',
        summary: `Servicio en puerto TCP/UDP ${port}.`,
        action: `Revisar qué proceso escucha en el puerto ${port}. Si no es indispensable para el sistema, deshabilitarlo o bloquearlo en el firewall.`,
        config: `Comando para investigar: netstat -ano | findstr :${port} (Windows) o sudo ss -tulpn | grep :${port} (Linux)`
    };
}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// AUTH — Check on load

// âââââââââââââââââââââââââââââââââââââââââââââââ

document.addEventListener('DOMContentLoaded', () => {

    checkAuth();

});

function checkAuth() {

    const token = localStorage.getItem('nids_token');

    const userStr = localStorage.getItem('nids_user');

    if (!token || !userStr) {

        window.location.href = '/login';

        return;

    }

    try {

        currentUser = JSON.parse(userStr);

    } catch (e) {

        window.location.href = '/login';

        return;

    }

    // Verificar token con backend

    fetch(`${API_BASE}/api/auth/me`, {

        headers: { 'Authorization': `Bearer ${token}` },

    })

    .then(res => {

        if (!res.ok) {

            localStorage.removeItem('nids_token');

            localStorage.removeItem('nids_user');

            window.location.href = '/login';

            return;

        }

        return res.json();

    })

    .then(user => {

        if (user) {

            currentUser = user;

            localStorage.setItem('nids_user', JSON.stringify(user));

            initDashboard();

        }

    })

    .catch(() => {

        // Server unreachable, allow with cached user data

        initDashboard();

    });

}

function initDashboard() {

    updateUserUI();

    connectTelemetry();

    connectAlerts();

    // Poll status initially

    fetch(`${API_BASE}/api/status`)

        .then(r => r.json())

        .then(data => {

            updateKPIs(data);

            updateStatusBadge(true);

        })

        .catch(() => updateStatusBadge(false));

}

function updateUserUI() {

    if (!currentUser) return;

    const initial = (currentUser.username || 'A')[0].toUpperCase();

    const name = currentUser.full_name || currentUser.username || 'Analista';

    const avatarEl = document.getElementById('user-avatar');

    const nameEl = document.getElementById('user-name');

    const dropdownUsername = document.getElementById('dropdown-username');

    const dropdownRole = document.getElementById('dropdown-role');

    if (avatarEl) avatarEl.textContent = initial;

    if (nameEl) nameEl.textContent = name;

    if (dropdownUsername) dropdownUsername.textContent = currentUser.username;

    if (dropdownRole) dropdownRole.textContent = currentUser.role === 'admin' ? 'Administrador' : 'Analista';

}

function toggleUserDropdown() {

    const dropdown = document.getElementById('user-dropdown');

    dropdown.classList.toggle('hidden');

    // Close on click outside

    const handler = (e) => {

        if (!e.target.closest('.user-menu')) {

            dropdown.classList.add('hidden');

            document.removeEventListener('click', handler);

        }

    };

    setTimeout(() => document.addEventListener('click', handler), 10);

}

function logout() {

    Swal.fire({

        title: '¿Cerrar sesión?',

        text: 'Se desconectará del sistema NIDS',

        icon: 'question',

        background: '#0F172A',

        color: '#E2E8F0',

        showCancelButton: true,

        confirmButtonColor: '#EF4444',

        cancelButtonColor: '#334155',

        confirmButtonText: 'Sí, salir',

        cancelButtonText: 'Cancelar',

    }).then((result) => {

        if (result.isConfirmed) {

            localStorage.removeItem('nids_token');

            localStorage.removeItem('nids_user');

            window.location.href = '/login';

        }

    });

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// TAB NAVIGATION

// âââââââââââââââââââââââââââââââââââââââââââââââ

function switchTab(tab) {

    const panels = ['monitor', 'incidents', 'audit', 'analytics', 'network'];

    panels.forEach(p => {

        const panel = document.getElementById(`panel-${p}`);

        const tabBtn = document.getElementById(`tab-${p}`);

        if (panel) panel.classList.add('hidden');

        if (tabBtn) tabBtn.classList.remove('tab-active');

    });

    const activePanel = document.getElementById(`panel-${tab}`);

    const activeTab = document.getElementById(`tab-${tab}`);

    if (activePanel) activePanel.classList.remove('hidden');

    if (activeTab) activeTab.classList.add('tab-active');

    if (tab === 'incidents') loadIncidents(1);

    if (tab === 'analytics') loadAnalytics();

    if (tab === 'network') initNetworkMap();

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// WEBSOCKET: TELEMETRY

// âââââââââââââââââââââââââââââââââââââââââââââââ

function connectTelemetry() {

    if (wsTelemetry && wsTelemetry.readyState === WebSocket.OPEN) return;

    wsTelemetry = new WebSocket(`${WS_BASE}/ws/telemetry`);

    wsTelemetry.onopen = () => {

        console.log('Telemetry WS connected');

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

        console.log('Telemetry WS disconnected, reconnecting in 3s...');

        updateStatusBadge(false);

        setTimeout(connectTelemetry, 3000);

    };

    wsTelemetry.onerror = () => {

        wsTelemetry.close();

    };

}

function updateKPIs(data) {
    animateCounter('kpi-flows', data.total_flows || 0);
    animateCounter('kpi-packets', data.total_packets || 0);

    const threats = data.total_threats || 0;
    const flows = data.total_flows || 0;

    const threatsEl = document.getElementById('kpi-threats');
    animateCounter('kpi-threats', threats);
    if (threatsEl) {
        threatsEl.className = threats > 0 ? 'kpi-value text-red' : 'kpi-value text-green';
    }

    // Calcular y actualizar Tasa de Amenazas
    const rateEl = document.getElementById('kpi-threat-rate');
    if (rateEl) {
        const rate = flows > 0 ? ((threats / flows) * 100).toFixed(1) : '0.0';
        rateEl.textContent = rate + '%';
        const numRate = parseFloat(rate);
        if (numRate > 20) {
            rateEl.className = 'kpi-value text-red';
        } else if (numRate > 5) {
            rateEl.className = 'kpi-value text-orange';
        } else {
            rateEl.className = 'kpi-value text-green';
        }
    }

    const snifferEl = document.getElementById('kpi-sniffer');
    if (snifferEl) {
        if (data.sniffer_active) {
            snifferEl.innerHTML = '<span class="text-green">Activo</span>';
        } else {
            snifferEl.innerHTML = '<span class="text-muted">Inactivo</span>';
        }
    }
}

function animateCounter(elementId, targetValue) {

    const el = document.getElementById(elementId);

    if (!el || el.dataset.target == targetValue) return;

    el.dataset.target = targetValue;

    const currentVal = parseInt(el.textContent.replace(/,/g, '')) || 0;

    const diff = targetValue - currentVal;

    if (diff === 0) return;

    const steps = 20;

    const increment = diff / steps;

    let step = 0;

    const animate = () => {

        step++;

        const val = step >= steps ? targetValue : Math.round(currentVal + increment * step);

        el.textContent = val.toLocaleString();

        if (step < steps) requestAnimationFrame(animate);

    };

    requestAnimationFrame(animate);

}

function updateStatusBadge(connected) {

    const badge = document.getElementById('status-badge');

    const dot = document.getElementById('status-dot');

    const text = document.getElementById('status-text');

    if (connected) {

        badge.className = 'badge-online';

        dot.className = 'status-dot dot-online';

        text.textContent = 'EN LINEA';

    } else {

        badge.className = 'badge-offline';

        dot.className = 'status-dot dot-offline';

        text.textContent = 'DESCONECTADO';

    }

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// WEBSOCKET: ALERTS

// âââââââââââââââââââââââââââââââââââââââââââââââ

function connectAlerts() {

    if (wsAlerts && wsAlerts.readyState === WebSocket.OPEN) return;

    wsAlerts = new WebSocket(`${WS_BASE}/ws/alerts`);

    wsAlerts.onopen = () => console.log('Alerts WS connected');

    wsAlerts.onmessage = (event) => {

        try {

            const data = JSON.parse(event.data);

            if (data.type === 'alert' && data.incident) {

                addAlertCard(data.incident);

                addToThreatFeed(data.incident);

                                // Toast notification — Solo alertas de ALTA PRIORIDAD (high y critical)
                // Se ignoran low y medium. Puertos 443 y 433 son trafico web seguro (no son vector de ataque).
                const severity = (data.incident.severity || 'low').toLowerCase();
                const port = parseInt(data.incident.dst_port, 10);

                if (port === 443 || port === 433) {
                    return;
                }

                if (severity === 'high' || severity === 'critical') {
                    const guide = getPortSecurityGuide(port);
                    const isCritical = severity === 'critical';
                    const iconColor = isCritical ? '#EF4444' : '#F97316';
                    const sevLabel = isCritical ? 'CRITICA' : 'ALTA';
                    const shortAction = guide.action.length > 70 ? guide.action.substring(0, 67) + '...' : guide.action;

                    const toast = Swal.mixin({
                        toast: true,
                        position: 'top-end',
                        showConfirmButton: false,
                        showCloseButton: true,
                        timer: 7000,
                        timerProgressBar: true,
                        background: '#0B1120',
                        color: '#F1F5F9',
                        customClass: {
                            popup: 'swal2-toast-priority-high'
                        },
                        didOpen: (toastEl) => {
                            toastEl.style.cursor = 'pointer';
                            toastEl.onclick = (e) => {
                                if (e.target.closest('.swal2-close')) return;
                                showIncidentDetail(data.incident.id || 0, data.incident);
                            };
                        }
                    });

                    toast.fire({
                        icon: isCritical ? 'error' : 'warning',
                        iconColor: iconColor,
                        title: `<span style="font-size:0.88rem;font-weight:700;color:${iconColor};letter-spacing:0.5px;">AMENAZA ${sevLabel}: PUERTO ${port}</span>`,
                        html: `
                            <div style="font-size:0.8rem;text-align:left;line-height:1.5;color:#CBD5E1;margin-top:2px;">
                                <div><b>${data.incident.src_ip}</b> -> <b>${data.incident.dst_ip}:${port}</b> (${guide.name})</div>
                                <div style="color:#94A3B8;margin-top:3px;font-size:0.77rem;">Accion: ${shortAction}</div>
                                <div style="color:#38BDF8;font-size:0.75rem;margin-top:5px;font-weight:600;text-decoration:underline;">Click aqui para ver diagnostico y solucion completa</div>
                            </div>
                        `
                    });
                }

            }

        } catch (e) {

            console.error('Alert parse error:', e);

        }

    };

    wsAlerts.onclose = () => {

        console.log('Alerts WS disconnected, reconnecting in 3s...');

        setTimeout(connectAlerts, 3000);

    };

    wsAlerts.onerror = () => wsAlerts.close();

}

function addAlertCard(incident) {

    const container = document.getElementById('alerts-container');

    if (alertCount === 0) container.innerHTML = '';

    alertCount++;

    const severity = incident.severity || 'low';

    const ts = incident.timestamp ? new Date(incident.timestamp).toLocaleTimeString() : '--:--:--';

    const confidence = incident.confidence ? (incident.confidence * 100).toFixed(1) : '0.0';

    const card = document.createElement('div');

    card.className = `alert-card alert-${severity}`;

    card.onclick = () => showIncidentDetail(incident.id || 0, incident);

    card.style.cursor = 'pointer';

    card.innerHTML = `

        <div class="alert-top">

            <div class="alert-flow">

                <span class="alert-icon" style="color:var(--red)"></span>

                <span class="alert-route">${incident.src_ip} -> ${incident.dst_ip}:${incident.dst_port}</span>

                <span class="severity-${severity}">${severity.toUpperCase()}</span>

            </div>

            <span class="alert-time">${ts}</span>

        </div>

        <div class="alert-details">

            <span>Proto: <strong>${incident.proto_name || 'TCP'}</strong></span>

            <span>Confianza: <strong>${confidence}%</strong></span>

            <span>Bytes: <strong>${(incident.total_bytes || 0).toLocaleString()}</strong></span>

        </div>

        ${incident.recommendation ? `<p class="alert-rec">${incident.recommendation}</p>` : ''}

    `;

    container.insertBefore(card, container.firstChild);

    while (container.children.length > 50) {

        container.removeChild(container.lastChild);

    }

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// REST: SNIFFER CONTROL

// âââââââââââââââââââââââââââââââââââââââââââââââ

async function startSniffer() {

    const btn = document.getElementById('btn-start');

    btn.disabled = true;

    btn.innerHTML = '<span class="spinner" style="width:16px;height:16px;border-width:2px;"></span> Iniciando...';

    try {

        const res = await fetch(`${API_BASE}/api/sniffer/start`, { method: 'POST' });

        const data = await res.json();

        if (data.status === 'started' || data.status === 'already_running') {

            Swal.mixin({ toast: true, position: 'top-end', showConfirmButton: false, timer: 3000, background: '#0F172A', color: '#E2E8F0' })

                .fire({ icon: 'success', title: 'Sniffer activo', text: data.message });

            btn.innerHTML = 'Activo';

        } else {

            Swal.fire({

                icon: 'error', title: 'Error al iniciar', text: data.message || 'Error desconocido',

                background: '#0F172A', color: '#E2E8F0', confirmButtonColor: '#3B82F6',

            });

            resetStartBtn(btn);

        }

    } catch (e) {

        Swal.fire({

            icon: 'error', title: 'Error de conexión', text: 'No se pudo conectar con el servidor.',

            background: '#0F172A', color: '#E2E8F0', confirmButtonColor: '#3B82F6',

        });

        resetStartBtn(btn);

    }

}

function resetStartBtn(btn) {

    setTimeout(() => {

        btn.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg> Iniciar Captura';

        btn.disabled = false;

    }, 1000);

}

async function stopSniffer() {

    try {

        const res = await fetch(`${API_BASE}/api/sniffer/stop`, { method: 'POST' });

        const data = await res.json();

        const btn = document.getElementById('btn-start');

        btn.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg> Iniciar Captura';

        btn.disabled = false;

        Swal.mixin({ toast: true, position: 'top-end', showConfirmButton: false, timer: 3000, background: '#0F172A', color: '#E2E8F0' })

            .fire({ icon: 'info', title: 'Sniffer detenido', text: data.message });

    } catch (e) {

        console.error('Stop sniffer error:', e);

    }

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// REST: INCIDENTS (PAGINATED + FILTERED)

// âââââââââââââââââââââââââââââââââââââââââââââââ

// =========================================================================
// CONTROLES DE INCIDENTES: TIEMPO REAL Y FECHAS
// =========================================================================

let autoRefreshInterval = null;

async function refreshIncidents() {
    const btn = document.getElementById('btn-refresh');
    if (btn) btn.classList.add('btn-spinning');
    await loadIncidents(currentPage);
    if (btn) {
        setTimeout(() => btn.classList.remove('btn-spinning'), 450);
    }
}

function toggleAutoRefresh(enabled) {
    if (autoRefreshInterval) {
        clearInterval(autoRefreshInterval);
        autoRefreshInterval = null;
    }
    if (enabled) {
        autoRefreshInterval = setInterval(() => {
            const panel = document.getElementById('panel-incidents');
            if (panel && !panel.classList.contains('hidden')) {
                loadIncidents(currentPage);
            }
        }, 5000);
    }
}

function applyDatePreset(preset) {
    const startEl = document.getElementById('filter-date-start');
    const endEl = document.getElementById('filter-date-end');
    const customContainer = document.getElementById('custom-date-container');
    if (!startEl || !endEl) return;

    const today = new Date();
    const toIsoDate = (d) => d.toISOString().split('T')[0];

    if (preset === 'today') {
        const str = toIsoDate(today);
        startEl.value = str;
        endEl.value = str;
        if (customContainer) customContainer.classList.remove('hidden');
    } else if (preset === '7d') {
        const past = new Date();
        past.setDate(today.getDate() - 7);
        startEl.value = toIsoDate(past);
        endEl.value = toIsoDate(today);
        if (customContainer) customContainer.classList.remove('hidden');
    } else if (preset === '30d') {
        const past = new Date();
        past.setDate(today.getDate() - 30);
        startEl.value = toIsoDate(past);
        endEl.value = toIsoDate(today);
        if (customContainer) customContainer.classList.remove('hidden');
    } else if (preset === 'custom') {
        if (customContainer) customContainer.classList.remove('hidden');
        return;
    } else {
        startEl.value = '';
        endEl.value = '';
        if (customContainer) customContainer.classList.add('hidden');
    }

    loadIncidents(1);
}

async function loadIncidents(page = 1) {

    if (page < 1) return;

    currentPage = page;

    const filter = document.getElementById('incident-filter')?.value || 'all';
    const startDate = document.getElementById('filter-date-start')?.value || '';
    const endDate = document.getElementById('filter-date-end')?.value || '';

    const tbody = document.getElementById('incidents-tbody');

    tbody.innerHTML = '<tr><td colspan="9" class="empty-cell"><span class="spinner"></span> Cargando incidentes...</td></tr>';

    let url = `${API_BASE}/api/incidents?page=${page}&size=20&filter=${filter}`;
    if (startDate) url += `&start_date=${encodeURIComponent(startDate)}`;
    if (endDate) url += `&end_date=${encodeURIComponent(endDate)}`;

    try {

        const res = await fetch(url);

        const data = await res.json();

        totalPages = data.total_pages || 1;

        document.getElementById('page-info').textContent = `Página ${data.page} de ${totalPages} (${data.total} registros)`;

        document.getElementById('btn-prev').disabled = page <= 1;

        document.getElementById('btn-next').disabled = page >= totalPages;

        if (!data.incidents || data.incidents.length === 0) {

            tbody.innerHTML = '<tr><td colspan="9" class="empty-cell">Sin registros encontrados.</td></tr>';

            return;

        }

        tbody.innerHTML = data.incidents.map(inc => {

            const severity = inc.severity || (inc.is_threat ? 'low' : '');

            const ts = inc.timestamp ? new Date(inc.timestamp).toLocaleString() : '--';

            const confidence = inc.confidence ? (inc.confidence * 100).toFixed(1) + '%' : 'N/A';

            const typeClass = inc.is_threat ? 'type-threat' : 'type-normal';

            const typeLabel = inc.is_threat ? 'AMENAZA' : 'NORMAL';

            return `

                <tr onclick="showIncidentDetail(${inc.id})">

                    <td style="color:var(--text-secondary)">#${inc.id}</td>

                    <td style="font-size:0.78rem;color:var(--text-muted)">${ts}</td>

                    <td style="color:var(--text-primary);font-weight:500">${inc.src_ip}</td>

                    <td>${inc.dst_ip}</td>

                    <td>${inc.dst_port}</td>

                    <td style="color:var(--text-muted)">${inc.proto_name || 'TCP'}</td>

                    <td><span class="${typeClass}">${typeLabel}</span></td>

                    <td>${confidence}</td>

                    <td>${severity ? `<span class="severity-${severity}">${severity.toUpperCase()}</span>` : '<span style="color:var(--text-dim)">—</span>'}</td>

                </tr>

            `;

        }).join('');

    } catch (e) {

        tbody.innerHTML = '<tr><td colspan="9" class="empty-cell" style="color:var(--red)">Error cargando incidentes</td></tr>';

    }

}

async function showIncidentDetail(id, cachedInc = null) {

    try {

        let inc = cachedInc;

        if (!inc || !inc.src_ip) {

            const res = await fetch(`${API_BASE}/api/incidents/${id}`);

            if (!res.ok) {

                Swal.fire({ icon: 'error', title: 'No encontrado', text: `Incidente #${id} no existe`, background: '#0F172A', color: '#E2E8F0', confirmButtonColor: '#3B82F6' });

                return;

            }

            inc = await res.json();

        }

        const severity = inc.severity || 'N/A';

        const severityColors = { critical: '#EF4444', high: '#F97316', medium: '#F59E0B', low: '#3B82F6' };

        const sevColor = severityColors[severity] || '#64748B';

        const confidence = inc.confidence ? (inc.confidence * 100).toFixed(1) : '0.0';

        Swal.fire({

            title: `Incidente #${inc.id}`,

            html: `

                <div style="text-align:left;font-size:0.9rem;color:#94A3B8;line-height:1.8;">

                    <div style="display:grid;grid-template-columns:1fr 1fr;gap:0.8rem;margin-bottom:1rem;">

                        <div style="background:rgba(15,23,42,0.6);padding:0.8rem;border-radius:8px;">

                            <div style="font-size:0.7rem;text-transform:uppercase;color:#64748B;font-weight:600;">Origen</div>

                            <div style="color:#F1F5F9;font-weight:600;font-size:1rem;">${inc.src_ip}:${inc.src_port}</div>

                        </div>

                        <div style="background:rgba(15,23,42,0.6);padding:0.8rem;border-radius:8px;">

                            <div style="font-size:0.7rem;text-transform:uppercase;color:#64748B;font-weight:600;">Destino</div>

                            <div style="color:#F1F5F9;font-weight:600;font-size:1rem;">${inc.dst_ip}:${inc.dst_port}</div>

                        </div>

                    </div>

                    <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:0.5rem;margin-bottom:1rem;">

                        <div style="background:rgba(15,23,42,0.4);padding:0.6rem;border-radius:6px;text-align:center;">

                            <div style="font-size:0.68rem;color:#64748B;">PROTOCOLO</div>

                            <div style="color:#F1F5F9;font-weight:700;">${inc.proto_name || 'TCP'}</div>

                        </div>

                        <div style="background:rgba(15,23,42,0.4);padding:0.6rem;border-radius:6px;text-align:center;">

                            <div style="font-size:0.68rem;color:#64748B;">CONFIANZA</div>

                            <div style="color:#F1F5F9;font-weight:700;">${confidence}%</div>

                        </div>

                        <div style="background:rgba(15,23,42,0.4);padding:0.6rem;border-radius:6px;text-align:center;">

                            <div style="font-size:0.68rem;color:#64748B;">SEVERIDAD</div>

                            <div style="color:${sevColor};font-weight:700;">${severity.toUpperCase()}</div>

                        </div>

                    </div>

                    <div style="display:grid;grid-template-columns:1fr 1fr;gap:0.5rem;margin-bottom:1rem;">

                        <div><span style="color:#64748B;">Duración:</span> <strong style="color:#CBD5E1;">${inc.duration || 0}s</strong></div>

                        <div><span style="color:#64748B;">Timestamp:</span> <strong style="color:#CBD5E1;">${inc.timestamp ? new Date(inc.timestamp).toLocaleString() : 'N/A'}</strong></div>

                        <div><span style="color:#64748B;">Bytes (orig):</span> <strong style="color:#CBD5E1;">${(inc.orig_bytes || 0).toLocaleString()}</strong></div>

                        <div><span style="color:#64748B;">Bytes (resp):</span> <strong style="color:#CBD5E1;">${(inc.resp_bytes || 0).toLocaleString()}</strong></div>

                        <div><span style="color:#64748B;">Paquetes (orig):</span> <strong style="color:#CBD5E1;">${inc.orig_pkts || 0}</strong></div>

                        <div><span style="color:#64748B;">Paquetes (resp):</span> <strong style="color:#CBD5E1;">${inc.resp_pkts || 0}</strong></div>

                    </div>

                    ${inc.recommendation ? `<div style="background:rgba(239,68,68,0.07);border-left:3px solid ${sevColor};padding:0.8rem;border-radius:0 8px 8px 0;font-size:0.82rem;line-height:1.55;margin-bottom:0.75rem;">
                        <strong style="color:#F1F5F9;">[RECOMENDACION MODELO ML]</strong><br>${inc.recommendation}
                    </div>` : ''}
                    ${(() => {
                        const guide = getPortSecurityGuide(inc.dst_port);
                        const badgeColor = guide.risk === 'critical' ? '#EF4444' : guide.risk === 'high' ? '#F97316' : guide.risk === 'medium' ? '#F59E0B' : '#3B82F6';
                        return `
                        <div style="background:rgba(15,23,42,0.7);border:1px solid rgba(255,255,255,0.08);border-left:4px solid ${badgeColor};border-radius:0 8px 8px 0;padding:0.85rem;margin-top:0.75rem;">
                            <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:0.4rem;">
                                <strong style="color:#F1F5F9;font-size:0.88rem;">GUIA DEL PUERTO ${inc.dst_port} — ${guide.name}</strong>
                                <span style="background:${badgeColor}22;color:${badgeColor};border:1px solid ${badgeColor}44;padding:2px 8px;border-radius:4px;font-size:0.72rem;font-weight:700;">RIESGO ${guide.risk.toUpperCase()}</span>
                            </div>
                            <div style="font-size:0.8rem;color:#94A3B8;margin-bottom:0.5rem;line-height:1.5;">${guide.summary}</div>
                            <div style="background:rgba(249,115,22,0.08);padding:0.5rem 0.6rem;border-radius:6px;font-size:0.8rem;color:#F1F5F9;margin-bottom:0.5rem;line-height:1.5;">
                                <strong style="color:#FDBA74;">[ACCION RECOMENDADA]</strong> ${guide.action}
                            </div>
                            <div style="background:rgba(0,0,0,0.3);border:1px solid rgba(255,255,255,0.05);padding:0.5rem 0.6rem;border-radius:6px;font-family:'SF Mono','Fira Code',monospace;font-size:0.75rem;line-height:1.5;">
                                <strong style="color:#38BDF8;display:block;margin-bottom:2px;">[CONFIGURACION TECNICA Y SOLUCION]</strong>
                                <span style="color:#A7F3D0;word-break:break-all;">${guide.config}</span>
                            </div>
                        </div>`;
                    })()}

                </div>

            `,

            background: '#0F172A',

            color: '#E2E8F0',

            confirmButtonColor: '#3B82F6',

            confirmButtonText: 'Cerrar',

            width: 600,

        });

    } catch (e) {

        console.error('Error loading incident:', e);

    }

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// EXPORT

// âââââââââââââââââââââââââââââââââââââââââââââââ

async function exportIncidents(format) {

    const filter = document.getElementById('incident-filter')?.value || 'all';
    const startDate = document.getElementById('filter-date-start')?.value || '';
    const endDate = document.getElementById('filter-date-end')?.value || '';

    Swal.fire({

        title: 'Exportando...',

        text: 'Preparando archivo de descarga',

        allowOutsideClick: false,

        showConfirmButton: false,

        background: '#0F172A',

        color: '#E2E8F0',

        didOpen: () => Swal.showLoading(),

    });

    try {

        let exportUrl = `${API_BASE}/api/incidents/export?format=${format}&filter=${filter}`;
        if (startDate) exportUrl += `&start_date=${encodeURIComponent(startDate)}`;
        if (endDate) exportUrl += `&end_date=${encodeURIComponent(endDate)}`;
        const res = await fetch(exportUrl);

        if (!res.ok) throw new Error('Export failed');

        const blob = await res.blob();

        const url = URL.createObjectURL(blob);

        const a = document.createElement('a');

        a.href = url;

        a.download = `nids_incidentes_${new Date().toISOString().slice(0,10)}.${format}`;

        document.body.appendChild(a);

        a.click();

        document.body.removeChild(a);

        URL.revokeObjectURL(url);

        Swal.fire({

            icon: 'success', title: 'Exportación Completa',

            text: `Archivo ${format.toUpperCase()} descargado exitosamente`,

            background: '#0F172A', color: '#E2E8F0', confirmButtonColor: '#10B981', timer: 3000, timerProgressBar: true,

        });

    } catch (e) {

        Swal.fire({

            icon: 'error', title: 'Error de Exportación', text: 'No se pudo generar el archivo',

            background: '#0F172A', color: '#E2E8F0', confirmButtonColor: '#EF4444',

        });

    }

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// PORT SCAN

// âââââââââââââââââââââââââââââââââââââââââââââââ

async function runScan() {

    const target = document.getElementById('scan-target').value.trim();

    if (!target) {

        Swal.fire({

            icon: 'warning', title: 'IP Requerida', text: 'Ingresa una IP o subred objetivo.',

            background: '#0F172A', color: '#E2E8F0', confirmButtonColor: '#3B82F6',

        });

        return;

    }

    const scanType = document.getElementById('scan-type').value;

    const btn = document.getElementById('btn-scan');

    const results = document.getElementById('scan-results');

    btn.disabled = true;

    btn.innerHTML = '<span class="spinner" style="width:16px;height:16px;border-width:2px;"></span> Escaneando...';

    results.innerHTML = '<div class="empty-state"><span class="spinner"></span><p style="margin-top:1rem;">Escaneando, esto puede tomar unos minutos...</p></div>';

    try {

        const res = await fetch(`${API_BASE}/api/scan`, {

            method: 'POST',

            headers: { 'Content-Type': 'application/json' },

            body: JSON.stringify({ target, scan_type: scanType }),

        });

        const data = await res.json();

        if (res.status === 503) {

            results.innerHTML = `<div class="alert-card alert-high"><p style="color:var(--yellow);font-weight:600;">Nmap no disponible</p><p style="color:var(--text-secondary);font-size:0.85rem;margin-top:0.3rem;">${data.detail || 'Instala nmap en el sistema.'}</p></div>`;

            return;

        }

        if (data.error) {

            results.innerHTML = `<div class="alert-card alert-medium"><p style="color:var(--yellow)">${data.error}</p></div>`;

            return;

        }

        if (!data.hosts || data.hosts.length === 0) {

            results.innerHTML = '<div class="empty-state"><p>No se encontraron hosts activos.</p></div>';

            return;

        }

        results.innerHTML = data.hosts.map(host => {

            const portsHtml = host.open_ports && host.open_ports.length > 0
                ? host.open_ports.map(p => {
                    const guide = getPortSecurityGuide(p.port);
                    const riskColor = p.risk === 'critical' ? '#EF4444' : p.risk === 'high' ? '#F97316' : p.risk === 'medium' ? '#F59E0B' : '#3B82F6';
                    return `
                    <div class="port-card-guide" style="border-left: 3px solid ${riskColor};">
                        <div class="port-guide-header">
                            <div style="display:flex;align-items:center;gap:0.5rem;">
                                <span class="risk-dot risk-${p.risk}"></span>
                                <strong style="color:var(--text-primary);font-size:0.92rem;">${p.port}/${p.protocol}</strong>
                                <span style="color:var(--text-secondary);font-size:0.85rem;">${p.service}</span>
                                ${p.product ? `<span style="color:var(--text-dim);font-size:0.75rem;">(${p.product} ${p.version || ''})</span>` : ''}
                            </div>
                            <span class="severity-${p.risk}">${p.risk.toUpperCase()}</span>
                        </div>
                        <div class="port-guide-info">
                            <div style="margin-bottom:0.35rem;">
                                <strong style="color:#FDBA74;">[ACCION RECOMENDADA]</strong>
                                <span style="color:#E2E8F0;"> ${guide.action}</span>
                            </div>
                            <div style="background:rgba(0,0,0,0.3);padding:0.4rem 0.5rem;border-radius:4px;font-family:'SF Mono','Fira Code',monospace;font-size:0.73rem;color:#A7F3D0;word-break:break-all;">
                                <span style="color:#38BDF8;font-weight:600;">[CONFIGURACION] </span>${guide.config}
                            </div>
                        </div>
                    </div>`;
                }).join('')

                : '<p style="color:var(--text-dim);font-size:0.85rem;">No se encontraron puertos IoT abiertos.</p>';

            const summary = host.risk_summary || {};

            return `

                <div class="scan-host-card">

                    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:0.75rem;">

                        <div>

                            <span style="color:var(--text-primary);font-weight:600;font-size:1.1rem;">${host.ip}</span>

                            ${host.hostname ? `<span style="color:var(--text-dim);margin-left:0.5rem;">(${host.hostname})</span>` : ''}

                        </div>

                        <div style="display:flex;gap:0.5rem;font-size:0.78rem;">

                            ${summary.critical ? `<span class="severity-critical">${summary.critical} críticos</span>` : ''}

                            ${summary.high ? `<span class="severity-high">${summary.high} altos</span>` : ''}

                            ${summary.medium ? `<span class="severity-medium">${summary.medium} medios</span>` : ''}

                        </div>

                    </div>

                    ${portsHtml}

                </div>

            `;

        }).join('');

    } catch (e) {

        results.innerHTML = `<div class="alert-card alert-high"><p style="color:var(--red)">Error de conexión con el servidor</p></div>`;

    } finally {

        btn.disabled = false;

        btn.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg> Escanear';

    }

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// INFO BUTTONS (SweetAlert2)

// âââââââââââââââââââââââââââââââââââââââââââââââ

const INFO_DATA = {

    flows: {

        title: 'Flujos Analizados',

        html: '<p>Cantidad total de <strong>flujos de red bidireccionales</strong> procesados por el motor de Machine Learning.</p><p style="margin-top:0.5rem;font-size:0.85rem;color:#64748B;">Un flujo representa la comunicación entre dos hosts (IP origen -> IP destino) agrupada por 5-tuple: IPs, puertos y protocolo.</p>',

    },

    packets: {

        title: 'Paquetes Capturados',

        html: '<p>Número total de <strong>paquetes de red</strong> capturados por el sniffer Scapy.</p><p style="margin-top:0.5rem;font-size:0.85rem;color:#64748B;">Los paquetes se agrupan en flujos para generar vectores de features que alimentan el modelo Random Forest.</p>',

    },

    threats: {

        title: 'Alertas Maliciosas',

        html: '<p>Número de flujos clasificados como <strong>amenazas</strong> por el modelo ML.</p><p style="margin-top:0.5rem;font-size:0.85rem;color:#64748B;">Se clasifican en 4 niveles de severidad: <span style="color:#EF4444">CRITICAL</span>, <span style="color:#F97316">HIGH</span>, <span style="color:#F59E0B">MEDIUM</span>, <span style="color:#60A5FA">LOW</span>.</p>',

    },

    sniffer: {
        title: 'Estado del Sniffer',
        html: '<p>Indica si el motor de <strong>captura de paquetes</strong> (Scapy) está activo en modo promiscuo.</p><p style="margin-top:0.5rem;font-size:0.85rem;color:#64748B;">Captura tráfico en tiempo real, agrupa paquetes en flujos con ventana deslizante y ejecuta inferencia con el modelo Random Forest.</p>',
    },
    threat_rate: {
        title: 'Tasa de Amenazas de Red',
        html: '<p>Porcentaje de flujos clasificados como <strong>amenaza maliciosa</strong> respecto al total de flujos procesados.</p><div style="margin-top:0.75rem;font-size:0.85rem;line-height:1.6;"><div><span style="color:#10B981;font-weight:600;">- &lt; 5% Normal:</span> Tráfico habitual de red.</div><div><span style="color:#F59E0B;font-weight:600;">- Entre 5% - 20% Moderado:</span> Actividad sospechosa o escaneos preliminares.</div><div><span style="color:#EF4444;font-weight:600;">- &gt; 20% Crítico:</span> Ataque activo en curso (fuerza bruta, botnet o denegación de servicio).</div></div>',
    },

    severity_dist: {

        title: 'Distribución de Severidad',

        html: '<p>Gráfico de dona que muestra la <strong>proporción de amenazas</strong> por nivel de severidad.</p><p style="margin-top:0.5rem;font-size:0.85rem;color:#64748B;">La severidad se calcula combinando la confianza del modelo ML con el puerto destino (puertos críticos IoT como Telnet/23, SMB/445, Modbus/502 reciben mayor severidad).</p>',

    },

    top_ips: {

        title: 'Top IPs Atacantes',

        html: '<p>Ranking de las <strong>IPs de origen</strong> con mayor cantidad de flujos clasificados como amenazas.</p><p style="margin-top:0.5rem;font-size:0.85rem;color:#64748B;">Útil para identificar hosts comprometidos o fuentes de ataque recurrentes en la red.</p>',

    },

    timeline: {

        title: 'Timeline de Ataques',

        html: '<p>Línea temporal que muestra las <strong>últimas amenazas detectadas</strong> en orden cronológico.</p><p style="margin-top:0.5rem;font-size:0.85rem;color:#64748B;">Permite visualizar patrones temporales y la frecuencia de ataques.</p>',

    },

    heatmap: {

        title: 'Actividad por Hora',

        html: '<p>Mapa de calor que muestra la <strong>distribución horaria</strong> de ataques detectados.</p><p style="margin-top:0.5rem;font-size:0.85rem;color:#64748B;">Las horas con mayor actividad maliciosa se muestran con colores más intensos.</p>',

    },

    top_ports: {

        title: 'Top Puertos Atacados',

        html: '<p>Ranking de los <strong>puertos destino</strong> más frecuentemente atacados.</p><p style="margin-top:0.5rem;font-size:0.85rem;color:#64748B;">Ayuda a identificar qué servicios IoT son los más vulnerados en la red.</p>',

    },

    network_map: {

        title: 'Mapa de Red por Redes Detectadas',

        html: `<p>Cada zona representa una <strong>red fisica distinta</strong> por prefijo /24 exacto. Dos WiFi con 192.168.1.x y 192.168.2.x aparecen en zonas separadas.</p>

        <div style='margin-top:1rem;font-size:0.85rem;line-height:1.8;'>

            <div><span style='color:#EF4444'>Anillo rojo</span>: Atacante confirmado por ML.</div>

            <div><span style='color:#06B6D4'>Borde cyan punteado</span>: IP confiable (DNS publico, CDN).</div>

            <div style='color:#64748B;font-size:0.82rem;margin-top:0.4rem;'>La leyenda inferior lista todas las redes detectadas con su color asignado.</div>

        </div>`,

    },

    risk_gauge: {

        title: 'Indicador de Riesgo Global',

        html: `<p>Velocimetro que muestra el <strong>nivel de riesgo</strong> de la red segun la distribucion de severidad de incidentes.</p>

        <div style='margin-top:1rem;font-size:0.85rem;'>

            <div><span style='color:#10B981;font-weight:600;'>0-25% BAJO:</span> Red operando normalmente.</div>

            <div><span style='color:#F59E0B;font-weight:600;'>25-55% MEDIO:</span> Actividad sospechosa.</div>

            <div><span style='color:#F97316;font-weight:600;'>55-80% ALTO:</span> Multiples amenazas activas.</div>

            <div><span style='color:#EF4444;font-weight:600;'>80-100% CRITICO:</span> Red comprometida.</div>

        </div>`,

    },

};

function showInfo(key) {

    const info = INFO_DATA[key];

    if (!info) return;

    Swal.fire({

        title: info.title,

        html: info.html,

        icon: 'info',

        background: '#0F172A',

        color: '#E2E8F0',

        confirmButtonColor: '#3B82F6',

        confirmButtonText: 'Entendido',

    });

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// ANALYTICS DASHBOARD

// âââââââââââââââââââââââââââââââââââââââââââââââ

async function loadAnalytics() {

    try {

        const res = await fetch(`${API_BASE}/api/stats`);

        const stats = await res.json();

        drawSeverityDonut(stats.severity_distribution || {});

        renderTopIPs(stats.top_source_ips || []);

        renderTopPorts(stats.top_target_ports || []);

        renderTimeline(stats.attack_timeline || []);

        renderHeatmap(stats.hourly_activity || []);

        drawRiskGauge(stats);

    } catch (e) {

        console.error('Error loading analytics:', e);

    }

}

function drawSeverityDonut(dist) {

    const canvas = document.getElementById('chart-severity');

    if (!canvas) return;

    const ctx = canvas.getContext('2d');

    const dpr = window.devicePixelRatio || 1;

    canvas.width = 280 * dpr;

    canvas.height = 280 * dpr;

    ctx.scale(dpr, dpr);

    canvas.style.width = '280px';

    canvas.style.height = '280px';

    const data = [

        { label: 'Crítico', value: dist.critical || 0, color: '#EF4444' },

        { label: 'Alto', value: dist.high || 0, color: '#F97316' },

        { label: 'Medio', value: dist.medium || 0, color: '#F59E0B' },

        { label: 'Bajo', value: dist.low || 0, color: '#3B82F6' },

    ];

    const total = data.reduce((sum, d) => sum + d.value, 0);

    const cx = 140, cy = 140, radius = 100, innerRadius = 65;

    ctx.clearRect(0, 0, 280, 280);

    if (total === 0) {

        ctx.beginPath();

        ctx.arc(cx, cy, radius, 0, Math.PI * 2);

        ctx.arc(cx, cy, innerRadius, 0, Math.PI * 2, true);

        ctx.fillStyle = 'rgba(255,255,255,0.03)';

        ctx.fill();

        ctx.font = '500 14px Inter';

        ctx.fillStyle = '#475569';

        ctx.textAlign = 'center';

        ctx.fillText('Sin datos', cx, cy + 5);

    } else {

        let startAngle = -Math.PI / 2;

        data.forEach(d => {

            if (d.value === 0) return;

            const sliceAngle = (d.value / total) * Math.PI * 2;

            ctx.beginPath();

            ctx.arc(cx, cy, radius, startAngle, startAngle + sliceAngle);

            ctx.arc(cx, cy, innerRadius, startAngle + sliceAngle, startAngle, true);

            ctx.closePath();

            ctx.fillStyle = d.color;

            ctx.fill();

            startAngle += sliceAngle;

        });

        // Center text

        ctx.font = '800 28px Inter';

        ctx.fillStyle = '#F1F5F9';

        ctx.textAlign = 'center';

        ctx.fillText(total.toLocaleString(), cx, cy - 2);

        ctx.font = '500 11px Inter';

        ctx.fillStyle = '#64748B';

        ctx.fillText('AMENAZAS', cx, cy + 18);

    }

    // Legend

    const legendEl = document.getElementById('severity-legend');

    if (legendEl) {

        legendEl.innerHTML = data.map(d => `

            <div class="legend-item">

                <span class="legend-dot" style="background:${d.color}"></span>

                <span class="legend-label">${d.label}</span>

                <span class="legend-value">${d.value}</span>

            </div>

        `).join('');

    }

}

function renderTopIPs(ips) {

    const container = document.getElementById('top-ips-container');

    if (!container) return;

    if (!ips.length) {

        container.innerHTML = '<div class="empty-state"><p>Sin datos de IPs atacantes</p></div>';

        return;

    }

    const maxCount = ips[0]?.count || 1;

    container.innerHTML = ips.map((ip, i) => `

        <div class="ranking-item">

            <span class="ranking-pos">${i + 1}</span>

            <div class="ranking-bar-wrapper">

                <div class="ranking-bar-header">

                    <span class="ranking-label">${ip.src_ip}</span>

                    <span class="ranking-count">${ip.count}</span>

                </div>

                <div class="ranking-bar">

                    <div class="ranking-bar-fill" style="width:${(ip.count / maxCount * 100)}%"></div>

                </div>

            </div>

        </div>

    `).join('');

}

function renderTopPorts(ports) {

    const container = document.getElementById('top-ports-container');

    if (!container) return;

    if (!ports.length) {

        container.innerHTML = '<div class="empty-state"><p>Sin datos de puertos atacados</p></div>';

        return;

    }

    const portNames = { 21:'FTP', 23:'Telnet', 53:'DNS', 80:'HTTP', 135:'MSRPC', 139:'NetBIOS', 443:'HTTPS', 445:'SMB', 502:'Modbus', 1433:'MSSQL', 1883:'MQTT', 1900:'SSDP', 3306:'MySQL', 3389:'RDP', 5672:'AMQP', 5683:'CoAP', 5900:'VNC' };

    const maxCount = ports[0]?.count || 1;

    container.innerHTML = ports.map((p, i) => `

        <div class="ranking-item">

            <span class="ranking-pos">${i + 1}</span>

            <div class="ranking-bar-wrapper">

                <div class="ranking-bar-header">

                    <span class="ranking-label">${p.dst_port} <span style="color:var(--text-dim);font-weight:400;font-family:Inter,sans-serif;">${portNames[p.dst_port] || ''}</span></span>

                    <span class="ranking-count">${p.count}</span>

                </div>

                <div class="ranking-bar">

                    <div class="ranking-bar-fill" style="width:${(p.count / maxCount * 100)}%;background:linear-gradient(90deg,var(--orange),var(--red));"></div>

                </div>

            </div>

        </div>

    `).join('');

}

function renderTimeline(events) {

    const container = document.getElementById('attack-timeline');

    if (!container) return;

    if (!events.length) {

        container.innerHTML = '<div class="empty-state"><p>Sin ataques registrados</p></div>';

        return;

    }

    container.innerHTML = events.map(ev => {

        const severity = ev.severity || 'low';

        const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleString() : '--';

        const conf = ev.confidence ? (ev.confidence * 100).toFixed(0) + '%' : 'N/A';

        return `

            <div class="timeline-item">

                <span class="timeline-dot ${severity}"></span>

                <div class="timeline-content">

                    <div class="timeline-header">

                        <span class="timeline-ips">${ev.src_ip} -> ${ev.dst_ip}:${ev.dst_port}</span>

                        <span class="timeline-time">${ts}</span>

                    </div>

                    <span class="timeline-meta">Confianza: ${conf} · <span class="severity-${severity}">${severity.toUpperCase()}</span></span>

                </div>

            </div>

        `;

    }).join('');

}

function renderHeatmap(hourlyData) {

    const container = document.getElementById('hourly-heatmap');

    if (!container) return;

    // Build map: hour -> count

    const hourMap = {};

    hourlyData.forEach(h => { hourMap[h.hour] = h.count; });

    const maxHeat = Math.max(1, ...Object.values(hourMap));

    let html = '';

    for (let h = 0; h < 24; h++) {

        const hourStr = h.toString().padStart(2, '0');

        const count = hourMap[hourStr] || 0;

        const intensity = count / maxHeat;

        const bg = count === 0 ? 'rgba(255,255,255,0.02)' :

            `rgba(239, 68, 68, ${0.08 + intensity * 0.35})`;

        const textColor = count === 0 ? 'var(--text-dim)' :

            intensity > 0.6 ? '#EF4444' : intensity > 0.3 ? '#F97316' : 'var(--text-secondary)';

        html += `

            <div class="heatmap-cell" style="background:${bg};">

                <span class="heatmap-hour">${hourStr}:00</span>

                <span class="heatmap-count" style="color:${textColor}">${count}</span>

            </div>

        `;

    }

    container.innerHTML = html;

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// WOW FACTOR 2: GAUGE DE RIESGO GLOBAL

// âââââââââââââââââââââââââââââââââââââââââââââââ

let gaugeAnimId = null;

let gaugeTargetAngle = 0;

let gaugeCurrAngle = 0;

function drawRiskGauge(stats) {

    const canvas = document.getElementById('chart-gauge');

    if (!canvas) return;

    // Calcular score de riesgo (0-1)

    const dist = stats.severity_distribution || {};

    const total = (dist.critical || 0) * 4 + (dist.high || 0) * 3 +

                  (dist.medium || 0) * 2 + (dist.low || 0) * 1;

    const count = (dist.critical || 0) + (dist.high || 0) +

                  (dist.medium || 0) + (dist.low || 0);

    const raw = count > 0 ? total / (count * 4) : 0;

    const score = Math.min(1, raw + (dist.critical > 0 ? 0.15 : 0));

    gaugeTargetAngle = score;

    const levelEl = document.getElementById('gauge-level-label');

    const subEl = document.getElementById('gauge-sublabel');

    if (levelEl && subEl) {

        if (score === 0) {

            levelEl.textContent = 'SIN DATOS';

            levelEl.style.color = '#64748B';

            subEl.textContent = 'No hay incidentes registrados.';

        } else if (score < 0.25) {

            levelEl.textContent = 'BAJO';

            levelEl.style.color = '#10B981';

            subEl.textContent = 'Red operando normalmente. Amenazas menores detectadas.';

        } else if (score < 0.55) {

            levelEl.textContent = 'MEDIO';

            levelEl.style.color = '#F59E0B';

            subEl.textContent = 'Actividad sospechosa detectada. Monitoreo recomendado.';

        } else if (score < 0.80) {

            levelEl.textContent = 'ALTO';

            levelEl.style.color = '#F97316';

            subEl.textContent = 'Múltiples amenazas activas. Se requiere atención inmediata.';

        } else {

            levelEl.textContent = 'CRÃTICO';

            levelEl.style.color = '#EF4444';

            subEl.textContent = 'Red comprometida. Acción urgente requerida.';

        }

    }

    const dpr = window.devicePixelRatio || 1;

    canvas.width = 420 * dpr;

    canvas.height = 240 * dpr;

    canvas.style.width = '420px';

    canvas.style.height = '240px';

    const ctx = canvas.getContext('2d');

    ctx.scale(dpr, dpr);

    if (gaugeAnimId) cancelAnimationFrame(gaugeAnimId);

    animateGauge(ctx, 420, 240);

}

function animateGauge(ctx, w, h) {

    // Smooth lerp

    gaugeCurrAngle += (gaugeTargetAngle - gaugeCurrAngle) * 0.04;

    ctx.clearRect(0, 0, w, h);

    const cx = w / 2, cy = h * 0.82;

    const R = 150;

    const startA = Math.PI;      // 180° (left)

    const endA = 0;              // 0° (right)

    const totalArc = Math.PI;    // semicircle

    // Draw background arc tracks

    const segments = [

        { from: 0,    to: 0.25, color: 'rgba(16,185,129,0.2)' },

        { from: 0.25, to: 0.55, color: 'rgba(245,158,11,0.2)' },

        { from: 0.55, to: 0.80, color: 'rgba(249,115,22,0.2)' },

        { from: 0.80, to: 1.0,  color: 'rgba(239,68,68,0.2)' },

    ];

    segments.forEach(s => {

        ctx.beginPath();

        ctx.arc(cx, cy, R, startA + s.from * totalArc, startA + s.to * totalArc);

        ctx.strokeStyle = s.color;

        ctx.lineWidth = 28;

        ctx.lineCap = 'round';

        ctx.stroke();

    });

    // Draw filled arc up to current angle

    const t = gaugeCurrAngle;

    const gradient = ctx.createLinearGradient(cx - R, cy, cx + R, cy);

    gradient.addColorStop(0,    '#10B981');

    gradient.addColorStop(0.4,  '#F59E0B');

    gradient.addColorStop(0.7,  '#F97316');

    gradient.addColorStop(1.0,  '#EF4444');

    ctx.beginPath();

    ctx.arc(cx, cy, R, startA, startA + t * totalArc);

    ctx.strokeStyle = gradient;

    ctx.lineWidth = 28;

    ctx.lineCap = 'round';

    ctx.stroke();

    // Tick marks

    for (let i = 0; i <= 10; i++) {

        const angle = startA + (i / 10) * totalArc;

        const inner = R - 20, outer = R + 5;

        ctx.beginPath();

        ctx.moveTo(cx + Math.cos(angle) * inner, cy + Math.sin(angle) * inner);

        ctx.lineTo(cx + Math.cos(angle) * outer, cy + Math.sin(angle) * outer);

        ctx.strokeStyle = 'rgba(148,163,184,0.3)';

        ctx.lineWidth = 1.5;

        ctx.stroke();

    }

    // Center percentage text

    const pct = Math.round(gaugeCurrAngle * 100);

    ctx.font = '800 42px Inter';

    ctx.fillStyle = '#F1F5F9';

    ctx.textAlign = 'center';

    ctx.textBaseline = 'middle';

    ctx.fillText(pct + '%', cx, cy - 28);

    ctx.font = '500 11px Inter';

    ctx.fillStyle = '#64748B';

    ctx.fillText('ÃÍNDICE DE RIESGO', cx, cy - 4);

    // Needle

    const needleAngle = startA + t * totalArc;

    const needleLen = R - 12;

    const nx = cx + Math.cos(needleAngle) * needleLen;

    const ny = cy + Math.sin(needleAngle) * needleLen;

    ctx.beginPath();

    ctx.moveTo(cx, cy);

    ctx.lineTo(nx, ny);

    ctx.strokeStyle = '#F1F5F9';

    ctx.lineWidth = 3;

    ctx.lineCap = 'round';

    ctx.stroke();

    // Needle pivot circle

    ctx.beginPath();

    ctx.arc(cx, cy, 8, 0, Math.PI * 2);

    ctx.fillStyle = '#1E293B';

    ctx.fill();

    ctx.strokeStyle = '#F1F5F9';

    ctx.lineWidth = 2;

    ctx.stroke();

    gaugeAnimId = requestAnimationFrame(() => animateGauge(ctx, w, h));

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// NETWORK MAP — Por Subredes (WOW FACTOR)

// âââââââââââââââââââââââââââââââââââââââââââââââ

let networkAnimationId = null;

let networkNodes = [];

let networkEdges = [];

let networkParticles = [];

function initNetworkMap() {

    const canvas = document.getElementById('network-canvas');

    if (!canvas) return;

    const rect = canvas.parentElement.getBoundingClientRect();

    const dpr = window.devicePixelRatio || 1;

    canvas.width = rect.width * dpr;

    canvas.height = 500 * dpr;

    canvas.style.width = rect.width + 'px';

    canvas.style.height = '500px';

    const ctx = canvas.getContext('2d');

    ctx.scale(dpr, dpr);

    // Load data from API

    fetch(`${API_BASE}/api/stats`)

        .then(r => r.json())

        .then(stats => {

            buildNetworkGraph(stats, rect.width, 500);

            if (networkAnimationId) cancelAnimationFrame(networkAnimationId);

            animateNetwork(ctx, rect.width, 500);

        })

        .catch(() => {

            // Generate demo nodes

            generateDemoNodes(rect.width, 500);

            if (networkAnimationId) cancelAnimationFrame(networkAnimationId);

            animateNetwork(ctx, rect.width, 500);

        });

}

// --- IPs CONOCIDAS / CONFIABLES --------------------------------------------

// Estas IPs públicas son servicios legítimos y NO se marcan como amenaza.

const TRUSTED_IPS = new Set([

    '8.8.8.8', '8.8.4.4',                   // Google DNS

    '1.1.1.1', '1.0.0.1',                   // Cloudflare DNS

    '9.9.9.9', '149.112.112.112',            // Quad9 DNS

    '208.67.222.222', '208.67.220.220',      // OpenDNS

    '4.2.2.1', '4.2.2.2', '4.2.2.3',        // Level3 DNS

    '185.228.168.9', '185.228.169.9',        // CleanBrowsing

    '76.76.19.19', '76.223.122.150',         // Alternate DNS

]);

// --- PALETA DE COLORES para redes dinámicas ---------------------------------

const NET_PALETTE = [

    '#3B82F6', // azul

    '#10B981', // verde

    '#8B5CF6', // púrpura

    '#F59E0B', // ámbar

    '#06B6D4', // cian

    '#EC4899', // rosa

    '#84CC16', // lima

    '#F97316', // naranja

    '#A78BFA', // lavanda

    '#34D399', // esmeralda

];

// --- Genera la clave de red real (/24 para privadas, 'trusted'/'external') --

function getNetworkKey(ip) {

    if (!ip) return 'external';

    const parts = ip.split('.');

    if (parts.length !== 4) return 'external';

    // IPs de loopback / multicast / broadcast -> ignorar

    if (ip.startsWith('127.') || ip.startsWith('169.254.') || ip === '255.255.255.255') return null;

    // IPs privadas -> clave = primeros 3 octetos (red /24 exacta)

    const b1 = parseInt(parts[0]), b2 = parseInt(parts[1]);

    const isPrivate =

        ip.startsWith('10.') ||

        ip.startsWith('192.168.') ||

        (ip.startsWith('172.') && b2 >= 16 && b2 <= 31);

    if (isPrivate) {

        return `${parts[0]}.${parts[1]}.${parts[2]}.x`;

    }

    // IPs públicas conocidas

    if (TRUSTED_IPS.has(ip)) return 'trusted';

    return 'external';

}

// --- Construye el mapa dinámico de redes detectadas -------------------------

let dynamicNetworks = {};   // key -> { label, color, cx, cy }

function buildNetworkGraph(stats, width, height) {

    const nodeMap = {};

    networkEdges = [];

    networkParticles = [];

    dynamicNetworks = {};

    const timeline = stats.attack_timeline || [];

    const topIPs   = stats.top_source_ips  || [];

    // 1. Recopilar todas las IPs y clasificarlas

    timeline.forEach(ev => {

        const srcKey = getNetworkKey(ev.src_ip);

        const dstKey = getNetworkKey(ev.dst_ip);

        if (!srcKey || !dstKey) return;

        // ¿Es realmente amenaza? Solo si NO está en la lista blanca

        const srcTrusted = TRUSTED_IPS.has(ev.src_ip);

        if (!nodeMap[ev.src_ip]) {

            nodeMap[ev.src_ip] = {

                id: ev.src_ip, x: 0, y: 0,

                // atacante = clasificado como threat Y no es IP confiable

                isThreat: !srcTrusted,

                isTrusted: srcTrusted,

                size: 6, connections: 0,

                netKey: srcKey,

            };

        }

        if (!nodeMap[ev.dst_ip]) {

            nodeMap[ev.dst_ip] = {

                id: ev.dst_ip, x: 0, y: 0,

                isThreat: false,

                isTrusted: TRUSTED_IPS.has(ev.dst_ip),

                size: 5, connections: 0,

                netKey: dstKey,

            };

        }

        nodeMap[ev.src_ip].connections++;

        nodeMap[ev.dst_ip].connections++;

        networkEdges.push({ from: ev.src_ip, to: ev.dst_ip, severity: ev.severity || 'low' });

        // Registrar redes únicas encontradas

        if (srcKey && !dynamicNetworks[srcKey]) dynamicNetworks[srcKey] = {};

        if (dstKey && !dynamicNetworks[dstKey]) dynamicNetworks[dstKey] = {};

    });

    topIPs.forEach(ip => {

        if (nodeMap[ip.src_ip]) {

            nodeMap[ip.src_ip].size = Math.min(14, 7 + ip.count * 0.5);

        }

    });

    networkNodes = Object.values(nodeMap);

    if (networkNodes.length === 0) {

        generateDemoNodes(width, height);

        return;

    }

    // 2. Asignar colores y posiciones a cada red detectada

    _assignZonePositions(width, height);

    // 3. Posicionar nodos dentro de su zona

    const nodesByNet = {};

    networkNodes.forEach(node => {

        if (!nodesByNet[node.netKey]) nodesByNet[node.netKey] = [];

        nodesByNet[node.netKey].push(node);

    });

    const zoneRadius = Math.min(width, height) * 0.17;

    Object.entries(nodesByNet).forEach(([key, nodes]) => {

        const zone = dynamicNetworks[key];

        if (!zone) return;

        nodes.forEach((node, i) => {

            const angle = (i / Math.max(nodes.length, 1)) * Math.PI * 2 - Math.PI / 2;

            const r = zoneRadius * (0.25 + Math.random() * 0.65);

            node.x = zone.cx + Math.cos(angle) * r;

            node.y = zone.cy + Math.sin(angle) * r;

            node.vx = 0;

            node.vy = 0;

        });

    });

    networkEdges.forEach(edge => {

        for (let i = 0; i < 2; i++) {

            networkParticles.push({

                from: edge.from, to: edge.to,

                progress: Math.random(),

                speed: 0.003 + Math.random() * 0.005,

                severity: edge.severity,

            });

        }

    });

    // 4. Actualizar leyenda HTML

    _updateSubnetLegend();

}

function _assignZonePositions(width, height) {

    const keys = Object.keys(dynamicNetworks);

    const n = keys.length;

    let colorIdx = 0;

    // Ordenar: privadas primero, luego trusted, luego external

    keys.sort((a, b) => {

        const rank = k => k === 'trusted' ? 1 : k === 'external' ? 2 : 0;

        return rank(a) - rank(b);

    });

    // Layout en grilla, adaptando columnas al número de redes

    const cols = Math.min(n, 3);

    const rows = Math.ceil(n / cols);

    const padX = width  / (cols + 1);

    const padY = height / (rows + 1);

    keys.forEach((key, i) => {

        const col = i % cols;

        const row = Math.floor(i / cols);

        let color, label;

        if (key === 'trusted') {

            color = '#06B6D4'; // cian

            label = 'DNS / Servicios Conocidos';

        } else if (key === 'external') {

            color = '#EF4444'; // rojo

            label = 'Internet / Externa';

        } else {

            color = NET_PALETTE[colorIdx % NET_PALETTE.length];

            colorIdx++;

            label = `Red ${key}`;

        }

        dynamicNetworks[key] = {

            label, color,

            cx: padX * (col + 1),

            cy: padY * (row + 1),

        };

    });

}

function _updateSubnetLegend() {

    const legendEl = document.getElementById('subnet-legend');

    if (!legendEl) return;

    let html = '';

    Object.values(dynamicNetworks).forEach(z => {

        html += `

            <div class="subnet-legend-item">

                <span class="subnet-dot" style="background:${z.color};box-shadow:0 0 8px ${z.color};"></span>

                <span>${z.label}</span>

            </div>`;

    });

    // Añadir siempre la leyenda de atacante

    html += `

        <div class="subnet-legend-item">

            <span class="subnet-dot" style="border:2px solid #EF4444;background:transparent;"></span>

            <span>Nodo atacante confirmado</span>

        </div>

        <div class="subnet-legend-item">

            <span class="subnet-dot" style="border:2px solid #06B6D4;background:transparent;"></span>

            <span>IP confiable / conocida</span>

        </div>`;

    legendEl.innerHTML = html;

}

function generateDemoNodes(width, height) {

    networkNodes = [];

    networkEdges = [];

    networkParticles = [];

    dynamicNetworks = {};

    // Demo con 3 redes distintas: 192.168.1.x, 192.168.2.x, y externa

    const demoData = [

        { ip: '192.168.1.1',   threat: false },

        { ip: '192.168.1.10',  threat: false },

        { ip: '192.168.1.20',  threat: false },

        { ip: '192.168.2.1',   threat: false },  // OTRA red — mismo 192.168 pero distinta

        { ip: '192.168.2.15',  threat: false },

        { ip: '172.16.0.1',    threat: false },

        { ip: '172.16.5.20',   threat: false },

        { ip: '8.8.8.8',       threat: false },  // Google DNS — confiable

        { ip: '1.1.1.1',       threat: false },  // Cloudflare — confiable

        { ip: '185.23.44.100', threat: true  },  // Atacante desconocido

        { ip: '203.0.113.45',  threat: true  },  // Atacante desconocido

    ];

    demoData.forEach(d => {

        const key = TRUSTED_IPS.has(d.ip) ? 'trusted' : (getNetworkKey(d.ip) || 'external');

        if (key && !dynamicNetworks[key]) dynamicNetworks[key] = {};

        networkNodes.push({

            id: d.ip, x: 0, y: 0,

            isThreat: d.threat && !TRUSTED_IPS.has(d.ip),

            isTrusted: TRUSTED_IPS.has(d.ip),

            size: 5 + Math.random() * 4,

            connections: 0,

            netKey: key,

            vx: 0, vy: 0,

        });

    });

    _assignZonePositions(width, height);

    const nodesByNet = {};

    networkNodes.forEach(node => {

        if (!nodesByNet[node.netKey]) nodesByNet[node.netKey] = [];

        nodesByNet[node.netKey].push(node);

    });

    const zoneRadius = Math.min(width, height) * 0.17;

    Object.entries(nodesByNet).forEach(([key, nodes]) => {

        const zone = dynamicNetworks[key];

        if (!zone) return;

        nodes.forEach((node, i) => {

            const angle = (i / Math.max(nodes.length, 1)) * Math.PI * 2 - Math.PI / 2;

            const r = zoneRadius * (0.25 + Math.random() * 0.65);

            node.x = zone.cx + Math.cos(angle) * r;

            node.y = zone.cy + Math.sin(angle) * r;

        });

    });

    const pairs = [[0,1],[1,2],[2,9],[3,4],[4,10],[5,6],[7,0],[8,3],[9,5],[10,6]];

    pairs.forEach(([a, b]) => {

        if (a < networkNodes.length && b < networkNodes.length) {

            const sevs = ['low', 'medium', 'high', 'critical'];

            networkEdges.push({ from: networkNodes[a].id, to: networkNodes[b].id, severity: sevs[Math.floor(Math.random() * 4)] });

        }

    });

    networkEdges.forEach(edge => {

        networkParticles.push({

            from: edge.from, to: edge.to,

            progress: Math.random(),

            speed: 0.003 + Math.random() * 0.004,

            severity: edge.severity,

        });

    });

    _updateSubnetLegend();

}

function animateNetwork(ctx, width, height) {

    ctx.clearRect(0, 0, width, height);

    // --- Grid de fondo ---

    ctx.strokeStyle = 'rgba(59, 130, 246, 0.025)';

    ctx.lineWidth = 1;

    for (let x = 0; x < width; x += 40) {

        ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, height); ctx.stroke();

    }

    for (let y = 0; y < height; y += 40) {

        ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(width, y); ctx.stroke();

    }

    const zoneRadius = Math.min(width, height) * 0.18;

    // --- Zonas dinámicas ---

    Object.values(dynamicNetworks).forEach(z => {

        // Aura radial suave

        const grad = ctx.createRadialGradient(z.cx, z.cy, 0, z.cx, z.cy, zoneRadius);

        grad.addColorStop(0,   hexToRgba(z.color, 0.08));

        grad.addColorStop(0.6, hexToRgba(z.color, 0.03));

        grad.addColorStop(1,   'transparent');

        ctx.beginPath();

        ctx.arc(z.cx, z.cy, zoneRadius, 0, Math.PI * 2);

        ctx.fillStyle = grad;

        ctx.fill();

        // Borde de zona

        ctx.beginPath();

        ctx.arc(z.cx, z.cy, zoneRadius, 0, Math.PI * 2);

        ctx.strokeStyle = hexToRgba(z.color, 0.14);

        ctx.lineWidth = 1.5;

        ctx.setLineDash([5, 5]);

        ctx.stroke();

        ctx.setLineDash([]);

        // Etiqueta de la red

        ctx.font = '600 11px Inter';

        ctx.fillStyle = hexToRgba(z.color, 0.75);

        ctx.textAlign = 'center';

        ctx.fillText(z.label.toUpperCase(), z.cx, z.cy - zoneRadius - 10);

    });

    const nodeById = {};

    networkNodes.forEach(n => { nodeById[n.id] = n; });

    // --- Edges ---

    const severityColors = {

        critical: 'rgba(239, 68, 68, 0.22)',

        high:     'rgba(249, 115, 22, 0.18)',

        medium:   'rgba(245, 158, 11, 0.13)',

        low:      'rgba(100, 116, 139, 0.07)',

    };

    networkEdges.forEach(edge => {

        const from = nodeById[edge.from];

        const to   = nodeById[edge.to];

        if (!from || !to) return;

        ctx.beginPath();

        ctx.moveTo(from.x, from.y);

        ctx.lineTo(to.x, to.y);

        ctx.strokeStyle = severityColors[edge.severity] || severityColors.low;

        ctx.lineWidth = 1;

        ctx.stroke();

    });

    // --- Partículas ---

    const particleColors = { critical: '#EF4444', high: '#F97316', medium: '#F59E0B', low: '#64748B' };

    networkParticles.forEach(p => {

        const from = nodeById[p.from];

        const to   = nodeById[p.to];

        if (!from || !to) return;

        p.progress += p.speed;

        if (p.progress > 1) p.progress = 0;

        const x = from.x + (to.x - from.x) * p.progress;

        const y = from.y + (to.y - from.y) * p.progress;

        const color = particleColors[p.severity] || particleColors.low;

        ctx.beginPath();

        ctx.arc(x, y, 2.5, 0, Math.PI * 2);

        ctx.fillStyle = color;

        ctx.fill();

        ctx.beginPath();

        ctx.arc(x, y, 7, 0, Math.PI * 2);

        ctx.fillStyle = hexToRgba(color, 0.14);

        ctx.fill();

    });

    // --- Nodos ---

    networkNodes.forEach(node => {

        node.x += Math.sin(Date.now() * 0.001 + node.x * 0.01) * 0.11;

        node.y += Math.cos(Date.now() * 0.0012 + node.y * 0.01) * 0.08;

        const zone = dynamicNetworks[node.netKey];

        const baseColor = zone ? zone.color : '#64748B';

        if (node.isTrusted) {

            // Nodo confiable: borde cian + cuerpo semitransparente

            ctx.beginPath();

            ctx.arc(node.x, node.y, node.size + 9, 0, Math.PI * 2);

            ctx.fillStyle = 'rgba(6,182,212,0.12)';

            ctx.fill();

            ctx.beginPath();

            ctx.arc(node.x, node.y, node.size + 4, 0, Math.PI * 2);

            ctx.strokeStyle = '#06B6D4';

            ctx.lineWidth = 1.5;

            ctx.setLineDash([3, 3]);

            ctx.stroke();

            ctx.setLineDash([]);

        } else if (node.isThreat) {

            // Atacante confirmado: anillo rojo pulsante

            ctx.beginPath();

            ctx.arc(node.x, node.y, node.size + 11, 0, Math.PI * 2);

            ctx.fillStyle = 'rgba(239,68,68,0.15)';

            ctx.fill();

            ctx.beginPath();

            ctx.arc(node.x, node.y, node.size + 5, 0, Math.PI * 2);

            ctx.strokeStyle = '#EF4444';

            ctx.lineWidth = 2;

            ctx.stroke();

        } else {

            // Nodo normal: halo del color de la red

            ctx.beginPath();

            ctx.arc(node.x, node.y, node.size + 8, 0, Math.PI * 2);

            ctx.fillStyle = hexToRgba(baseColor, 0.20);

            ctx.fill();

        }

        // Cuerpo del nodo

        ctx.beginPath();

        ctx.arc(node.x, node.y, node.size, 0, Math.PI * 2);

        ctx.fillStyle = node.isTrusted ? '#06B6D4' : baseColor;

        ctx.fill();

        // Brillo

        ctx.beginPath();

        ctx.arc(node.x - 1, node.y - 1, node.size * 0.38, 0, Math.PI * 2);

        ctx.fillStyle = 'rgba(255,255,255,0.32)';

        ctx.fill();

        // Etiqueta IP

        ctx.font = '500 9px Inter';

        ctx.fillStyle = node.isTrusted ? 'rgba(6,182,212,0.9)' : 'rgba(148,163,184,0.75)';

        ctx.textAlign = 'center';

        ctx.fillText(node.id, node.x, node.y + node.size + 14);

    });

    networkAnimationId = requestAnimationFrame(() => animateNetwork(ctx, width, height));

}

// Helper: hex -> rgba

function hexToRgba(hex, alpha) {

    const r = parseInt(hex.slice(1, 3), 16);

    const g = parseInt(hex.slice(3, 5), 16);

    const b = parseInt(hex.slice(5, 7), 16);

    return `rgba(${r},${g},${b},${alpha})`;

}

// âââââââââââââââââââââââââââââââââââââââââââââââ

// THREAT INTELLIGENCE FEED

// âââââââââââââââââââââââââââââââââââââââââââââââ

function addToThreatFeed(incident) {

    const feed = document.getElementById('threat-feed');

    if (!feed) return;

    const severity = incident.severity || 'low';

    const ts = new Date().toLocaleTimeString();

    const sevClass = `feed-severity-${severity}`;

    const line = document.createElement('div');

    line.className = 'feed-line';

    line.innerHTML = `<span class="feed-time">[${ts}]</span> <span class="${sevClass}">[${severity.toUpperCase()}]</span> Amenaza detectada: <span class="feed-ip">${incident.src_ip}</span> -> <span class="feed-ip">${incident.dst_ip}</span>:<span class="feed-port">${incident.dst_port}</span> (${(incident.confidence * 100).toFixed(0)}%)`;

    feed.insertBefore(line, feed.firstChild);

    while (feed.children.length > 30) {

        feed.removeChild(feed.lastChild);

    }

}

