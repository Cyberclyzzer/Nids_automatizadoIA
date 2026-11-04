"""
recommendations.py — Motor de recomendaciones de seguridad para el NIDS.

Genera recomendaciones de mitigación específicas por puerto IoT
y acciones graduales según la severidad de la alerta.

Niveles de acción:
    low      → Monitoreo pasivo
    medium   → Alerta + restricción de acceso
    high     → Bloqueo de puerto + notificación al administrador
    critical → Aislamiento de red + cambio de credenciales
"""

from __future__ import annotations

import platform
from config import IOT_SERVICE_CATALOG


IS_WINDOWS = platform.system() == "Windows"

# ──────────────────────────────────────────────
# Mitigaciones específicas por puerto IoT
# ──────────────────────────────────────────────

PORT_MITIGATIONS: dict[int, str] = {
    # Critical
    23:   "Desactivar Telnet inmediatamente. Migrar a SSH (puerto 22) para acceso remoto cifrado.",
    445:  "Deshabilitar SMBv1. Aplicar parches MS17-010. Restringir acceso por IP en firewall.",
    502:  "Aislar tráfico Modbus en VLAN industrial dedicada. Aplicar whitelist de IPs autorizadas.",
    3389: "Desactivar RDP o restringir acceso mediante VPN. Habilitar Network Level Authentication (NLA).",
    5900: "Desactivar VNC o migrar a solución con cifrado. Cambiar contraseña por defecto.",
    # High
    21:   "Migrar de FTP a SFTP/SCP. Si FTP es necesario, habilitar FTPS (TLS).",
    135:  "Deshabilitar MSRPC si no es necesario. Restringir con firewall de Windows.",
    139:  "Deshabilitar NetBIOS sobre TCP/IP en adaptadores de red.",
    1433: "Restringir acceso a MSSQL por IP. No exponer a Internet. Usar túnel cifrado.",
    1883: "Habilitar TLS en broker MQTT. Configurar autenticación con usuario/contraseña robusta.",
    1900: "Deshabilitar UPnP/SSDP en dispositivos IoT expuestos a Internet.",
    3306: "Restringir acceso a MySQL por IP. No exponer puerto público. Usar túnel SSH.",
    # Medium
    80:   "Migrar a HTTPS (puerto 443). Implementar HSTS y certificado TLS válido.",
    5672: "Habilitar TLS en AMQP. Configurar autenticación y vhosts independientes.",
    5683: "Implementar DTLS para CoAP. Restringir acceso a dispositivos autorizados.",
    # Low
    53:   "Configurar DNS sobre HTTPS (DoH) o DNS sobre TLS (DoT). Limitar consultas recursivas.",
    433:  "Tráfico seguro estándar. No constituye un vector de ataque.",
    443:  "Tráfico web seguro HTTPS. No constituye un vector de ataque. Mantener certificado TLS válido.",
}

# ──────────────────────────────────────────────
# Acciones graduales por severidad
# ──────────────────────────────────────────────

SEVERITY_ACTIONS: dict[str, dict[str, str]] = {
    "low": {
        "action": "MONITOREO",
        "description": "Registrar evento y mantener observación pasiva del tráfico.",
        "urgency": "Baja — revisar en próxima auditoría programada.",
    },
    "medium": {
        "action": "ALERTA Y RESTRICCIÓN",
        "description": "Generar alerta al administrador. Restringir acceso al puerto afectado.",
        "urgency": "Media — atender dentro de las próximas 24 horas.",
    },
    "high": {
        "action": "BLOQUEO Y NOTIFICACIÓN",
        "description": "Bloquear IP origen en firewall perimetral. Notificar al equipo de seguridad.",
        "urgency": "Alta — atender inmediatamente durante horario laboral.",
    },
    "critical": {
        "action": "AISLAMIENTO Y REMEDIACIÓN",
        "description": (
            "Aislar dispositivo comprometido de la red. "
            "Cambiar credenciales de todos los servicios expuestos. "
            "Realizar análisis forense del dispositivo."
        ),
        "urgency": "Crítica — atender inmediatamente, sin importar horario.",
    },
}


def get_port_mitigation(port: int) -> str:
    """Obtiene la recomendación de mitigación específica para un puerto.

    Args:
        port: Número de puerto.

    Returns:
        Texto de mitigación específica para el puerto. Si el puerto no está
        en el catálogo, retorna una recomendación genérica.
    """
    return PORT_MITIGATIONS.get(
        port,
        f"Revisar la necesidad del servicio en puerto {port}. "
        "Restringir acceso si no es esencial para la operación."
    )


def get_severity_action(severity: str) -> dict[str, str]:
    """Obtiene las acciones recomendadas según la severidad.

    Args:
        severity: Nivel de severidad ("low", "medium", "high", "critical").

    Returns:
        Diccionario con action, description y urgency.
    """
    return SEVERITY_ACTIONS.get(severity, SEVERITY_ACTIONS["low"])


def get_firewall_command(src_ip: str) -> str:
    """Genera el comando de firewall apropiado para el sistema operativo.

    Args:
        src_ip: IP a bloquear.

    Returns:
        Comando de firewall listo para ejecutar.
    """
    if IS_WINDOWS:
        return (
            f'netsh advfirewall firewall add rule name="NIDS_Block_{src_ip}" '
            f'dir=in action=block remoteip={src_ip}'
        )
    return f"sudo iptables -A INPUT -s {src_ip} -j DROP"


def build_full_recommendation(
    severity: str,
    src_ip: str,
    dst_port: int,
    confidence: float,
) -> dict[str, str | float]:
    """Construye una recomendación completa combinando todas las fuentes.

    Args:
        severity: Nivel de severidad del incidente.
        src_ip: IP origen de la amenaza.
        dst_port: Puerto destino atacado.
        confidence: Confianza del modelo ML.

    Returns:
        Diccionario con la recomendación completa:
            - severity, action, urgency
            - port_mitigation, firewall_command
            - full_recommendation (texto combinado)
    """
    service_info = IOT_SERVICE_CATALOG.get(dst_port, {})
    service_name = service_info.get("service", f"Puerto {dst_port}")

    severity_info = get_severity_action(severity)
    port_mitigation = get_port_mitigation(dst_port)
    firewall_cmd = get_firewall_command(src_ip)

    full_text = (
        f"[{severity_info['action']}] Amenaza detectada desde {src_ip} "
        f"hacia {service_name} (puerto {dst_port}) con confianza {confidence*100:.1f}%. "
        f"{severity_info['description']} "
        f"Mitigación del servicio: {port_mitigation} "
        f"Comando de bloqueo: {firewall_cmd}"
    )

    return {
        "severity": severity,
        "action": severity_info["action"],
        "urgency": severity_info["urgency"],
        "service_name": service_name,
        "port_mitigation": port_mitigation,
        "firewall_command": firewall_cmd,
        "full_recommendation": full_text,
        "confidence": confidence,
    }
