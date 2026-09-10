"""
scanner.py — Auditoría automatizada de puertos y servicios de red.

Utiliza python-nmap como wrapper sobre Nmap para escanear puertos
abiertos, detectar servicios y evaluar vulnerabilidades comunes
en dispositivos IoT.

Requisito: Nmap debe estar instalado y accesible en el PATH del sistema.
    - Windows: https://nmap.org/download.html
    - Linux: sudo apt install nmap
"""

from __future__ import annotations

import sys
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import settings, IS_WINDOWS  # noqa: E402

log = logging.getLogger(__name__)


# ╔══════════════════════════════════════════════════════════════╗
# ║  DATACLASSES DE RESULTADO                                    ║
# ╚══════════════════════════════════════════════════════════════╝


@dataclass
class PortResult:
    """Resultado de escaneo de un puerto individual."""

    port: int
    state: str  # open, closed, filtered
    service: str = ""
    version: str = ""
    protocol: str = "tcp"

    def to_dict(self) -> dict:
        return {
            "port": self.port,
            "state": self.state,
            "service": self.service,
            "version": self.version,
            "protocol": self.protocol,
        }


@dataclass
class VulnerablePort:
    """Puerto abierto identificado como potencialmente vulnerable."""

    port: int
    service: str
    risk_level: Literal["low", "medium", "high", "critical"]
    recommendation: str

    def to_dict(self) -> dict:
        return {
            "port": self.port,
            "service": self.service,
            "risk_level": self.risk_level,
            "recommendation": self.recommendation,
        }


@dataclass
class HostResult:
    """Resultado de escaneo de un host."""

    ip: str
    hostname: str = ""
    status: str = "unknown"
    open_ports: list[PortResult] = field(default_factory=list)
    vulnerabilities: list[VulnerablePort] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "status": self.status,
            "open_ports": [p.to_dict() for p in self.open_ports],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
        }


# ╔══════════════════════════════════════════════════════════════╗
# ║  MAPA DE VULNERABILIDADES IoT                                ║
# ╚══════════════════════════════════════════════════════════════╝

# Puertos comúnmente explotados en dispositivos IoT con su nivel de riesgo
_IOT_VULN_MAP: dict[int, tuple[str, str, str]] = {
    # port: (service, risk_level, recommendation)
    21: (
        "FTP",
        "high",
        "FTP transmite credenciales en texto plano. Deshabilitar o migrar a SFTP.",
    ),
    23: (
        "Telnet",
        "critical",
        "Telnet es el vector principal de botnets IoT (Mirai). "
        "Deshabilitar inmediatamente y usar SSH.",
    ),
    25: (
        "SMTP",
        "medium",
        "Puerto SMTP abierto puede ser usado para spam relay. Restringir acceso.",
    ),
    80: (
        "HTTP",
        "medium",
        "Interfaz web sin cifrar. Verificar autenticación y migrar a HTTPS.",
    ),
    135: (
        "MSRPC",
        "high",
        "Puerto RPC de Windows. Bloquear en el firewall perimetral.",
    ),
    139: (
        "NetBIOS",
        "high",
        "Servicio NetBIOS expuesto. Bloquear en el firewall.",
    ),
    445: (
        "SMB",
        "critical",
        "SMB expuesto es vector de ransomware (WannaCry, EternalBlue). "
        "Bloquear acceso externo.",
    ),
    502: (
        "Modbus",
        "critical",
        "Protocolo SCADA sin autenticación. Aislar en VLAN dedicada.",
    ),
    1433: (
        "MSSQL",
        "high",
        "Base de datos expuesta. Restringir a conexiones locales.",
    ),
    1883: (
        "MQTT",
        "high",
        "Broker MQTT sin TLS. Configurar autenticación y cifrado TLS.",
    ),
    1900: (
        "UPnP/SSDP",
        "high",
        "UPnP permite auto-configuración del router. Deshabilitar en el router.",
    ),
    3306: (
        "MySQL",
        "high",
        "Base de datos expuesta. Restringir a conexiones locales.",
    ),
    3389: (
        "RDP",
        "critical",
        "RDP expuesto es vector de ataques de fuerza bruta. "
        "Usar VPN y MFA.",
    ),
    5353: (
        "mDNS",
        "medium",
        "mDNS puede filtrar información del dispositivo. Restringir al segmento local.",
    ),
    5900: (
        "VNC",
        "critical",
        "VNC transmite sin cifrado por defecto. Usar túnel SSH o VPN.",
    ),
    8080: (
        "HTTP-Proxy",
        "medium",
        "Interfaz web alternativa. Verificar autenticación.",
    ),
    8443: (
        "HTTPS-Alt",
        "low",
        "Puerto HTTPS alternativo. Verificar certificado válido.",
    ),
}


# ╔══════════════════════════════════════════════════════════════╗
# ║  ESCÁNER DE PUERTOS                                          ║
# ╚══════════════════════════════════════════════════════════════╝


class PortScanner:
    """Auditor de puertos y servicios de red basado en Nmap.

    Proporciona escaneo de puertos, detección de servicios/versiones
    y evaluación de vulnerabilidades IoT comunes.

    Uso:
        scanner = PortScanner()
        result = scanner.scan_host("192.168.1.1")
        vulns = scanner.detect_vulnerable_ports("192.168.1.1")
    """

    def __init__(self) -> None:
        """Inicializa el escáner verificando la disponibilidad de Nmap."""
        self._scanner = None
        self._nmap_available = False
        self._init_nmap()

    def _init_nmap(self) -> None:
        """Intenta inicializar python-nmap y verificar Nmap."""
        try:
            import nmap

            self._scanner = nmap.PortScanner()
            self._nmap_available = True
            log.info("Nmap detectado y listo para usar")
        except nmap.PortScannerError as e:
            log.error(
                "Nmap no está instalado o no se encuentra en el PATH. "
                "Instálalo desde https://nmap.org/download.html — Error: %s",
                e,
            )
        except Exception as e:
            log.error("Error inicializando python-nmap: %s", e)

    @property
    def is_available(self) -> bool:
        """True si Nmap está disponible para escaneos."""
        return self._nmap_available

    def scan_host(
        self,
        target: str,
        ports: str | None = None,
        arguments: str = "-sV",
    ) -> HostResult:
        """Escanea puertos de un host específico.

        Args:
            target: IP o hostname del objetivo.
            ports: Rango de puertos (ej: "1-1024", "22,80,443").
                   None usa los puertos por defecto de la configuración.
            arguments: Argumentos adicionales de Nmap.
                       -sV: Detección de versión de servicio.
                       -sS: SYN scan (requiere root/admin).
                       -sT: TCP connect scan (no requiere privilegios).

        Returns:
            HostResult con los puertos encontrados.

        Raises:
            RuntimeError: Si Nmap no está disponible.
        """
        if not self._nmap_available:
            raise RuntimeError("Nmap no está disponible. Instálalo primero.")

        ports = ports or settings.scanner.default_ports
        timeout_arg = f"--host-timeout {settings.scanner.timeout_ms}ms"
        full_args = f"{arguments} {timeout_arg}"

        log.info("Escaneando %s (puertos: %s, args: %s)", target, ports, full_args)

        try:
            self._scanner.scan(
                hosts=target,
                ports=ports,
                arguments=full_args,
            )
        except Exception as e:
            log.error("Error durante el escaneo de %s: %s", target, e)
            return HostResult(ip=target, status="error")

        # Parsear resultados
        if target not in self._scanner.all_hosts():
            log.warning("Host %s no respondió al escaneo", target)
            return HostResult(ip=target, status="down")

        host_info = self._scanner[target]
        hostname = ""
        if "hostnames" in host_info and host_info["hostnames"]:
            hostname = host_info["hostnames"][0].get("name", "")

        status = host_info.state() if hasattr(host_info, "state") else "unknown"

        # Extraer puertos abiertos
        open_ports: list[PortResult] = []
        for proto in host_info.all_protocols():
            ports_dict = host_info[proto]
            for port_num, port_info in ports_dict.items():
                open_ports.append(
                    PortResult(
                        port=port_num,
                        state=port_info.get("state", "unknown"),
                        service=port_info.get("name", ""),
                        version=port_info.get("version", ""),
                        protocol=proto,
                    )
                )

        result = HostResult(
            ip=target,
            hostname=hostname,
            status=status,
            open_ports=open_ports,
        )

        log.info(
            "Escaneo de %s completado: %s — %d puertos encontrados",
            target,
            status,
            len(open_ports),
        )
        return result

    def scan_network(
        self,
        subnet: str,
        arguments: str = "-sn",
    ) -> list[HostResult]:
        """Descubre hosts activos en una subred.

        Args:
            subnet: Subred en notación CIDR (ej: "192.168.1.0/24").
            arguments: Argumentos Nmap. -sn = ping scan (sin puertos).

        Returns:
            Lista de HostResult para cada host activo encontrado.
        """
        if not self._nmap_available:
            raise RuntimeError("Nmap no está disponible. Instálalo primero.")

        log.info("Descubrimiento de red en %s ...", subnet)

        try:
            self._scanner.scan(hosts=subnet, arguments=arguments)
        except Exception as e:
            log.error("Error en descubrimiento de red: %s", e)
            return []

        hosts: list[HostResult] = []
        for host_ip in self._scanner.all_hosts():
            host_info = self._scanner[host_ip]
            hostname = ""
            if "hostnames" in host_info and host_info["hostnames"]:
                hostname = host_info["hostnames"][0].get("name", "")

            status = host_info.state() if hasattr(host_info, "state") else "unknown"
            hosts.append(
                HostResult(ip=host_ip, hostname=hostname, status=status)
            )

        log.info("Descubrimiento completado: %d hosts encontrados", len(hosts))
        return hosts

    def detect_vulnerable_ports(
        self,
        target: str,
        ports: str | None = None,
    ) -> HostResult:
        """Escanea un host y evalúa puertos contra la base de vulnerabilidades IoT.

        Realiza un escaneo con detección de versión (-sV) y luego compara
        los puertos abiertos contra el mapa de vulnerabilidades conocidas.

        Args:
            target: IP o hostname del objetivo.
            ports: Rango de puertos (None = puertos por defecto).

        Returns:
            HostResult con open_ports y vulnerabilities poblados.
        """
        # Primero escanear puertos
        host_result = self.scan_host(target, ports=ports)

        if host_result.status not in ("up",):
            return host_result

        # Evaluar cada puerto abierto contra el mapa de vulnerabilidades
        for port_result in host_result.open_ports:
            if (
                port_result.state == "open"
                and port_result.port in _IOT_VULN_MAP
            ):
                service, risk, recommendation = _IOT_VULN_MAP[port_result.port]
                host_result.vulnerabilities.append(
                    VulnerablePort(
                        port=port_result.port,
                        service=service,
                        risk_level=risk,
                        recommendation=recommendation,
                    )
                )

        if host_result.vulnerabilities:
            log.warning(
                "⚠ %d vulnerabilidades detectadas en %s: %s",
                len(host_result.vulnerabilities),
                target,
                [v.port for v in host_result.vulnerabilities],
            )
        else:
            log.info("✓ Sin vulnerabilidades conocidas detectadas en %s", target)

        return host_result
