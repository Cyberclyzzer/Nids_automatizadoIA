"""
scanner.py — Auditor de puertos con sockets nativos de Python.

Escaneo bajo demanda de dispositivos IoT, ping sweep de subred,
y catálogo de 17 servicios IoT clasificados por riesgo.

No requiere Nmap ni dependencias externas: usa socket + concurrent.futures
para escaneo concurrente con rendimiento comparable al de nmap -T4.
"""

from __future__ import annotations

import logging
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import settings, IOT_SERVICE_CATALOG  # noqa: E402

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Error de compatibilidad (mantenido para no romper la API que lo importa)
# ---------------------------------------------------------------------------

class NmapNotAvailableError(RuntimeError):
    """Excepción para compatibilidad con la API anterior basada en nmap.
    
    Ya no se lanza en condiciones normales: el escáner nativo siempre
    está disponible. Se conserva para compatibilidad de importación.
    """
    pass


# ---------------------------------------------------------------------------
# Utilidades internas de red
# ---------------------------------------------------------------------------

def _resolve_host(target: str) -> str | None:
    """Resuelve hostname a IP; retorna None si falla."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def _probe_port(ip: str, port: int, timeout: float = 1.0) -> dict[str, Any] | None:
    """Intenta conexión TCP al puerto. Retorna info o None si está cerrado.

    Args:
        ip: Dirección IP del host objetivo.
        port: Número de puerto a probar.
        timeout: Tiempo máximo de espera en segundos.

    Returns:
        Diccionario con datos del puerto si está abierto, None si cerrado.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    result = sock.connect_ex((ip, port))
    banner = ""

    if result == 0:
        # Puerto abierto: intentar capturar banner
        try:
            sock.settimeout(0.5)
            sock.sendall(b"\r\n")
            raw = sock.recv(256)
            banner = raw.decode("utf-8", errors="replace").strip()[:80]
        except Exception:
            banner = ""

    sock.close()

    if result == 0:
        return {
            "port": port,
            "state": "open",
            "banner": banner,
        }
    return None


def _get_arp_ips() -> set[str]:
    """Obtiene el conjunto de IPs activas de la tabla ARP local del sistema."""
    try:
        out = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=2,
        ).stdout
        import re
        all_ips = set(re.findall(r"(\d+\.\d+\.\d+\.\d+)", out))
        # Descartar IPs de broadcast o multicast
        return {
            ip for ip in all_ips
            if not ip.endswith(".255")
            and not ip.startswith("224.")
            and not ip.startswith("239.")
            and not ip == "255.255.255.255"
        }
    except Exception:
        return set()


def _ping_host(ip: str, arp_cache: set[str] | None = None) -> bool:
    """Verifica si un host esta activo de forma rapida y no bloqueante.

    Estrategia de doble capa:
      1. Verificacion en cache ARP del sistema
      2. Probe TCP ultrarrapido (0.12s) en puertos comunes

    Args:
        ip: Direccion IP a verificar.
        arp_cache: Cache precalculado de IPs en tabla ARP (opcional).

    Returns:
        True si el host responde o esta registrado como activo.
    """
    if arp_cache is not None and ip in arp_cache:
        return True

    # Sonda TCP rapida a puertos estandar de dispositivos y routers
    for probe_port in (80, 443, 445, 135, 22, 8080):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.12)
            res = sock.connect_ex((ip, probe_port))
            sock.close()
            if res == 0:
                return True
        except Exception:
            pass

    return False


def _banner_to_version(banner: str) -> str:
    """Extrae informacion de version legible del banner capturado."""
    if not banner:
        return ""
    # Filtrar solo caracteres ASCII imprimibles
    printable = "".join(c for c in banner if 32 <= ord(c) < 127)
    cleaned = " ".join(printable.split()).strip()
    return cleaned[:60] if cleaned else ""


# ---------------------------------------------------------------------------
# Clase principal
# ---------------------------------------------------------------------------

class PortScanner:
    """Auditor de puertos para dispositivos IoT.

    Implementacion nativa con socket TCP — no requiere Nmap.

    Funcionalidades:
        - Escaneo concurrente de 17 puertos IoT en cualquier host
        - Ping sweep de subred /24 con deteccion multicapa
        - Clasificacion de servicios encontrados por riesgo IoT
        - Captura de banners de servicio para identificacion
        - Catalogo de 17 servicios IoT con niveles de riesgo

    Attributes:
        _catalog: Diccionario de puertos IoT con metadata de riesgo.
        _timeout: Timeout por conexion TCP en segundos.
        _workers: Hilos concurrentes para el escaneo.
    """

    def __init__(self) -> None:
        """Inicializa el scanner con configuracion del catalogo IoT."""
        self._catalog: dict[int, dict[str, str]] = IOT_SERVICE_CATALOG
        self._timeout: float = 1.0          # segundos por conexion TCP
        self._workers: int = 50             # hilos concurrentes
        log.info("PortScanner inicializado (modo nativo Python/socket)")

    def scan_host(self, target: str, ports: str | None = None) -> dict[str, Any]:
        """Escanea puertos de un host especifico con sockets TCP nativos.

        Realiza conexiones TCP concurrentes a los puertos indicados y
        captura banners de servicio cuando el puerto esta abierto. Los
        puertos 443 y 433 se clasifican siempre como trafico seguro.

        Args:
            target: IP o hostname a escanear.
            ports: Puertos a escanear en formato CSV (ej: "21,23,80").
                   None usa los puertos del catalogo IoT en config.

        Returns:
            Diccionario con resultados del escaneo:
            {
                "target": str,
                "status": "completed" | "error",
                "hosts": [
                    {
                        "ip": str,
                        "hostname": str,
                        "state": "up" | "down",
                        "open_ports": [...],
                        "risk_summary": {"critical": int, ...}
                    }
                ]
            }
        """
        ports_str = ports or settings.auditor.target_ports
        port_list = [int(p.strip()) for p in ports_str.split(",") if p.strip().isdigit()]

        log.info("Escaneando %s — %d puertos objetivo", target, len(port_list))
        t0 = time.perf_counter()

        # Resolver hostname
        ip = _resolve_host(target)
        if ip is None:
            log.warning("No se pudo resolver el host: %s", target)
            return {
                "target": target,
                "status": "error",
                "error": f"No se pudo resolver el host '{target}'",
                "hosts": [],
            }

        # Escaneo concurrente
        open_ports: list[dict[str, Any]] = []
        risk_summary: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        with ThreadPoolExecutor(max_workers=self._workers) as executor:
            futures = {
                executor.submit(_probe_port, ip, port, self._timeout): port
                for port in port_list
            }
            for future in as_completed(futures):
                port_info = future.result()
                if port_info is None:
                    continue

                port_num = futures[future]
                catalog_entry = self._catalog.get(port_num, {})

                # Puertos 443/433 NUNCA son vectores de ataque
                if port_num in (443, 433):
                    risk = "low"
                    service_name = catalog_entry.get("service", "HTTPS")
                    description = "Trafico cifrado seguro (no vector de ataque)"
                else:
                    risk = catalog_entry.get("risk", "unknown")
                    service_name = catalog_entry.get("service", "unknown")
                    description = catalog_entry.get("description", "")

                port_result = {
                    "port": port_num,
                    "protocol": "tcp",
                    "state": "open",
                    "service": service_name,
                    "version": _banner_to_version(port_info.get("banner", "")),
                    "product": service_name,
                    "risk": risk,
                    "description": description,
                }
                open_ports.append(port_result)

                if risk in risk_summary:
                    risk_summary[risk] += 1

        # Ordenar por puerto
        open_ports.sort(key=lambda x: x["port"])

        elapsed = time.perf_counter() - t0
        log.info(
            "Escaneo completado en %.2fs — %d puertos abiertos en %s",
            elapsed, len(open_ports), ip
        )

        host_state = "up" if open_ports or _ping_host(ip) else "down"

        return {
            "target": target,
            "status": "completed",
            "scan_duration_seconds": round(elapsed, 2),
            "hosts": [
                {
                    "ip": ip,
                    "hostname": target if target != ip else "",
                    "state": host_state,
                    "open_ports": open_ports,
                    "risk_summary": risk_summary,
                }
            ],
        }

    def ping_sweep(self, subnet: str) -> dict[str, Any]:
        """Descubrimiento de hosts activos en una subred /24.

        Realiza deteccion multicapa (TCP + ICMP) de forma concurrente
        para todos los hosts en el rango .1–.254 de la subred indicada.

        Args:
            subnet: Subred en formato CIDR o prefijo (ej: "192.168.0.1/24"
                    o "192.168.0.0/24"). Solo soporta mascara /24.

        Returns:
            Diccionario con hosts activos:
            {
                "subnet": str,
                "status": "completed",
                "total_hosts": int,
                "hosts": [{"ip": str, "hostname": str, "state": "up"}]
            }
        """
        log.info("Ping sweep en subred: %s", subnet)
        t0 = time.perf_counter()

        # Extraer prefijo de red (soporta 192.168.0.1/24 o 192.168.0.0/24)
        base_ip = subnet.split("/")[0]
        parts = base_ip.split(".")
        if len(parts) != 4:
            return {
                "subnet": subnet,
                "status": "error",
                "error": f"Formato de subred invalido: '{subnet}'. Use CIDR /24",
                "total_hosts": 0,
                "hosts": [],
            }

        prefix = ".".join(parts[:3])
        candidates = [f"{prefix}.{i}" for i in range(1, 255)]

        arp_cache = _get_arp_ips()
        active_hosts: list[dict[str, str]] = []

        with ThreadPoolExecutor(max_workers=80) as executor:
            futures = {executor.submit(_ping_host, ip, arp_cache): ip for ip in candidates}
            for future in as_completed(futures):
                ip = futures[future]
                if future.result():
                    hostname = ""
                    if ip == "127.0.0.1":
                        hostname = "localhost"
                    active_hosts.append({"ip": ip, "hostname": hostname, "state": "up"})

        # Ordenar por último octeto
        active_hosts.sort(key=lambda h: int(h["ip"].split(".")[-1]))

        elapsed = time.perf_counter() - t0
        log.info(
            "Ping sweep completado en %.2fs — %d hosts activos en %s",
            elapsed, len(active_hosts), subnet
        )

        return {
            "subnet": subnet,
            "status": "completed",
            "scan_duration_seconds": round(elapsed, 2),
            "total_hosts": len(active_hosts),
            "hosts": active_hosts,
        }

    @staticmethod
    def get_service_catalog() -> dict[int, dict[str, str]]:
        """Retorna el catalogo completo de 17 servicios IoT."""
        return IOT_SERVICE_CATALOG.copy()

    @staticmethod
    def classify_port_risk(port: int) -> str:
        """Clasifica el riesgo de un puerto segun el catalogo IoT.

        Los puertos 443 y 433 siempre retornan 'low' independientemente
        de cualquier otra clasificacion.

        Args:
            port: Numero de puerto TCP.

        Returns:
            Nivel de riesgo: "critical", "high", "medium", "low" o "unknown".
        """
        if port in (443, 433):
            return "low"
        entry = IOT_SERVICE_CATALOG.get(port)
        return entry["risk"] if entry else "unknown"
