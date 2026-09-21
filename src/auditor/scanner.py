"""
scanner.py — Auditor de puertos con python-nmap.

Escaneo bajo demanda de dispositivos IoT, ping sweep de subred,
y catálogo de 17 servicios IoT clasificados por riesgo.

Maneja la ausencia de python-nmap / nmap binario sin tumbar el servidor
(RuntimeError controlable por la API → HTTP 503).
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import settings, IOT_SERVICE_CATALOG  # noqa: E402

log = logging.getLogger(__name__)


class NmapNotAvailableError(RuntimeError):
    """Excepción cuando python-nmap o el binario nmap no están disponibles."""
    pass


def _check_nmap_available() -> None:
    """Verifica que python-nmap y el binario nmap estén disponibles.

    Raises:
        NmapNotAvailableError: Si python-nmap no está instalado o nmap
            no se encuentra en el PATH del sistema.
    """
    try:
        import nmap  # noqa: F401
    except ImportError:
        raise NmapNotAvailableError(
            "python-nmap no está instalado. Ejecuta: pip install python-nmap"
        )

    try:
        scanner = nmap.PortScanner()
        # Intentar obtener la versión de nmap para verificar que el binario existe
        scanner.nmap_version()
    except nmap.PortScannerError:
        raise NmapNotAvailableError(
            "Binario nmap no encontrado en PATH. "
            "Descarga: https://nmap.org/download.html"
        )
    except Exception as e:
        raise NmapNotAvailableError(f"Error verificando nmap: {e}")


class PortScanner:
    """Auditor de puertos para dispositivos IoT.

    Funcionalidades:
        - Escaneo de puertos bajo demanda por IP
        - Ping sweep de subred para descubrimiento
        - Clasificación de servicios encontrados por riesgo IoT
        - Catálogo de 17 servicios IoT

    Raises:
        NmapNotAvailableError: Si nmap no está disponible al instanciar.
    """

    def __init__(self) -> None:
        """Inicializa el scanner verificando disponibilidad de nmap."""
        _check_nmap_available()
        import nmap
        self._scanner = nmap.PortScanner()
        self._catalog = IOT_SERVICE_CATALOG
        log.info("✅ PortScanner inicializado (nmap v%s)", ".".join(map(str, self._scanner.nmap_version())))

    def scan_host(self, target: str, ports: str | None = None) -> dict[str, Any]:
        """Escanea puertos de un host específico.

        Args:
            target: IP o hostname a escanear.
            ports: Puertos a escanear (formato nmap, ej: "21,23,80").
                   None usa los puertos del catálogo IoT.

        Returns:
            Diccionario con resultados del escaneo, servicios encontrados
            y clasificación de riesgo.
        """
        ports = ports or settings.auditor.target_ports
        nmap_args = settings.auditor.nmap_args

        log.info("🔍 Escaneando %s puertos=%s args='%s'", target, ports, nmap_args)

        try:
            self._scanner.scan(
                hosts=target,
                ports=ports,
                arguments=nmap_args,
                timeout=settings.auditor.scan_timeout,
            )
        except Exception as e:
            log.error("Error en escaneo nmap: %s", e)
            raise RuntimeError(f"Error escaneando {target}: {e}")

        results: dict[str, Any] = {
            "target": target,
            "status": "completed",
            "hosts": [],
        }

        for host in self._scanner.all_hosts():
            host_info: dict[str, Any] = {
                "ip": host,
                "hostname": self._scanner[host].hostname(),
                "state": self._scanner[host].state(),
                "open_ports": [],
                "risk_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            }

            for proto in self._scanner[host].all_protocols():
                ports_dict = self._scanner[host][proto]
                for port, port_info in ports_dict.items():
                    if port_info["state"] == "open":
                        catalog_entry = self._catalog.get(port, {})
                        risk = catalog_entry.get("risk", "unknown")
                        service_name = catalog_entry.get("service", port_info.get("name", "unknown"))

                        port_result = {
                            "port": port,
                            "protocol": proto,
                            "state": port_info["state"],
                            "service": service_name,
                            "version": port_info.get("version", ""),
                            "product": port_info.get("product", ""),
                            "risk": risk,
                            "description": catalog_entry.get("description", ""),
                        }
                        host_info["open_ports"].append(port_result)

                        if risk in host_info["risk_summary"]:
                            host_info["risk_summary"][risk] += 1

            results["hosts"].append(host_info)

        log.info("✅ Escaneo completado: %d hosts encontrados", len(results["hosts"]))
        return results

    def ping_sweep(self, subnet: str) -> dict[str, Any]:
        """Descubrimiento de hosts activos en una subred (ping sweep).

        Args:
            subnet: Subred en formato CIDR (ej: "192.168.1.0/24").

        Returns:
            Diccionario con hosts activos encontrados.
        """
        log.info("📡 Ping sweep en %s", subnet)

        try:
            self._scanner.scan(hosts=subnet, arguments="-sn")
        except Exception as e:
            log.error("Error en ping sweep: %s", e)
            raise RuntimeError(f"Error en ping sweep {subnet}: {e}")

        active_hosts = []
        for host in self._scanner.all_hosts():
            if self._scanner[host].state() == "up":
                active_hosts.append({
                    "ip": host,
                    "hostname": self._scanner[host].hostname(),
                    "state": "up",
                })

        result = {
            "subnet": subnet,
            "status": "completed",
            "total_hosts": len(active_hosts),
            "hosts": active_hosts,
        }

        log.info("✅ Ping sweep completado: %d hosts activos en %s", len(active_hosts), subnet)
        return result

    @staticmethod
    def get_service_catalog() -> dict[int, dict[str, str]]:
        """Retorna el catálogo completo de 17 servicios IoT."""
        return IOT_SERVICE_CATALOG.copy()

    @staticmethod
    def classify_port_risk(port: int) -> str:
        """Clasifica el riesgo de un puerto según el catálogo IoT.

        Args:
            port: Número de puerto.

        Returns:
            Nivel de riesgo: "critical", "high", "medium", "low" o "unknown".
        """
        entry = IOT_SERVICE_CATALOG.get(port)
        return entry["risk"] if entry else "unknown"
