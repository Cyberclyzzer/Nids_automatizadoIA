"""
sniffer.py — Motor de captura de paquetes y agregación de flujos de red.

Implementa un sniffer multiplataforma (Windows/Linux) con Scapy y un
agregador Sliding Window que agrupa paquetes individuales en flujos
bidireccionales (5-tuple) para alimentar al modelo ML.

Arquitectura:
    Scapy AsyncSniffer → callback → FlowAggregator → Queue → Backend

El agregador es thread-safe y no bloquea el hilo principal.
"""

from __future__ import annotations

import sys
import time
import asyncio
import logging
import threading
from dataclasses import dataclass, field
from typing import NamedTuple, Callable

from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import settings, IS_WINDOWS  # noqa: E402

log = logging.getLogger(__name__)


# ╔══════════════════════════════════════════════════════════════╗
# ║  ESTRUCTURAS DE DATOS                                        ║
# ╚══════════════════════════════════════════════════════════════╝


class FlowKey(NamedTuple):
    """Clave única para identificar un flujo bidireccional.

    Se normaliza ordenando IPs y puertos para que A→B y B→A
    compartan la misma clave.
    """

    ip_lower: str
    ip_upper: str
    port_lower: int
    port_upper: int
    protocol: int

    @classmethod
    def from_packet_fields(
        cls,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: int,
    ) -> "FlowKey":
        """Crea una FlowKey normalizada a partir de los campos de un paquete."""
        if src_ip < dst_ip or (src_ip == dst_ip and src_port <= dst_port):
            return cls(src_ip, dst_ip, src_port, dst_port, proto)
        return cls(dst_ip, src_ip, dst_port, src_port, proto)


@dataclass
class FlowRecord:
    """Registro acumulativo de un flujo de red bidireccional.

    Almacena estadísticas agregadas que se convierten en el vector
    de features para el modelo ML.
    """

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    start_time: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    orig_bytes: int = 0
    resp_bytes: int = 0
    orig_pkts: int = 0
    resp_pkts: int = 0

    @property
    def duration(self) -> float:
        """Duración del flujo en segundos."""
        return max(self.last_seen - self.start_time, 0.0)

    def update(
        self,
        pkt_len: int,
        is_forward: bool,
        timestamp: float,
    ) -> None:
        """Actualiza el flujo con datos de un nuevo paquete.

        Args:
            pkt_len: Tamaño del paquete en bytes.
            is_forward: True si el paquete va en la dirección src→dst original.
            timestamp: Marca de tiempo del paquete.
        """
        self.last_seen = timestamp
        if is_forward:
            self.orig_bytes += pkt_len
            self.orig_pkts += 1
        else:
            self.resp_bytes += pkt_len
            self.resp_pkts += 1

    def to_feature_vector(self) -> list[float]:
        """Convierte el flujo en un vector de features para el modelo ML.

        El orden debe coincidir con settings.ml.feature_columns:
        [duration, orig_bytes, resp_bytes, orig_pkts,
         orig_ip_bytes, resp_pkts, resp_ip_bytes]
        """
        return [
            self.duration,
            float(self.orig_bytes),
            float(self.resp_bytes),
            float(self.orig_pkts),
            float(self.orig_bytes),   # orig_ip_bytes ≈ orig_bytes (capa IP)
            float(self.resp_pkts),
            float(self.resp_bytes),   # resp_ip_bytes ≈ resp_bytes (capa IP)
        ]

    def to_dict(self) -> dict:
        """Serializa el flujo a diccionario para la API."""
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "duration": round(self.duration, 3),
            "orig_bytes": self.orig_bytes,
            "resp_bytes": self.resp_bytes,
            "orig_pkts": self.orig_pkts,
            "resp_pkts": self.resp_pkts,
            "start_time": self.start_time,
            "last_seen": self.last_seen,
        }


# ╔══════════════════════════════════════════════════════════════╗
# ║  AGREGADOR DE FLUJOS (Sliding Window)                        ║
# ╚══════════════════════════════════════════════════════════════╝


class FlowAggregator:
    """Agrupa paquetes individuales en flujos bidireccionales.

    Utiliza una ventana deslizante basada en tiempo para determinar
    cuándo un flujo se considera terminado (inactivo por más de
    `flow_timeout` segundos).

    Es thread-safe gracias a un Lock interno.
    """

    def __init__(self, flow_timeout: float | None = None) -> None:
        self._flows: dict[FlowKey, FlowRecord] = {}
        self._lock = threading.Lock()
        self._flow_timeout = flow_timeout or settings.sniffer.flow_timeout
        self._total_packets: int = 0

    @property
    def active_flow_count(self) -> int:
        """Número de flujos activos actualmente."""
        with self._lock:
            return len(self._flows)

    @property
    def total_packets(self) -> int:
        """Total de paquetes procesados desde el inicio."""
        return self._total_packets

    def process_packet(self, packet) -> None:
        """Procesa un paquete Scapy y actualiza o crea un flujo.

        Extrae la 5-tuple (src_ip, dst_ip, src_port, dst_port, proto)
        y actualiza el FlowRecord correspondiente.

        Args:
            packet: Paquete Scapy con capa IP.
        """
        try:
            # Importar aquí para evitar problemas de import circular
            from scapy.layers.inet import IP, TCP, UDP

            if not packet.haslayer(IP):
                return

            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            proto = ip_layer.proto
            pkt_len = len(packet)
            timestamp = float(packet.time)

            # Extraer puertos si TCP/UDP
            src_port = 0
            dst_port = 0
            if packet.haslayer(TCP):
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
            elif packet.haslayer(UDP):
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport

            # Crear clave normalizada
            key = FlowKey.from_packet_fields(
                src_ip, dst_ip, src_port, dst_port, proto
            )

            # Determinar dirección
            is_forward = src_ip == key.ip_lower and src_port == key.port_lower

            with self._lock:
                self._total_packets += 1
                if key in self._flows:
                    self._flows[key].update(pkt_len, is_forward, timestamp)
                else:
                    self._flows[key] = FlowRecord(
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=src_port,
                        dst_port=dst_port,
                        protocol=proto,
                        start_time=timestamp,
                        last_seen=timestamp,
                        orig_bytes=pkt_len if is_forward else 0,
                        resp_bytes=0 if is_forward else pkt_len,
                        orig_pkts=1 if is_forward else 0,
                        resp_pkts=0 if is_forward else 1,
                    )
        except Exception as e:
            log.debug("Error procesando paquete: %s", e)

    def flush_expired(self, timeout: float | None = None) -> list[FlowRecord]:
        """Recolecta flujos inactivos que excedieron el timeout.

        Este método implementa la ventana deslizante: los flujos que no
        han recibido un paquete en más de `timeout` segundos se consideran
        terminados y se extraen del diccionario.

        Args:
            timeout: Segundos de inactividad. Por defecto usa flow_timeout.

        Returns:
            Lista de FlowRecords expirados, listos para inferencia.
        """
        timeout = timeout or self._flow_timeout
        now = time.time()
        expired: list[FlowRecord] = []

        with self._lock:
            expired_keys = [
                key
                for key, flow in self._flows.items()
                if (now - flow.last_seen) > timeout
            ]
            for key in expired_keys:
                expired.append(self._flows.pop(key))

        if expired:
            log.debug(
                "Flujos expirados: %d (activos restantes: %d)",
                len(expired),
                self.active_flow_count,
            )
        return expired

    def flush_all(self) -> list[FlowRecord]:
        """Extrae TODOS los flujos activos (usado al detener el sniffer)."""
        with self._lock:
            flows = list(self._flows.values())
            self._flows.clear()
        log.info("Flush total: %d flujos extraídos", len(flows))
        return flows


# ╔══════════════════════════════════════════════════════════════╗
# ║  SNIFFER DE PAQUETES                                         ║
# ╚══════════════════════════════════════════════════════════════╝


def _check_npcap_windows() -> bool:
    """Verifica si Npcap está instalado en Windows.

    Returns:
        True si Npcap está disponible.
    """
    if not IS_WINDOWS:
        return True
    try:
        from scapy.arch.windows import get_windows_if_list

        ifaces = get_windows_if_list()
        if not ifaces:
            log.error(
                "No se detectaron interfaces de red. "
                "¿Está Npcap instalado? Descárgalo de: https://npcap.com/"
            )
            return False
        log.info("Npcap detectado: %d interfaces disponibles", len(ifaces))
        return True
    except Exception as e:
        log.error("Error verificando Npcap: %s", e)
        return False


def _get_default_interface() -> str | None:
    """Detecta la interfaz de red por defecto del sistema.

    En Windows usa get_windows_if_list(), en Linux usa conf.iface de Scapy.

    Returns:
        Nombre de la interfaz o None si no se puede determinar.
    """
    try:
        if IS_WINDOWS:
            from scapy.arch.windows import get_windows_if_list

            ifaces = get_windows_if_list()
            if ifaces:
                # Preferir interfaces con IP asignada
                for iface in ifaces:
                    ips = iface.get("ips", [])
                    if ips and any(
                        ip not in ("0.0.0.0", "127.0.0.1") for ip in ips
                    ):
                        name = iface.get("name", "")
                        log.info("Interfaz auto-detectada (Windows): %s", name)
                        return name
                return ifaces[0].get("name")
        else:
            from scapy.config import conf

            iface = str(conf.iface)
            log.info("Interfaz auto-detectada (Linux): %s", iface)
            return iface
    except Exception as e:
        log.warning("No se pudo auto-detectar la interfaz: %s", e)
    return None


class PacketSniffer:
    """Sniffer de paquetes multiplataforma basado en Scapy.

    Captura paquetes en un hilo separado (AsyncSniffer), los agrupa
    en flujos bidireccionales mediante FlowAggregator, y envía los
    flujos maduros a una cola asyncio para que el backend los procese.

    Uso:
        sniffer = PacketSniffer(flow_queue=my_async_queue)
        sniffer.start()
        ...
        sniffer.stop()
    """

    def __init__(
        self,
        flow_queue: asyncio.Queue | None = None,
        interface: str | None = None,
        on_flow_ready: Callable[[FlowRecord], None] | None = None,
    ) -> None:
        """Inicializa el sniffer.

        Args:
            flow_queue: Cola asyncio donde se envían los flujos maduros.
            interface: Interfaz de red. None = autodetección.
            on_flow_ready: Callback síncrono opcional para cada flujo maduro.
        """
        self._interface = interface or settings.sniffer.interface
        self._flow_queue = flow_queue
        self._on_flow_ready = on_flow_ready
        self._aggregator = FlowAggregator()
        self._async_sniffer = None
        self._flush_thread: threading.Thread | None = None
        self._running = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None

        # Estadísticas
        self.flows_exported: int = 0

    @property
    def is_running(self) -> bool:
        """True si el sniffer está activo."""
        return self._running.is_set()

    @property
    def stats(self) -> dict:
        """Estadísticas actuales del sniffer."""
        return {
            "is_running": self.is_running,
            "total_packets": self._aggregator.total_packets,
            "active_flows": self._aggregator.active_flow_count,
            "flows_exported": self.flows_exported,
            "interface": self._interface or "auto",
        }

    def start(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        """Inicia la captura de paquetes.

        Args:
            loop: Event loop asyncio para encolar flujos. Si se provee
                  flow_queue, este parámetro es necesario.

        Raises:
            RuntimeError: Si Npcap no está instalado (Windows).
        """
        if self.is_running:
            log.warning("El sniffer ya está corriendo")
            return

        # Verificar Npcap en Windows
        if IS_WINDOWS and not _check_npcap_windows():
            raise RuntimeError(
                "Npcap no está instalado. El sniffer no puede iniciar en Windows "
                "sin Npcap. Descárgalo de: https://npcap.com/"
            )

        # Autodetectar interfaz si es necesario
        if not self._interface:
            self._interface = _get_default_interface()
            if not self._interface:
                log.warning(
                    "No se pudo detectar interfaz de red. "
                    "Scapy usará la interfaz por defecto."
                )

        self._loop = loop
        self._running.set()

        # Iniciar AsyncSniffer de Scapy
        from scapy.sendrecv import AsyncSniffer

        sniffer_kwargs = {
            "prn": self._on_packet,
            "store": False,
        }
        if self._interface:
            sniffer_kwargs["iface"] = self._interface
        if settings.sniffer.bpf_filter:
            sniffer_kwargs["filter"] = settings.sniffer.bpf_filter

        self._async_sniffer = AsyncSniffer(**sniffer_kwargs)
        self._async_sniffer.start()

        # Hilo periódico para flush de flujos expirados
        self._flush_thread = threading.Thread(
            target=self._flush_loop,
            name="flow-flush",
            daemon=True,
        )
        self._flush_thread.start()

        log.info(
            "Sniffer iniciado en interfaz '%s' (filtro: %s)",
            self._interface or "default",
            settings.sniffer.bpf_filter or "ninguno",
        )

    def stop(self) -> list[FlowRecord]:
        """Detiene la captura y retorna los flujos restantes.

        Returns:
            Lista de FlowRecords que aún estaban activos.
        """
        if not self.is_running:
            log.warning("El sniffer no está corriendo")
            return []

        self._running.clear()

        # Detener AsyncSniffer
        if self._async_sniffer:
            try:
                self._async_sniffer.stop()
            except Exception as e:
                log.debug("Error deteniendo AsyncSniffer: %s", e)
            self._async_sniffer = None

        # Esperar al hilo de flush
        if self._flush_thread and self._flush_thread.is_alive():
            self._flush_thread.join(timeout=5.0)

        # Flush final
        remaining = self._aggregator.flush_all()
        for flow in remaining:
            self._dispatch_flow(flow)

        log.info(
            "Sniffer detenido. Paquetes totales: %d, Flujos exportados: %d",
            self._aggregator.total_packets,
            self.flows_exported,
        )
        return remaining

    def _on_packet(self, packet) -> None:
        """Callback invocado por Scapy para cada paquete capturado."""
        self._aggregator.process_packet(packet)

    def _flush_loop(self) -> None:
        """Hilo que periódicamente extrae flujos expirados."""
        interval = settings.sniffer.flush_interval
        while self._running.is_set():
            time.sleep(interval)
            try:
                expired = self._aggregator.flush_expired()
                for flow in expired:
                    self._dispatch_flow(flow)
            except Exception as e:
                log.error("Error en flush loop: %s", e)

    def _dispatch_flow(self, flow: FlowRecord) -> None:
        """Envía un flujo maduro a la cola asyncio y/o al callback."""
        self.flows_exported += 1

        # Callback síncrono
        if self._on_flow_ready:
            try:
                self._on_flow_ready(flow)
            except Exception as e:
                log.error("Error en on_flow_ready callback: %s", e)

        # Cola asyncio (thread-safe)
        if self._flow_queue and self._loop:
            try:
                self._loop.call_soon_threadsafe(
                    self._flow_queue.put_nowait, flow
                )
            except Exception as e:
                log.debug("Error encolando flujo: %s", e)
