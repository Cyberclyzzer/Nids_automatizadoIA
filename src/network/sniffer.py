"""
sniffer.py — Captura de tráfico de red con inferencia ML en tiempo real.

Utiliza Scapy para capturar paquetes en modo promiscuo, los agrupa en
flujos bidireccionales por 5-tuple (IP origen, IP destino, puerto origen,
puerto destino, protocolo), carga el pipeline ML y ejecuta predicción.

Vector de 7 features:
    duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts, total_bytes, total_pkts

Los resultados se escriben en 'data/flow_alerts.json' para consumo del
dashboard y la API FastAPI.

Uso:
    python capture.py                        # Captura real (admin + Npcap)
    python capture.py --simulate             # Simulación sin privilegios
    python capture.py --simulate -d 60       # Simulación por 60 segundos
    python -m src.network.sniffer --simulate
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

import joblib
import numpy as np

# ──────────────────────────────────────────────
# Resolución de rutas
# ──────────────────────────────────────────────

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import settings, IS_WINDOWS  # noqa: E402

log = logging.getLogger(__name__)


# ╔══════════════════════════════════════════════════════════════╗
# ║  ESTRUCTURAS DE DATOS                                        ║
# ╚══════════════════════════════════════════════════════════════╝


class FlowKey(NamedTuple):
    """Clave normalizada para identificar un flujo bidireccional (5-tuple)."""
    ip_lower: str
    ip_upper: str
    port_lower: int
    port_upper: int
    protocol: int

    @classmethod
    def from_packet_fields(
        cls, src_ip: str, dst_ip: str, src_port: int, dst_port: int, proto: int,
    ) -> "FlowKey":
        """Crea una FlowKey normalizada — A→B y B→A comparten misma clave."""
        if src_ip < dst_ip or (src_ip == dst_ip and src_port <= dst_port):
            return cls(src_ip, dst_ip, src_port, dst_port, proto)
        return cls(dst_ip, src_ip, dst_port, src_port, proto)


@dataclass
class FlowRecord:
    """Registro acumulativo de un flujo de red bidireccional."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int  # 6=TCP, 17=UDP
    start_time: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    orig_bytes: int = 0
    resp_bytes: int = 0
    orig_pkts: int = 0
    resp_pkts: int = 0

    @property
    def duration(self) -> float:
        """Duración del flujo en segundos."""
        return max(self.last_seen - self.start_time, 0.001)

    def update(self, pkt_len: int, is_forward: bool, timestamp: float) -> None:
        """Actualiza el flujo con datos de un nuevo paquete."""
        self.last_seen = timestamp
        if is_forward:
            self.orig_bytes += pkt_len
            self.orig_pkts += 1
        else:
            self.resp_bytes += pkt_len
            self.resp_pkts += 1

    def to_feature_vector(self) -> list[float]:
        """Convierte el flujo al vector de 7 features del pipeline.

        Features:
            0. duration     — duración del flujo (s)
            1. orig_bytes   — bytes enviados por el originador
            2. resp_bytes   — bytes enviados por el respondedor
            3. orig_pkts    — paquetes del originador
            4. resp_pkts    — paquetes del respondedor
            5. total_bytes  — orig_bytes + resp_bytes (derivada)
            6. total_pkts   — orig_pkts + resp_pkts  (derivada)
        """
        return [
            self.duration,
            float(self.orig_bytes),
            float(self.resp_bytes),
            float(self.orig_pkts),
            float(self.resp_pkts),
            float(self.orig_bytes + self.resp_bytes),  # total_bytes
            float(self.orig_pkts + self.resp_pkts),    # total_pkts
        ]

    def to_dict(self) -> dict:
        """Serializa el flujo a diccionario."""
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "proto_name": "TCP" if self.protocol == 6 else ("UDP" if self.protocol == 17 else "OTHER"),
            "duration": round(self.duration, 3),
            "orig_bytes": self.orig_bytes,
            "resp_bytes": self.resp_bytes,
            "orig_pkts": self.orig_pkts,
            "resp_pkts": self.resp_pkts,
            "total_bytes": self.orig_bytes + self.resp_bytes,
            "total_pkts": self.orig_pkts + self.resp_pkts,
        }


# ╔══════════════════════════════════════════════════════════════╗
# ║  AGREGADOR DE FLUJOS (Sliding Window)                        ║
# ╚══════════════════════════════════════════════════════════════╝


class FlowAggregator:
    """Agrupa paquetes en flujos bidireccionales con ventana deslizante.

    Thread-safe con Lock interno.
    """

    def __init__(self, flow_timeout: float | None = None) -> None:
        self._flows: dict[FlowKey, FlowRecord] = {}
        self._lock = threading.Lock()
        self._flow_timeout = flow_timeout or settings.sniffer.flow_timeout
        self._total_packets: int = 0

    @property
    def total_packets(self) -> int:
        return self._total_packets

    @property
    def active_flow_count(self) -> int:
        with self._lock:
            return len(self._flows)

    def process_packet(self, packet) -> None:
        """Procesa un paquete Scapy y actualiza o crea un flujo."""
        try:
            from scapy.layers.inet import IP, TCP, UDP
            from scapy.layers.l2 import Ether

            # Si el paquete viene crudo (Raw) sin parsear como Ethernet/IP, decodificar
            if not packet.haslayer(IP):
                if hasattr(packet, "load") and isinstance(packet.load, (bytes, bytearray)):
                    try:
                        decoded = Ether(packet.load)
                        if decoded.haslayer(IP):
                            packet = decoded
                    except Exception:
                        pass
                elif isinstance(packet, (bytes, bytearray)):
                    try:
                        decoded = Ether(packet)
                        if decoded.haslayer(IP):
                            packet = decoded
                    except Exception:
                        pass

            if not packet.haslayer(IP):
                return

            ip_layer = packet[IP]
            src_ip, dst_ip = ip_layer.src, ip_layer.dst
            proto = ip_layer.proto
            pkt_len = len(packet)
            timestamp = float(packet.time)

            src_port = dst_port = 0
            if packet.haslayer(TCP):
                src_port, dst_port = packet[TCP].sport, packet[TCP].dport
            elif packet.haslayer(UDP):
                src_port, dst_port = packet[UDP].sport, packet[UDP].dport

            key = FlowKey.from_packet_fields(src_ip, dst_ip, src_port, dst_port, proto)
            is_forward = (src_ip == key.ip_lower and src_port == key.port_lower)

            with self._lock:
                self._total_packets += 1
                if key in self._flows:
                    self._flows[key].update(pkt_len, is_forward, timestamp)
                else:
                    self._flows[key] = FlowRecord(
                        src_ip=src_ip, dst_ip=dst_ip,
                        src_port=src_port, dst_port=dst_port, protocol=proto,
                        start_time=timestamp, last_seen=timestamp,
                        orig_bytes=pkt_len if is_forward else 0,
                        resp_bytes=0 if is_forward else pkt_len,
                        orig_pkts=1 if is_forward else 0,
                        resp_pkts=0 if is_forward else 1,
                    )
        except Exception as e:
            log.debug("Error procesando paquete: %s", e)

    def flush_expired(self) -> list[FlowRecord]:
        """Extrae flujos inactivos que excedieron el timeout."""
        now = time.time()
        expired: list[FlowRecord] = []
        with self._lock:
            expired_keys = [
                k for k, f in self._flows.items()
                if (now - f.last_seen) > self._flow_timeout
            ]
            for key in expired_keys:
                expired.append(self._flows.pop(key))
        return expired

    def flush_all(self) -> list[FlowRecord]:
        """Extrae TODOS los flujos activos."""
        with self._lock:
            flows = list(self._flows.values())
            self._flows.clear()
        return flows


# ╔══════════════════════════════════════════════════════════════╗
# ║  MOTOR DE INFERENCIA ML                                      ║
# ╚══════════════════════════════════════════════════════════════╝


class MLPredictor:
    """Carga el pipeline ML completo y ejecuta inferencia sobre flujos.

    Soporta inferencia asíncrona mediante run_in_executor.
    """

    def __init__(self, model_path: Path | None = None) -> None:
        self.pipeline = None
        self.classes = {0: "Normal", 1: "Amenaza"}
        self._loaded = False
        self._load_model(model_path or settings.paths.trained_model)

    def _load_model(self, path: Path) -> None:
        """Carga el bundle del pipeline."""
        if not path.exists():
            log.error(" Modelo no encontrado: %s — Ejecuta: python train.py", path)
            return
        try:
            bundle = joblib.load(path)
            # Soportar formato nuevo (pipeline) y legado (classifier+scaler)
            if "pipeline" in bundle:
                self.pipeline = bundle["pipeline"]
            elif "classifier" in bundle:
                # Compatibilidad con modelos pre-pipeline
                self.pipeline = bundle["classifier"]
                self._scaler_legacy = bundle.get("scaler")
            self.classes = bundle.get("classes", self.classes)
            self._loaded = True
            log.info(" Pipeline ML cargado desde %s", path)
        except Exception as e:
            log.error(" Error cargando pipeline: %s", e)

    @property
    def is_loaded(self) -> bool:
        return self._loaded

    def predict(self, flow: FlowRecord) -> tuple[str, float, int]:
        """Ejecuta predicción sincrónica sobre un flujo.

        Returns:
            Tupla (etiqueta, confianza, predicción_numérica).
        """
        if not self._loaded:
            return ("Desconocido", 0.0, -1)
        try:
            features = np.array(flow.to_feature_vector()).reshape(1, -1)
            # Pipeline completo maneja limpieza + escalado + predicción
            prediction = self.pipeline.predict(features)[0]
            probabilities = self.pipeline.predict_proba(features)[0]
            confidence = float(np.max(probabilities))
            label = self.classes.get(int(prediction), "Desconocido")
            return (label, confidence, int(prediction))
        except Exception as e:
            log.error("Error en predicción: %s", e)
            return ("Error", 0.0, -1)

    async def predict_async(self, flow: FlowRecord) -> tuple[str, float, int]:
        """Ejecuta predicción de forma asíncrona (no bloqueante).

        Usa run_in_executor para no bloquear el event loop de FastAPI.
        """
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, self.predict, flow)


# ╔══════════════════════════════════════════════════════════════╗
# ║  ESCRITOR DE ALERTAS (JSON)                                  ║
# ╚══════════════════════════════════════════════════════════════╝


class AlertWriter:
    """Escribe alertas y flujos analizados a un archivo JSON compartido.

    El JSON es leído por el dashboard y la API FastAPI para mostrar datos
    en tiempo real. Thread-safe.
    """

    def __init__(self, path: Path | None = None, max_records: int = 500) -> None:
        self._path = path or settings.paths.alerts_json
        self._max_records = max_records
        self._lock = threading.Lock()
        self._records: list[dict] = []
        self._next_id: int = 1
        self._threat_seq: int = 0  # Contador monotónico de amenazas (nunca decrece)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._load_existing()

    def _load_existing(self) -> None:
        """Carga registros existentes del JSON."""
        try:
            if self._path.exists():
                with open(self._path, "r", encoding="utf-8") as f:
                    self._records = json.load(f).get("flows", [])
                if self._records:
                    max_id = max(r.get("id", 0) for r in self._records)
                    self._next_id = max_id + 1
                log.info("Cargados %d registros de %s", len(self._records), self._path)
        except (json.JSONDecodeError, KeyError):
            self._records = []
        except Exception:
            self._records = []

    def add_flow(self, flow: FlowRecord, label: str, confidence: float, prediction: int) -> dict:
        """Agrega un flujo analizado al registro.

        Persiste tanto en JSON (legacy) como en SQLite (nuevo).

        Returns:
            El registro creado (con id asignado).
        """
        # Puertos 443 (HTTPS) y 433 son tráfico seguro cifrado y no constituyen vector de ataque
        if flow.dst_port in (443, 433):
            prediction = 0
            label = "Normal"

        record = {
            "id": self._next_id,
            **flow.to_dict(),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "prediction": prediction,
            "label": label,
            "confidence": round(confidence, 4),
            "is_threat": prediction == 1,
        }

        if prediction == 1:
            record["severity"] = self._classify_severity(confidence, flow.dst_port)
            record["recommendation"] = self._get_recommendation(record["severity"], flow.src_ip, flow.dst_port)

        with self._lock:
            self._next_id += 1
            if prediction == 1:
                self._threat_seq += 1
            self._records.append(record)
            if len(self._records) > self._max_records:
                self._records = self._records[-self._max_records:]

        self._write_to_file()
        self._save_to_db(record)
        return record

    def _save_to_db(self, record: dict) -> None:
        """Persiste el registro en la base de datos SQLite."""
        try:
            from src.api.database import get_database
            db = get_database()
            db.add_incident(record)
        except Exception as e:
            log.debug("Error guardando en BD (puede no estar inicializada): %s", e)

    def get_incident(self, incident_id: int) -> dict | None:
        """Obtiene un incidente por su ID."""
        with self._lock:
            for r in self._records:
                if r.get("id") == incident_id:
                    return r
        return None

    def get_incidents(self, page: int = 1, size: int = 20) -> tuple[list[dict], int]:
        """Obtiene incidentes paginados (solo amenazas).

        Returns:
            Tupla (lista_de_incidentes, total_incidentes).
        """
        with self._lock:
            threats = [r for r in self._records if r.get("is_threat")]
        total = len(threats)
        start = (page - 1) * size
        end = start + size
        return threats[start:end], total

    def get_latest_threats(self, count: int) -> list[dict]:
        """Obtiene las últimas N amenazas detectadas (las más recientes).

        Args:
            count: Número de amenazas recientes a retornar.

        Returns:
            Lista de las últimas `count` amenazas.
        """
        with self._lock:
            threats = [r for r in self._records if r.get("is_threat")]
        if count >= len(threats):
            return threats
        return threats[-count:]

    @staticmethod
    def _classify_severity(confidence: float, dst_port: int) -> str:
        """Clasifica la severidad basándose en confianza y puerto.

        Reglas del documento:
            - confidence >= 0.95 AND puerto ∈ critical_ports → "critical"
            - confidence >= 0.90 OR  puerto ∈ critical_ports → "high"
            - confidence >= 0.75 OR  puerto ∈ high_ports     → "medium"
            - else → "low"
        """
        critical_ports = {23, 445, 502, 3389, 5900}
        high_ports = {21, 135, 139, 1433, 1883, 1900, 3306}

        # Puertos 443 (HTTPS) y 433 son tráfico seguro cifrado y no constituyen vector de ataque
        if dst_port in (443, 433):
            return "low"

        if confidence >= 0.95 and dst_port in critical_ports:
            return "critical"
        elif confidence >= 0.90 or dst_port in critical_ports:
            return "high"
        elif confidence >= 0.75 or dst_port in high_ports:
            return "medium"
        return "low"

    @staticmethod
    def _get_recommendation(severity: str, src_ip: str, dst_port: int) -> str:
        """Genera recomendación de acción correctiva graduada por severidad.

        Acciones graduales:
            - low      → Monitoreo pasivo
            - medium   → Alerta + restricción de acceso
            - high     → Bloqueo de puerto + notificación
            - critical → Aislamiento de red + cambio de credenciales
        """
        from config import IOT_SERVICE_CATALOG

        service_info = IOT_SERVICE_CATALOG.get(dst_port, {})
        service_name = service_info.get("service", f"Puerto {dst_port}")

        # Mitigación específica por puerto
        port_mitigations: dict[int, str] = {
            23:   f"Desactivar {service_name} y usar SSH (puerto 22) como alternativa cifrada",
            445:  f"Deshabilitar {service_name} si no es necesario; parchear MS17-010 y restringir acceso",
            502:  f"Aislar tráfico {service_name} en VLAN dedicada; aplicar whitelist de IPs",
            3389: f"Desactivar {service_name} o restringir con VPN; habilitar NLA (Network Level Auth)",
            5900: f"Desactivar {service_name} o migrar a solución cifrada; cambiar contraseña",
            21:   f"Migrar de {service_name} a SFTP/SCP; si es necesario, usar FTPS",
            1883: f"Habilitar TLS en {service_name}; configurar autenticación con usuario/contraseña",
            1900: f"Deshabilitar {service_name} en dispositivos IoT expuestos a Internet",
            3306: f"Restringir acceso a {service_name} por IP; usar túnel SSH",
            433:  f"Tráfico seguro {service_name}. No se considera vector de ataque",
            443:  f"Tráfico seguro {service_name}. No se considera vector de ataque; mantener certificado TLS válido",
        }

        port_action = port_mitigations.get(dst_port, f"Revisar necesidad de {service_name} en la red")

        # Acción graduada por severidad
        severity_actions: dict[str, str] = {
            "low":      f"MONITOREO: Registrar y observar tráfico de {src_ip}. {port_action}",
            "medium":   f"ALERTA: Restringir acceso de {src_ip} al puerto {dst_port}. {port_action}",
            "high":     f"BLOQUEO: Bloquear {src_ip} en firewall y notificar al administrador. {port_action}",
            "critical": f"AISLAMIENTO: Aislar dispositivo {src_ip} de la red inmediatamente. Cambiar credenciales de todos los servicios expuestos. {port_action}",
        }

        return severity_actions.get(severity, port_action)

    def _write_to_file(self) -> None:
        """Persiste los registros al archivo JSON."""
        try:
            with self._lock:
                data = {
                    "last_updated": datetime.now(timezone.utc).isoformat(),
                    "total_flows": len(self._records),
                    "total_threats": sum(1 for r in self._records if r.get("is_threat")),
                    "unique_ips": len(
                        {r["src_ip"] for r in self._records} | {r["dst_ip"] for r in self._records}
                    ),
                    "flows": self._records,
                }
            with open(self._path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
        except Exception as e:
            log.error("Error escribiendo alertas: %s", e)

    @property
    def threat_seq(self) -> int:
        """Contador monotónico de amenazas detectadas (nunca decrece)."""
        with self._lock:
            return self._threat_seq

    @property
    def stats(self) -> dict:
        with self._lock:
            return {
                "total_flows": len(self._records),
                "total_threats": sum(1 for r in self._records if r.get("is_threat")),
                "total_normal": sum(1 for r in self._records if not r.get("is_threat")),
            }


# ╔══════════════════════════════════════════════════════════════╗
# ║  CAPTURA REAL (Scapy)                                        ║
# ╚══════════════════════════════════════════════════════════════╝

# Bandera global de estado del sniffer (thread-safe Event)
sniffer_active = threading.Event()


def check_scapy_available() -> tuple[bool, str]:
    """Verifica si Scapy está disponible sin tumbar el proceso.

    Returns:
        Tupla (disponible: bool, mensaje: str).
    """
    try:
        import scapy.all  # noqa: F401
        return True, "Scapy disponible"
    except ImportError:
        return False, "Scapy no está instalado. Ejecuta: pip install scapy"


def run_real_sniffer(predictor: MLPredictor, writer: AlertWriter, duration: int = 0) -> None:
    """Captura tráfico real con Scapy + inferencia ML.

    Activa sniffer_active DESPUÉS de que Scapy inicie con éxito.
    """
    available, msg = check_scapy_available()
    if not available:
        log.error(" %s", msg)
        log.info(" Usa --simulate para ejecutar sin Scapy")
        sys.exit(1)

    from scapy.sendrecv import AsyncSniffer
    from scapy.config import conf as scapy_conf

    # Forzar modo promiscuo
    scapy_conf.sniff_promisc = settings.sniffer.promiscuous

    if IS_WINDOWS:
        try:
            from scapy.arch.windows import get_windows_if_list
            if not get_windows_if_list():
                log.error(" Npcap no detectado. Descarga: https://npcap.com/")
                sys.exit(1)
        except Exception as e:
            log.error(" Error verificando Npcap: %s", e)
            sys.exit(1)

    aggregator = FlowAggregator()
    running = threading.Event()
    running.set()

    def flush_loop():
        last_heartbeat = time.time()
        while running.is_set():
            time.sleep(settings.sniffer.flush_interval)
            try:
                expired = aggregator.flush_expired()
                for flow in expired:
                    label, confidence, pred = predictor.predict(flow)
                    writer.add_flow(flow, label, confidence, pred)
                    if pred == 1:
                        log.warning(
                            " AMENAZA: %s → %s:%d (confianza: %.1f%%)",
                            flow.src_ip, flow.dst_ip, flow.dst_port, confidence * 100,
                        )
                    else:
                        log.info(
                            " NORMAL:  %s → %s:%d [%s] (confianza: %.1f%%)",
                            flow.src_ip, flow.dst_ip, flow.dst_port, flow.to_dict()["proto_name"], confidence * 100,
                        )

                now = time.time()
                if now - last_heartbeat >= 5.0:
                    last_heartbeat = now
                    log.info(
                        " [Escuchando] Paquetes: %d │ Flujos activos: %d │ Flujos guardados: %d",
                        aggregator.total_packets,
                        aggregator.active_flow_count,
                        writer.stats["total_flows"],
                    )
            except Exception as e:
                log.error("Error en flush loop: %s", e)

    flush_thread = threading.Thread(target=flush_loop, daemon=True, name="flow-flush")
    flush_thread.start()

    sniffer_kwargs = {"prn": aggregator.process_packet, "store": False}
    if settings.sniffer.bpf_filter:
        sniffer_kwargs["filter"] = settings.sniffer.bpf_filter
    if settings.sniffer.interface:
        sniffer_kwargs["iface"] = settings.sniffer.interface

    log.info(" Iniciando captura en interfaz predeterminada...")
    log.info(" Consejo: Abre páginas web o ejecuta 'ping google.com' para generar tráfico.")
    log.info("⏹ Presiona Ctrl+C para detener.")
    sniffer = AsyncSniffer(**sniffer_kwargs)

    try:
        sniffer.start()
        # Bandera se activa DESPUÉS de que Scapy inicie con éxito
        sniffer_active.set()
        log.info(" Sniffer activo (sniffer_active=True)")
    except Exception as e:
        log.error(" Error iniciando Scapy: %s", e)
        # sniffer_active NO se activa si Scapy falla al arrancar
        return

    try:
        if duration > 0:
            time.sleep(duration)
        else:
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        log.info("\n⏹ Deteniendo captura ...")
    finally:
        sniffer_active.clear()
        running.clear()
        try:
            sniffer.stop()
        except Exception:
            pass
        for flow in aggregator.flush_all():
            label, confidence, pred = predictor.predict(flow)
            writer.add_flow(flow, label, confidence, pred)
            if pred == 1:
                log.warning(
                    " AMENAZA: %s → %s:%d (confianza: %.1f%%)",
                    flow.src_ip, flow.dst_ip, flow.dst_port, confidence * 100,
                )
            else:
                log.info(
                    " NORMAL:  %s → %s:%d [%s] (confianza: %.1f%%)",
                    flow.src_ip, flow.dst_ip, flow.dst_port, flow.to_dict()["proto_name"], confidence * 100,
                )

        stats = writer.stats
        log.info(" Resumen final: %d flujos procesados (%d amenazas, %d normales)", 
                 stats["total_flows"], stats["total_threats"], stats["total_normal"])


# ╔══════════════════════════════════════════════════════════════╗
# ║  MODO SIMULACIÓN                                             ║
# ╚══════════════════════════════════════════════════════════════╝


def run_simulation(predictor: MLPredictor, writer: AlertWriter, duration: int = 60) -> None:
    """Genera flujos sintéticos para demostración sin Scapy."""
    rng = np.random.RandomState(int(time.time()) % 2**31)

    local_ips = [
        "192.168.1.1", "192.168.1.10", "192.168.1.15", "192.168.1.20",
        "192.168.1.30", "192.168.1.50", "192.168.1.100", "192.168.1.150",
    ]
    external_ips = [
        "8.8.8.8", "1.1.1.1", "142.250.80.46", "151.101.1.140",
        "104.16.132.229", "13.107.42.14", "52.96.166.18", "185.199.108.153",
    ]
    suspicious_ips = [
        "45.33.32.156", "103.224.182.250", "185.220.101.46",
        "94.102.49.190", "198.51.100.1", "203.0.113.50",
    ]
    normal_ports = [80, 443, 53, 8080, 993, 587, 5353]
    suspicious_ports = [23, 445, 1883, 3389, 5900, 4444, 6667, 31337]

    log.info(" Simulación iniciada (duración: %d s)", duration)
    sniffer_active.set()  # Marcar como activo para la API
    start_time = time.time()
    flow_count = 0

    try:
        while (time.time() - start_time) < duration:
            is_suspicious = rng.random() < 0.20

            if is_suspicious:
                src_ip = rng.choice(suspicious_ips)
                dst_ip = rng.choice(local_ips)
                dst_port = int(rng.choice(suspicious_ports))
                proto = int(rng.choice([6, 17]))
                flow = FlowRecord(
                    src_ip=src_ip, dst_ip=dst_ip,
                    src_port=int(rng.randint(1024, 65535)), dst_port=dst_port,
                    protocol=proto,
                    start_time=time.time() - rng.exponential(120),
                    last_seen=time.time(),
                    orig_bytes=int(rng.randint(1000, 50000)),
                    resp_bytes=int(rng.randint(500, 30000)),
                    orig_pkts=int(rng.randint(20, 500)),
                    resp_pkts=int(rng.randint(10, 200)),
                )
            else:
                src_ip = rng.choice(local_ips)
                dst_ip = rng.choice(external_ips)
                dst_port = int(rng.choice(normal_ports))
                flow = FlowRecord(
                    src_ip=src_ip, dst_ip=dst_ip,
                    src_port=int(rng.randint(49152, 65535)), dst_port=dst_port,
                    protocol=6,
                    start_time=time.time() - rng.exponential(5),
                    last_seen=time.time(),
                    orig_bytes=int(rng.randint(40, 1500)),
                    resp_bytes=int(rng.randint(40, 5000)),
                    orig_pkts=int(rng.randint(1, 20)),
                    resp_pkts=int(rng.randint(1, 30)),
                )

            label, confidence, pred = predictor.predict(flow)
            writer.add_flow(flow, label, confidence, pred)
            flow_count += 1

            if pred == 1:
                log.warning(
                    " AMENAZA: %s → %s:%d [confianza: %.1f%%]",
                    flow.src_ip, flow.dst_ip, flow.dst_port, confidence * 100,
                )
            elif flow_count % 10 == 0:
                log.info(" %d flujos | Amenazas: %d", flow_count, writer.stats["total_threats"])

            time.sleep(rng.uniform(0.5, 2.0))
    except KeyboardInterrupt:
        log.info("\n⏹ Simulación detenida")
    finally:
        sniffer_active.clear()

    stats = writer.stats
    log.info(
        " Resumen: %d flujos, %d amenazas, %d normales",
        stats["total_flows"], stats["total_threats"], stats["total_normal"],
    )
    log.info(" Resultados: %s", settings.paths.alerts_json)


# ╔══════════════════════════════════════════════════════════════╗
# ║  PUNTO DE ENTRADA                                            ║
# ╚══════════════════════════════════════════════════════════════╝


def main() -> None:
    """Punto de entrada del sniffer."""
    parser = argparse.ArgumentParser(
        description="NIDS — Captura de tráfico con inferencia ML",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  python capture.py                       # Captura real (requiere admin)
  python capture.py --simulate            # Modo simulación
  python capture.py --simulate -d 120     # Simulación por 2 minutos
        """,
    )
    parser.add_argument("--simulate", "-s", action="store_true", help="Modo simulación")
    parser.add_argument("--duration", "-d", type=int, default=0, help="Duración en segundos")
    parser.add_argument("--model", "-m", type=str, default=None, help="Ruta al modelo .joblib")
    args = parser.parse_args()

    log.info("=" * 60)
    log.info("  NIDS — Sniffer de Tráfico de Red")
    log.info("  Features: 7 (duration, orig/resp bytes/pkts, total bytes/pkts)")
    log.info("=" * 60)

    model_path = Path(args.model) if args.model else None
    predictor = MLPredictor(model_path)
    if not predictor.is_loaded:
        log.error("Sin modelo ML. Ejecuta: python train.py")
        sys.exit(1)

    writer = AlertWriter()

    if args.simulate:
        run_simulation(predictor, writer, duration=args.duration or 60)
    else:
        run_real_sniffer(predictor, writer, duration=args.duration)


if __name__ == "__main__":
    main()
