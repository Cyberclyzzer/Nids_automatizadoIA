"""
schemas.py — Modelos Pydantic para la API FastAPI del NIDS.

Define los esquemas de request/response tipados para todos los
endpoints REST y mensajes WebSocket.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


# ╔══════════════════════════════════════════════════════════════╗
# ║  STATUS                                                      ║
# ╚══════════════════════════════════════════════════════════════╝


class StatusResponse(BaseModel):
    """Respuesta de GET /api/status."""

    model_config = {"protected_namespaces": ()}

    status: str = Field(..., description="Estado general: 'online' o 'offline'")
    sniffer_active: bool = Field(..., description="Si el sniffer está capturando")
    total_flows: int = Field(0, description="Total de flujos procesados")
    total_threats: int = Field(0, description="Total de amenazas detectadas")
    total_normal: int = Field(0, description="Total de flujos normales")
    uptime_seconds: float = Field(0.0, description="Segundos desde el arranque del servidor")
    model_loaded: bool = Field(False, description="Si el pipeline ML está cargado")


# ╔══════════════════════════════════════════════════════════════╗
# ║  INCIDENTS                                                   ║
# ╚══════════════════════════════════════════════════════════════╝


class IncidentResponse(BaseModel):
    """Un incidente individual (flujo clasificado como amenaza)."""

    id: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    proto_name: str
    duration: float
    orig_bytes: int
    resp_bytes: int
    orig_pkts: int
    resp_pkts: int
    total_bytes: int = 0
    total_pkts: int = 0
    timestamp: str
    prediction: int
    label: str
    confidence: float
    is_threat: bool
    severity: str | None = None
    recommendation: str | None = None


class IncidentListResponse(BaseModel):
    """Respuesta paginada de GET /api/incidents."""

    incidents: list[IncidentResponse]
    page: int
    size: int
    total: int
    total_pages: int


# ╔══════════════════════════════════════════════════════════════╗
# ║  SCAN                                                        ║
# ╚══════════════════════════════════════════════════════════════╝


class ScanRequest(BaseModel):
    """Request de POST /api/scan."""

    target: str = Field(..., description="IP o subred a escanear (ej: '192.168.1.1' o '192.168.1.0/24')")
    ports: str | None = Field(None, description="Puertos a escanear (formato nmap). None usa catálogo IoT.")
    scan_type: str = Field("port_scan", description="Tipo de escaneo: 'port_scan' o 'ping_sweep'")


class ScanPortResult(BaseModel):
    """Resultado de un puerto escaneado."""

    port: int
    protocol: str
    state: str
    service: str
    version: str = ""
    product: str = ""
    risk: str
    description: str = ""


class ScanHostResult(BaseModel):
    """Resultado de un host escaneado."""

    ip: str
    hostname: str = ""
    state: str
    open_ports: list[ScanPortResult] = []
    risk_summary: dict[str, int] = {}


class ScanResponse(BaseModel):
    """Respuesta de POST /api/scan."""

    target: str
    status: str
    hosts: list[ScanHostResult] = []
    error: str | None = None


# ╔══════════════════════════════════════════════════════════════╗
# ║  SNIFFER CONTROL                                             ║
# ╚══════════════════════════════════════════════════════════════╝


class SnifferCommandResponse(BaseModel):
    """Respuesta de POST /api/sniffer/start y /api/sniffer/stop."""

    status: str = Field(..., description="'started', 'stopped', 'already_running', 'already_stopped', 'error'")
    message: str = Field(..., description="Mensaje descriptivo")
    sniffer_active: bool = Field(..., description="Estado actual del sniffer")


# ╔══════════════════════════════════════════════════════════════╗
# ║  WEBSOCKET MESSAGES                                          ║
# ╚══════════════════════════════════════════════════════════════╝


class AlertWSMessage(BaseModel):
    """Mensaje WebSocket de /ws/alerts — nueva alerta en tiempo real."""

    type: str = "alert"
    incident: IncidentResponse


class TelemetryWSMessage(BaseModel):
    """Mensaje WebSocket de /ws/telemetry — métricas del sistema."""

    type: str = "telemetry"
    sniffer_active: bool
    total_packets: int = 0
    active_flows: int = 0
    total_flows: int = 0
    total_threats: int = 0
    total_normal: int = 0
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
