"""
main.py — Servidor FastAPI del NIDS.

Endpoints REST:
    GET  /api/status              — Estado del sistema
    GET  /api/incidents           — Incidentes paginados (con filtro)
    GET  /api/incidents/{id}      — Incidente individual
    GET  /api/incidents/export    — Exportar incidentes (CSV)
    GET  /api/stats               — Estadísticas para dashboard analítico
    POST /api/scan                — Escaneo nmap bajo demanda
    POST /api/sniffer/start       — Iniciar captura
    POST /api/sniffer/stop        — Detener captura

Auth:
    POST /api/auth/register       — Registro de usuario
    POST /api/auth/login          — Login (retorna JWT)
    GET  /api/auth/me             — Perfil del usuario autenticado

WebSockets:
    WS   /ws/alerts               — Stream de alertas en tiempo real
    WS   /ws/telemetry            — Stream de métricas del sistema
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import math
import sys
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import settings  # noqa: E402
from src.api.schemas import (  # noqa: E402
    StatusResponse,
    IncidentResponse,
    IncidentListResponse,
    ScanRequest,
    ScanResponse,
    ScanHostResult,
    ScanPortResult,
    SnifferCommandResponse,
    TelemetryWSMessage,
)
from src.api.deps import (  # noqa: E402
    get_aggregator,
    get_predictor,
    get_writer,
    get_uptime,
)
from src.api.database import get_database  # noqa: E402
from src.api.auth import router as auth_router  # noqa: E402
from src.network.sniffer import sniffer_active, check_scapy_available  # noqa: E402

log = logging.getLogger(__name__)

# ╔══════════════════════════════════════════════════════════════╗
# ║  APP FASTAPI                                                 ║
# ╚══════════════════════════════════════════════════════════════╝

app = FastAPI(
    title="NIDS — Network Intrusion Detection System",
    description="API REST para el Sistema Inteligente de Detección de Intrusiones IoT",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.api.cors_origins),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Incluir router de autenticación
app.include_router(auth_router)

# Servir frontend estático
_frontend_dir = _ROOT / "frontend"
if _frontend_dir.exists():
    app.mount("/static", StaticFiles(directory=str(_frontend_dir)), name="static")


# ╔══════════════════════════════════════════════════════════════╗
# ║  STARTUP — Migración e inicialización de la BD               ║
# ╚══════════════════════════════════════════════════════════════╝


@app.on_event("startup")
async def startup_event():
    """Inicializa la base de datos y migra datos existentes del JSON."""
    db = get_database()
    json_path = settings.paths.alerts_json
    migrated = db.migrate_from_json(json_path)
    if migrated > 0:
        log.info(" Migrados %d registros de JSON a SQLite", migrated)
    db.add_audit_log("SYSTEM_START", "Servidor NIDS iniciado")


# ╔══════════════════════════════════════════════════════════════╗
# ║  WEBSOCKET CONNECTION MANAGERS                               ║
# ╚══════════════════════════════════════════════════════════════╝


class ConnectionManager:
    """Gestiona conexiones WebSocket activas."""

    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: str) -> None:
        disconnected = []
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except Exception:
                disconnected.append(connection)
        for conn in disconnected:
            self.disconnect(conn)


alerts_manager = ConnectionManager()
telemetry_manager = ConnectionManager()


# ╔══════════════════════════════════════════════════════════════╗
# ║  ENDPOINTS REST                                              ║
# ╚══════════════════════════════════════════════════════════════╝


@app.get("/", include_in_schema=False)
async def root():
    """Sirve el frontend (index.html)."""
    index_path = _frontend_dir / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path))
    return {"message": "NIDS API activa. Visita /docs para la documentación."}


@app.get("/login", include_in_schema=False)
async def login_page():
    """Sirve la página de login."""
    login_path = _frontend_dir / "login.html"
    if login_path.exists():
        return FileResponse(str(login_path))
    return FileResponse(str(_frontend_dir / "index.html"))


@app.get("/api/status", response_model=StatusResponse)
async def get_status():
    """Estado general del sistema NIDS."""
    writer = get_writer()
    predictor = get_predictor()
    db = get_database()

    db_stats = db.get_incident_stats()

    return StatusResponse(
        status="online",
        sniffer_active=sniffer_active.is_set(),
        total_flows=db_stats["total_flows"],
        total_threats=db_stats["total_threats"],
        total_normal=db_stats["total_normal"],
        uptime_seconds=round(get_uptime(), 1),
        model_loaded=predictor.is_loaded,
    )


@app.get("/api/incidents", response_model=IncidentListResponse)
async def get_incidents(
    page: int = Query(1, ge=1, description="Número de página (mínimo 1)"),
    size: int = Query(20, ge=1, le=100, description="Tamaño de página"),
    filter: str = Query("all", description="Filtro: 'all', 'threats', 'normal'"),
    start_date: str | None = Query(None, description="Fecha de inicio (YYYY-MM-DD)"),
    end_date: str | None = Query(None, description="Fecha de fin (YYYY-MM-DD)"),
):
    """Lista paginada de incidentes con filtro por tipo y fechas.

    Valida que page >= 1 (devuelve HTTP 422 si page < 1).
    filter: 'all' (todos), 'threats' (solo amenazas), 'normal' (solo normales).
    """
    db = get_database()
    incidents, total = db.get_incidents(
        page=page,
        size=size,
        filter_type=filter,
        start_date=start_date,
        end_date=end_date,
    )
    total_pages = max(1, math.ceil(total / size))

    return IncidentListResponse(
        incidents=[IncidentResponse(**inc) for inc in incidents],
        page=page,
        size=size,
        total=total,
        total_pages=total_pages,
    )


@app.get("/api/incidents/export")
async def export_incidents(
    format: str = Query("csv", description="Formato de exportación: 'csv'"),
    filter: str = Query("all", description="Filtro: 'all', 'threats', 'normal'"),
    start_date: str | None = Query(None, description="Fecha de inicio (YYYY-MM-DD)"),
    end_date: str | None = Query(None, description="Fecha de fin (YYYY-MM-DD)"),
):
    """Exporta todos los incidentes en CSV con filtros aplicados."""
    db = get_database()
    incidents = db.get_all_incidents_for_export(
        filter_type=filter,
        start_date=start_date,
        end_date=end_date,
    )

    if format == "csv":
        output = io.StringIO()
        if incidents:
            fieldnames = [
                "id", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
                "protocol", "proto_name", "duration", "orig_bytes", "resp_bytes",
                "orig_pkts", "resp_pkts", "total_bytes", "total_pkts",
                "prediction", "label", "confidence", "is_threat", "severity",
                "recommendation",
            ]
            writer_csv = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
            writer_csv.writeheader()
            for inc in incidents:
                writer_csv.writerow(inc)
        else:
            output.write("Sin incidentes registrados\n")

        output.seek(0)
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=nids_incidentes.csv"},
        )

    if format == "json":
        return incidents

    raise HTTPException(status_code=400, detail="Formato no soportado. Use 'csv' o 'json'.")


@app.get("/api/incidents/stats")
async def get_incidents_stats():
    """Alias para obtener estadísticas consolidadas de incidentes."""
    db = get_database()
    return db.get_incident_stats()


@app.get("/api/incidents/{incident_id}", response_model=IncidentResponse)
async def get_incident(incident_id: int):
    """Obtiene un incidente específico por su ID.

    Devuelve HTTP 404 si el incidente no existe.
    """
    db = get_database()
    incident = db.get_incident_by_id(incident_id)

    if incident is None:
        raise HTTPException(status_code=404, detail=f"Incidente {incident_id} no encontrado")

    return IncidentResponse(**incident)


@app.get("/api/stats")
async def get_stats():
    """Estadísticas detalladas para el dashboard analítico.

    Incluye distribución de severidades, top IPs, timeline, etc.
    """
    db = get_database()
    return db.get_incident_stats()


@app.post("/api/scan", response_model=ScanResponse)
async def run_scan(request: ScanRequest):
    """Ejecuta un escaneo de puertos bajo demanda (escaner nativo Python/socket).

    No requiere Nmap. Usa conexiones TCP concurrentes con ThreadPoolExecutor.
    """
    try:
        from src.auditor.scanner import PortScanner
    except ImportError:
        raise HTTPException(
            status_code=503,
            detail="Modulo auditor no disponible"
        )

    try:
        scanner = PortScanner()
    except Exception as e:
        raise HTTPException(status_code=503, detail=str(e))

    try:
        loop = asyncio.get_event_loop()

        if request.scan_type == "ping_sweep":
            result = await loop.run_in_executor(
                None, scanner.ping_sweep, request.target
            )
        else:
            result = await loop.run_in_executor(
                None, scanner.scan_host, request.target, request.ports
            )

        # Si el resultado trae error interno (host no resolvible, etc.)
        if result.get("status") == "error":
            return ScanResponse(
                target=request.target,
                status="error",
                error=result.get("error", "Error desconocido en el escaneo"),
                hosts=[],
            )

        # Convertir a modelos Pydantic
        hosts = []
        for host_data in result.get("hosts", []):
            open_ports = [
                ScanPortResult(**port) for port in host_data.get("open_ports", [])
            ]
            hosts.append(ScanHostResult(
                ip=host_data["ip"],
                hostname=host_data.get("hostname", ""),
                state=host_data.get("state", "unknown"),
                open_ports=open_ports,
                risk_summary=host_data.get("risk_summary", {}),
            ))

        return ScanResponse(
            target=request.target,
            status="completed",
            hosts=hosts,
        )

    except RuntimeError as e:
        return ScanResponse(
            target=request.target,
            status="error",
            error=str(e),
        )


@app.post("/api/sniffer/start", response_model=SnifferCommandResponse)
async def start_sniffer():
    """Inicia la captura de tráfico.

    Si Scapy no está instalado, devuelve status='error' con HTTP 200
    (sin tumbar el servidor).
    """
    if sniffer_active.is_set():
        return SnifferCommandResponse(
            status="already_running",
            message="El sniffer ya está en ejecución",
            sniffer_active=True,
        )

    # Verificar Scapy
    available, msg = check_scapy_available()
    if not available:
        return SnifferCommandResponse(
            status="error",
            message=msg,
            sniffer_active=False,
        )

    # Iniciar sniffer en thread separado
    predictor = get_predictor()
    writer = get_writer()

    if not predictor.is_loaded:
        return SnifferCommandResponse(
            status="error",
            message="Pipeline ML no cargado. Ejecuta: python train.py",
            sniffer_active=False,
        )

    from src.network.sniffer import run_real_sniffer

    def _run_sniffer():
        try:
            run_real_sniffer(predictor, writer, duration=0)
        except Exception as e:
            log.error("Error en sniffer thread: %s", e)
            sniffer_active.clear()

    thread = threading.Thread(target=_run_sniffer, daemon=True, name="api-sniffer")
    thread.start()

    # Esperar hasta que se active o timeout
    sniffer_active.wait(timeout=3.0)

    db = get_database()
    db.add_audit_log("SNIFFER_START", "Captura de tráfico iniciada")

    return SnifferCommandResponse(
        status="started",
        message="Sniffer iniciado en modo de captura real",
        sniffer_active=sniffer_active.is_set(),
    )


@app.post("/api/sniffer/stop", response_model=SnifferCommandResponse)
async def stop_sniffer():
    """Detiene la captura de tráfico."""
    if not sniffer_active.is_set():
        return SnifferCommandResponse(
            status="already_stopped",
            message="El sniffer no está en ejecución",
            sniffer_active=False,
        )

    sniffer_active.clear()

    db = get_database()
    db.add_audit_log("SNIFFER_STOP", "Captura de tráfico detenida")

    return SnifferCommandResponse(
        status="stopped",
        message="Señal de detención enviada al sniffer",
        sniffer_active=False,
    )


# ╔══════════════════════════════════════════════════════════════╗
# ║  WEBSOCKETS                                                  ║
# ╚══════════════════════════════════════════════════════════════╝


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    """Stream de alertas en tiempo real.

    Envía cada nueva amenaza detectada a todos los clientes conectados.
    """
    await alerts_manager.connect(websocket)
    log.info(" WebSocket /ws/alerts: cliente conectado")
    try:
        # Monitorear nuevas alertas con contador monotónico
        db = get_database()
        last_seq = db.get_threat_count()

        while True:
            await asyncio.sleep(settings.api.ws_broadcast_interval)
            current_seq = db.get_threat_count()

            if current_seq > last_seq:
                # Hay nuevas amenazas — obtener las últimas N (las más recientes)
                new_count = current_seq - last_seq
                incidents = db.get_latest_threats(new_count)
                for inc in incidents:
                    try:
                        message = json.dumps({"type": "alert", "incident": inc})
                        await websocket.send_text(message)
                    except Exception:
                        break
                last_seq = current_seq

    except WebSocketDisconnect:
        log.info(" WebSocket /ws/alerts: cliente desconectado")
    finally:
        alerts_manager.disconnect(websocket)


@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    """Stream de métricas del sistema en tiempo real.

    Envía periódicamente: estado del sniffer, contadores de flujos,
    paquetes y amenazas.
    """
    await telemetry_manager.connect(websocket)
    log.info(" WebSocket /ws/telemetry: cliente conectado")
    try:
        while True:
            aggregator = get_aggregator()
            db = get_database()
            db_stats = db.get_incident_stats()

            telemetry = TelemetryWSMessage(
                sniffer_active=sniffer_active.is_set(),
                total_packets=aggregator.total_packets,
                active_flows=aggregator.active_flow_count,
                total_flows=db_stats["total_flows"],
                total_threats=db_stats["total_threats"],
                total_normal=db_stats["total_normal"],
            )

            try:
                await websocket.send_text(telemetry.model_dump_json())
            except Exception:
                break

            await asyncio.sleep(settings.api.ws_broadcast_interval)

    except WebSocketDisconnect:
        log.info(" WebSocket /ws/telemetry: cliente desconectado")
    finally:
        telemetry_manager.disconnect(websocket)
