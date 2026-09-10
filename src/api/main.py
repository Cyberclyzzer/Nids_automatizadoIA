"""
main.py — Servidor FastAPI del NIDS.

Orquesta la captura de paquetes en segundo plano, ejecuta inferencia ML
sobre los flujos maduros, y emite alertas en tiempo real vía WebSocket.

Endpoints:
    REST:
        GET  /api/status          → Estado del sistema
        GET  /api/incidents       → Historial de incidentes (paginado)
        GET  /api/incidents/{id}  → Detalle de un incidente
        GET  /api/stats           → Estadísticas de red
        POST /api/sniffer/start   → Inicia la captura
        POST /api/sniffer/stop    → Detiene la captura
        POST /api/scan            → Escaneo de puertos bajo demanda
        GET  /api/ports/{target}  → Resultado de auditoría

    WebSocket:
        /ws/alerts     → Stream de alertas de seguridad
        /ws/telemetry  → Telemetría de red en vivo

Uso:
    uvicorn src.api.main:app --host 0.0.0.0 --port 8000 --reload
"""

from __future__ import annotations

import sys
import asyncio
import logging
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import settings, logger  # noqa: E402
from src.ml_engine.pipeline import load_model, predict_flow  # noqa: E402
from src.network.sniffer import PacketSniffer, FlowRecord  # noqa: E402
from src.auditor.scanner import PortScanner  # noqa: E402

log = logging.getLogger(__name__)


# ╔══════════════════════════════════════════════════════════════╗
# ║  MODELOS PYDANTIC                                            ║
# ╚══════════════════════════════════════════════════════════════╝


class ScanRequest(BaseModel):
    """Solicitud de escaneo de puertos."""

    target: str
    ports: str | None = None
    detect_vulnerabilities: bool = True


class IncidentRecord(BaseModel):
    """Registro de un incidente de seguridad detectado."""

    id: str
    timestamp: str
    severity: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    prediction: str
    confidence: float
    flow_duration: float
    orig_bytes: int
    resp_bytes: int
    action: str


# ╔══════════════════════════════════════════════════════════════╗
# ║  GESTOR DE CONEXIONES WEBSOCKET                              ║
# ╚══════════════════════════════════════════════════════════════╝


class ConnectionManager:
    """Gestiona conexiones WebSocket activas para broadcast.

    Mantiene listas separadas para alertas y telemetría,
    permitiendo emitir mensajes a todos los clientes conectados.
    """

    def __init__(self) -> None:
        self._alert_connections: list[WebSocket] = []
        self._telemetry_connections: list[WebSocket] = []

    async def connect_alerts(self, websocket: WebSocket) -> None:
        """Acepta y registra una conexión de alertas."""
        await websocket.accept()
        self._alert_connections.append(websocket)
        log.info(
            "Cliente de alertas conectado (total: %d)",
            len(self._alert_connections),
        )

    async def connect_telemetry(self, websocket: WebSocket) -> None:
        """Acepta y registra una conexión de telemetría."""
        await websocket.accept()
        self._telemetry_connections.append(websocket)
        log.info(
            "Cliente de telemetría conectado (total: %d)",
            len(self._telemetry_connections),
        )

    def disconnect_alerts(self, websocket: WebSocket) -> None:
        """Desregistra una conexión de alertas."""
        if websocket in self._alert_connections:
            self._alert_connections.remove(websocket)
        log.info(
            "Cliente de alertas desconectado (total: %d)",
            len(self._alert_connections),
        )

    def disconnect_telemetry(self, websocket: WebSocket) -> None:
        """Desregistra una conexión de telemetría."""
        if websocket in self._telemetry_connections:
            self._telemetry_connections.remove(websocket)
        log.info(
            "Cliente de telemetría desconectado (total: %d)",
            len(self._telemetry_connections),
        )

    async def broadcast_alert(self, data: dict) -> None:
        """Envía una alerta a todos los clientes de alertas."""
        disconnected: list[WebSocket] = []
        for ws in self._alert_connections:
            try:
                await ws.send_json(data)
            except Exception:
                disconnected.append(ws)
        for ws in disconnected:
            self.disconnect_alerts(ws)

    async def broadcast_telemetry(self, data: dict) -> None:
        """Envía telemetría a todos los clientes de telemetría."""
        disconnected: list[WebSocket] = []
        for ws in self._telemetry_connections:
            try:
                await ws.send_json(data)
            except Exception:
                disconnected.append(ws)
        for ws in disconnected:
            self.disconnect_telemetry(ws)

    @property
    def alert_count(self) -> int:
        return len(self._alert_connections)

    @property
    def telemetry_count(self) -> int:
        return len(self._telemetry_connections)


# ╔══════════════════════════════════════════════════════════════╗
# ║  ESTADO GLOBAL DE LA APLICACIÓN                              ║
# ╚══════════════════════════════════════════════════════════════╝


class AppState:
    """Estado centralizado del NIDS.

    Almacena el modelo ML, sniffer, escáner, incidentes y estadísticas.
    """

    def __init__(self) -> None:
        self.model = None
        self.model_loaded: bool = False
        self.sniffer: PacketSniffer | None = None
        self.scanner: PortScanner = PortScanner()
        self.conn_manager: ConnectionManager = ConnectionManager()
        self.flow_queue: asyncio.Queue[FlowRecord] = asyncio.Queue()
        self.incidents: list[dict] = []
        self.scan_results: dict[str, dict] = {}  # cache de escaneos por IP
        self.inference_task: asyncio.Task | None = None
        self.telemetry_task: asyncio.Task | None = None
        self._start_time: float = time.time()

        # Contadores de estadísticas
        self.total_flows_analyzed: int = 0
        self.total_alerts: int = 0
        self.alerts_by_severity: dict[str, int] = {
            "low": 0,
            "medium": 0,
            "high": 0,
            "critical": 0,
        }

    def uptime_seconds(self) -> float:
        return time.time() - self._start_time


state = AppState()


# ╔══════════════════════════════════════════════════════════════╗
# ║  TAREAS EN SEGUNDO PLANO                                     ║
# ╚══════════════════════════════════════════════════════════════╝


def _classify_severity(confidence: float, dst_port: int) -> str:
    """Determina la severidad de una alerta basándose en confianza y puerto.

    Args:
        confidence: Probabilidad del modelo (0-1).
        dst_port: Puerto destino del flujo.

    Returns:
        Nivel de severidad: "low", "medium", "high", o "critical".
    """
    critical_ports = {23, 445, 502, 3389, 5900}
    high_ports = {21, 135, 139, 1433, 1883, 1900, 3306}

    if confidence >= 0.95 and dst_port in critical_ports:
        return "critical"
    elif confidence >= 0.90 or dst_port in critical_ports:
        return "high"
    elif confidence >= 0.75 or dst_port in high_ports:
        return "medium"
    return "low"


def _build_action_message(src_ip: str, severity: str, dst_port: int) -> str:
    """Genera el mensaje de acción recomendada para una alerta."""
    actions = {
        "critical": (
            f"🔴 Tráfico malicioso confirmado. Origen: {src_ip}. "
            f"Puerto destino: {dst_port}. "
            "Acción URGENTE: Aislar dispositivo de la red inmediatamente, "
            "verificar firmware y cambiar credenciales."
        ),
        "high": (
            f"🟠 Tráfico anómalo detectado. Origen: {src_ip}. "
            f"Puerto destino: {dst_port}. "
            "Acción recomendada: Investigar el dispositivo, revisar logs "
            "y considerar aislamiento temporal."
        ),
        "medium": (
            f"🟡 Actividad sospechosa. Origen: {src_ip}. "
            f"Puerto destino: {dst_port}. "
            "Acción recomendada: Monitorear el dispositivo y verificar "
            "que el tráfico sea legítimo."
        ),
        "low": (
            f"🔵 Anomalía menor detectada. Origen: {src_ip}. "
            f"Puerto destino: {dst_port}. "
            "Acción: Registrado para análisis posterior."
        ),
    }
    return actions.get(severity, actions["low"])


async def inference_loop() -> None:
    """Tarea asíncrona que consume flujos de la cola y ejecuta inferencia ML.

    Cada flujo maduro es evaluado por el modelo Random Forest. Si se
    clasifica como malicioso, se crea un incidente y se emite una alerta
    vía WebSocket.
    """
    log.info("Inference loop iniciado")
    while True:
        try:
            flow: FlowRecord = await state.flow_queue.get()
            state.total_flows_analyzed += 1

            if not state.model_loaded or state.model is None:
                continue

            # Ejecutar inferencia en el executor para no bloquear el event loop
            loop = asyncio.get_running_loop()
            features = flow.to_feature_vector()
            label, confidence = await loop.run_in_executor(
                None, predict_flow, state.model, features
            )

            # Si es malicioso, crear incidente y emitir alerta
            if label == "Malicious":
                severity = _classify_severity(confidence, flow.dst_port)
                action_msg = _build_action_message(
                    flow.src_ip, severity, flow.dst_port
                )

                incident = {
                    "id": str(uuid.uuid4())[:8],
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "severity": severity,
                    "src_ip": flow.src_ip,
                    "dst_ip": flow.dst_ip,
                    "src_port": flow.src_port,
                    "dst_port": flow.dst_port,
                    "protocol": flow.protocol,
                    "prediction": label,
                    "confidence": round(confidence, 4),
                    "flow_duration": round(flow.duration, 3),
                    "orig_bytes": flow.orig_bytes,
                    "resp_bytes": flow.resp_bytes,
                    "action": action_msg,
                    "type": "alert",
                }

                # Almacenar incidente (con límite)
                state.incidents.append(incident)
                if len(state.incidents) > settings.api.max_incidents:
                    state.incidents = state.incidents[-settings.api.max_incidents :]

                state.total_alerts += 1
                state.alerts_by_severity[severity] += 1

                # Broadcast por WebSocket
                await state.conn_manager.broadcast_alert(incident)

                log.warning(
                    "🚨 ALERTA [%s]: %s → %s:%d (confianza: %.2f%%)",
                    severity.upper(),
                    flow.src_ip,
                    flow.dst_ip,
                    flow.dst_port,
                    confidence * 100,
                )

        except asyncio.CancelledError:
            log.info("Inference loop cancelado")
            break
        except Exception as e:
            log.error("Error en inference loop: %s", e)


async def telemetry_loop() -> None:
    """Emite telemetría de red periódicamente a los clientes conectados."""
    log.info("Telemetry loop iniciado")
    while True:
        try:
            await asyncio.sleep(2.0)  # Cada 2 segundos

            if state.conn_manager.telemetry_count == 0:
                continue

            sniffer_stats = (
                state.sniffer.stats if state.sniffer else {}
            )

            telemetry = {
                "type": "telemetry",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "sniffer": sniffer_stats,
                "total_flows_analyzed": state.total_flows_analyzed,
                "total_alerts": state.total_alerts,
                "alerts_by_severity": state.alerts_by_severity,
                "ws_clients": {
                    "alerts": state.conn_manager.alert_count,
                    "telemetry": state.conn_manager.telemetry_count,
                },
            }
            await state.conn_manager.broadcast_telemetry(telemetry)

        except asyncio.CancelledError:
            log.info("Telemetry loop cancelado")
            break
        except Exception as e:
            log.error("Error en telemetry loop: %s", e)


# ╔══════════════════════════════════════════════════════════════╗
# ║  LIFESPAN DE LA APLICACIÓN                                   ║
# ╚══════════════════════════════════════════════════════════════╝


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Ciclo de vida de la aplicación FastAPI.

    Al iniciar:
        - Carga el modelo ML (si existe).
        - Inicia las tareas de inferencia y telemetría en segundo plano.

    Al detener:
        - Detiene el sniffer y las tareas en segundo plano.
    """
    log.info("=" * 60)
    log.info("  NIDS — Iniciando servidor")
    log.info("=" * 60)

    # Cargar modelo ML
    model_path = settings.paths.trained_model
    if model_path.exists():
        try:
            state.model = load_model(model_path)
            state.model_loaded = True
            log.info("Modelo ML cargado exitosamente desde %s", model_path)
        except Exception as e:
            log.error("Error cargando modelo ML: %s", e)
    else:
        log.warning(
            "Modelo ML no encontrado en %s. "
            "Ejecuta primero: python -m src.ml_engine.pipeline",
            model_path,
        )

    # Iniciar tareas en segundo plano
    state.inference_task = asyncio.create_task(inference_loop())
    state.telemetry_task = asyncio.create_task(telemetry_loop())

    log.info("Servidor listo en http://%s:%d", settings.api.host, settings.api.port)

    yield  # ── La app está corriendo ──

    # Shutdown
    log.info("Deteniendo servidor ...")

    if state.sniffer and state.sniffer.is_running:
        state.sniffer.stop()

    if state.inference_task:
        state.inference_task.cancel()
    if state.telemetry_task:
        state.telemetry_task.cancel()

    log.info("Servidor detenido correctamente")


# ╔══════════════════════════════════════════════════════════════╗
# ║  APLICACIÓN FASTAPI                                          ║
# ╚══════════════════════════════════════════════════════════════╝

app = FastAPI(
    title="NIDS — Network Intrusion Detection System",
    description=(
        "Sistema de Detección de Intrusiones de Red basado en Machine Learning "
        "para redes domésticas e IoT."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.api.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Servir frontend estático
static_dir = settings.paths.static
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


# ╔══════════════════════════════════════════════════════════════╗
# ║  ENDPOINTS REST                                              ║
# ╚══════════════════════════════════════════════════════════════╝


@app.get("/")
async def root():
    """Redirige al dashboard."""
    from fastapi.responses import FileResponse

    index_path = static_dir / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path))
    return {"message": "NIDS API activa. Dashboard en /static/index.html"}


@app.get("/api/status")
async def get_status() -> dict[str, Any]:
    """Estado general del sistema."""
    return {
        "status": "online",
        "uptime_seconds": round(state.uptime_seconds(), 1),
        "model_loaded": state.model_loaded,
        "sniffer_active": (
            state.sniffer.is_running if state.sniffer else False
        ),
        "nmap_available": state.scanner.is_available,
        "total_flows_analyzed": state.total_flows_analyzed,
        "total_alerts": state.total_alerts,
        "ws_clients": {
            "alerts": state.conn_manager.alert_count,
            "telemetry": state.conn_manager.telemetry_count,
        },
    }


@app.get("/api/incidents")
async def get_incidents(
    page: int = Query(1, ge=1),
    size: int = Query(50, ge=1, le=200),
    severity: str | None = Query(None),
) -> dict[str, Any]:
    """Historial de incidentes con paginación y filtro opcional por severidad."""
    filtered = state.incidents
    if severity:
        filtered = [i for i in filtered if i["severity"] == severity]

    # Ordenar por timestamp descendente (más reciente primero)
    filtered = sorted(filtered, key=lambda x: x["timestamp"], reverse=True)

    # Paginación
    total = len(filtered)
    start = (page - 1) * size
    end = start + size
    page_items = filtered[start:end]

    return {
        "total": total,
        "page": page,
        "size": size,
        "pages": (total + size - 1) // size if total > 0 else 0,
        "items": page_items,
    }


@app.get("/api/incidents/{incident_id}")
async def get_incident(incident_id: str) -> Any:
    """Detalle de un incidente específico."""
    for incident in state.incidents:
        if incident["id"] == incident_id:
            return incident
    return JSONResponse(
        status_code=404,
        content={"detail": f"Incidente '{incident_id}' no encontrado"},
    )


@app.get("/api/stats")
async def get_stats() -> dict[str, Any]:
    """Estadísticas agregadas del sistema."""
    # Top IPs origen de alertas
    ip_counts: dict[str, int] = {}
    for incident in state.incidents:
        ip = incident["src_ip"]
        ip_counts[ip] = ip_counts.get(ip, 0) + 1

    top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]

    sniffer_stats = state.sniffer.stats if state.sniffer else {}

    return {
        "uptime_seconds": round(state.uptime_seconds(), 1),
        "total_flows_analyzed": state.total_flows_analyzed,
        "total_alerts": state.total_alerts,
        "alerts_by_severity": state.alerts_by_severity,
        "top_suspicious_ips": [
            {"ip": ip, "alert_count": count} for ip, count in top_ips
        ],
        "sniffer": sniffer_stats,
    }


@app.post("/api/sniffer/start")
async def start_sniffer() -> dict[str, str]:
    """Inicia la captura de paquetes en segundo plano."""
    if state.sniffer and state.sniffer.is_running:
        return {"status": "already_running", "message": "El sniffer ya está activo"}

    try:
        loop = asyncio.get_running_loop()
        state.sniffer = PacketSniffer(flow_queue=state.flow_queue)
        state.sniffer.start(loop=loop)
        return {"status": "started", "message": "Sniffer iniciado correctamente"}
    except Exception as e:
        log.error("Error iniciando sniffer: %s", e)
        return {"status": "error", "message": str(e)}


@app.post("/api/sniffer/stop")
async def stop_sniffer() -> dict[str, str]:
    """Detiene la captura de paquetes."""
    if not state.sniffer or not state.sniffer.is_running:
        return {"status": "not_running", "message": "El sniffer no está activo"}

    try:
        remaining = state.sniffer.stop()
        return {
            "status": "stopped",
            "message": f"Sniffer detenido. {len(remaining)} flujos pendientes procesados.",
        }
    except Exception as e:
        log.error("Error deteniendo sniffer: %s", e)
        return {"status": "error", "message": str(e)}


@app.post("/api/scan")
async def scan_ports(request: ScanRequest) -> dict[str, Any]:
    """Lanza un escaneo de puertos bajo demanda."""
    if not state.scanner.is_available:
        return JSONResponse(
            status_code=503,
            content={
                "status": "unavailable",
                "message": "Nmap no está instalado o no es accesible.",
            },
        )

    try:
        loop = asyncio.get_running_loop()

        if request.detect_vulnerabilities:
            result = await loop.run_in_executor(
                None,
                state.scanner.detect_vulnerable_ports,
                request.target,
                request.ports,
            )
        else:
            result = await loop.run_in_executor(
                None,
                state.scanner.scan_host,
                request.target,
                request.ports,
            )

        # Cache del resultado
        result_dict = result.to_dict()
        state.scan_results[request.target] = result_dict
        return {"status": "completed", "result": result_dict}

    except Exception as e:
        log.error("Error en escaneo de %s: %s", request.target, e)
        return JSONResponse(
            status_code=500,
            content={"status": "error", "message": str(e)},
        )


@app.get("/api/ports/{target}")
async def get_port_results(target: str) -> dict[str, Any]:
    """Obtiene el resultado del último escaneo de puertos para un host."""
    if target in state.scan_results:
        return {"status": "found", "result": state.scan_results[target]}
    return JSONResponse(
        status_code=404,
        content={
            "status": "not_found",
            "message": f"Sin resultados para {target}. Ejecuta POST /api/scan primero.",
        },
    )


# ╔══════════════════════════════════════════════════════════════╗
# ║  ENDPOINTS WEBSOCKET                                         ║
# ╚══════════════════════════════════════════════════════════════╝


@app.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket):
    """Stream de alertas de seguridad en tiempo real.

    Los clientes reciben un JSON por cada incidente detectado por el
    modelo ML, incluyendo detalles del flujo, severidad y acción
    recomendada.
    """
    await state.conn_manager.connect_alerts(websocket)
    try:
        # Enviar mensaje de bienvenida
        await websocket.send_json({
            "type": "connection",
            "message": "Conectado al stream de alertas del NIDS",
            "model_loaded": state.model_loaded,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        # Mantener conexión abierta
        while True:
            # Esperar ping del cliente para detectar desconexión
            await websocket.receive_text()
    except WebSocketDisconnect:
        state.conn_manager.disconnect_alerts(websocket)
    except Exception:
        state.conn_manager.disconnect_alerts(websocket)


@app.websocket("/ws/telemetry")
async def ws_telemetry(websocket: WebSocket):
    """Stream de telemetría de red en vivo.

    Emite datos cada 2 segundos con estadísticas del sniffer,
    flujos analizados, alertas activas y estado del sistema.
    """
    await state.conn_manager.connect_telemetry(websocket)
    try:
        await websocket.send_json({
            "type": "connection",
            "message": "Conectado al stream de telemetría del NIDS",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        state.conn_manager.disconnect_telemetry(websocket)
    except Exception:
        state.conn_manager.disconnect_telemetry(websocket)


# ╔══════════════════════════════════════════════════════════════╗
# ║  PUNTO DE ENTRADA                                            ║
# ╚══════════════════════════════════════════════════════════════╝

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "src.api.main:app",
        host=settings.api.host,
        port=settings.api.port,
        reload=False,
        log_level="info",
    )
