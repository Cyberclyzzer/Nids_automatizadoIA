"""
config.py — Configuración centralizada e inmutable del NIDS.

Utiliza dataclasses frozen para tipado estricto y variables de entorno
para sobreescribir valores por defecto en producción.

Bloques de configuración (5):
  1. PathsConfig   — Rutas del proyecto
  2. MLConfig      — Hiperparámetros del pipeline ML
  3. SnifferConfig — Motor de captura de paquetes
  4. AuditorConfig — Auditor de puertos (python-nmap)
  5. APIConfig     — Servidor FastAPI
"""

from __future__ import annotations

import os
import platform
import logging
from dataclasses import dataclass, field
from pathlib import Path

# ──────────────────────────────────────────────
# Logging global
# ──────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s │ %(levelname)-8s │ %(name)-22s │ %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

logger = logging.getLogger("nids")

# ──────────────────────────────────────────────
# Constantes de plataforma
# ──────────────────────────────────────────────
IS_WINDOWS: bool = platform.system() == "Windows"
BASE_DIR: Path = Path(__file__).resolve().parent


# ╔══════════════════════════════════════════════════════════════╗
# ║  BLOQUE 1: PATHS                                            ║
# ╚══════════════════════════════════════════════════════════════╝


@dataclass(frozen=True)
class PathsConfig:
    """Rutas del proyecto."""

    base: Path = BASE_DIR
    data_raw: Path = BASE_DIR / "data" / "raw"
    data_processed: Path = BASE_DIR / "data" / "processed"
    models: Path = BASE_DIR / "models"

    # Archivos específicos
    trained_model: Path = field(default=BASE_DIR / "models" / "model_rf.joblib")
    alerts_json: Path = field(default=BASE_DIR / "data" / "flow_alerts.json")

    def ensure_dirs(self) -> None:
        """Crea los directorios necesarios si no existen."""
        for d in (self.data_raw, self.data_processed, self.models):
            d.mkdir(parents=True, exist_ok=True)


# ╔══════════════════════════════════════════════════════════════╗
# ║  BLOQUE 2: ML                                               ║
# ╚══════════════════════════════════════════════════════════════╝


@dataclass(frozen=True)
class MLConfig:
    """Hiperparámetros del pipeline de Machine Learning.

    Pipeline: InfinityReplacer → NaNImputer → FeatureScaler → RandomForestClassifier
    Vector de 7 features NetFlow bidireccional.
    """

    test_size: float = 0.25
    random_state: int = 42
    n_estimators: int = 200
    max_depth: int | None = None
    class_weight: str = "balanced"
    n_jobs: int = -1

    # Columnas de features (7 features NetFlow bidireccional)
    feature_columns: tuple[str, ...] = (
        "duration",
        "orig_bytes",
        "resp_bytes",
        "orig_pkts",
        "resp_pkts",
        "total_bytes",   # orig_bytes + resp_bytes (feature derivada)
        "total_pkts",    # orig_pkts + resp_pkts  (feature derivada)
    )
    label_column: str = "label"


# ╔══════════════════════════════════════════════════════════════╗
# ║  BLOQUE 3: CAPTURE (SNIFFER)                                ║
# ╚══════════════════════════════════════════════════════════════╝


@dataclass(frozen=True)
class SnifferConfig:
    """Configuración del motor de captura de paquetes."""

    # Interfaz de red (None = autodetección)
    interface: str | None = os.environ.get("NIDS_INTERFACE", None)

    # Sliding Window — tiempo (s) tras el cual un flujo inactivo se considera terminado
    flow_timeout: float = float(os.environ.get("NIDS_FLOW_TIMEOUT", "10.0"))

    # Intervalo (s) entre barridos de flujos expirados
    flush_interval: float = float(os.environ.get("NIDS_FLUSH_INTERVAL", "2.0"))

    # Filtro BPF opcional
    bpf_filter: str | None = os.environ.get("NIDS_BPF_FILTER", "ip")

    # Forzar modo promiscuo
    promiscuous: bool = True


# ╔══════════════════════════════════════════════════════════════╗
# ║  BLOQUE 4: AUDITOR                                          ║
# ╚══════════════════════════════════════════════════════════════╝


# Catálogo de 17 servicios IoT clasificados por nivel de riesgo
IOT_SERVICE_CATALOG: dict[int, dict[str, str]] = {
    # ── CRITICAL ──
    23:   {"service": "Telnet",       "risk": "critical", "description": "Acceso remoto sin cifrado"},
    445:  {"service": "SMB",          "risk": "critical", "description": "Compartición de archivos Windows"},
    502:  {"service": "Modbus",       "risk": "critical", "description": "Protocolo SCADA/ICS industrial"},
    3389: {"service": "RDP",          "risk": "critical", "description": "Escritorio remoto Windows"},
    5900: {"service": "VNC",          "risk": "critical", "description": "Escritorio remoto VNC"},
    # ── HIGH ──
    21:   {"service": "FTP",          "risk": "high",     "description": "Transferencia de archivos sin cifrado"},
    135:  {"service": "MSRPC",        "risk": "high",     "description": "RPC de Microsoft"},
    139:  {"service": "NetBIOS",      "risk": "high",     "description": "Sesiones NetBIOS"},
    1433: {"service": "MSSQL",        "risk": "high",     "description": "Base de datos SQL Server"},
    1883: {"service": "MQTT",         "risk": "high",     "description": "Mensajería IoT (sin TLS)"},
    1900: {"service": "SSDP/UPnP",   "risk": "high",     "description": "Descubrimiento de dispositivos"},
    3306: {"service": "MySQL",        "risk": "high",     "description": "Base de datos MySQL"},
    # ── MEDIUM ──
    80:   {"service": "HTTP",         "risk": "medium",   "description": "Web sin cifrado"},
    5672: {"service": "AMQP",         "risk": "medium",   "description": "Mensajería avanzada"},
    5683: {"service": "CoAP",         "risk": "medium",   "description": "Protocolo IoT constrained"},
    # ── LOW ──
    53:   {"service": "DNS",          "risk": "low",      "description": "Resolución de nombres"},
    433:  {"service": "HTTPS/NNSP",   "risk": "low",      "description": "Tráfico cifrado seguro (no vector de ataque)"},
    443:  {"service": "HTTPS",        "risk": "low",      "description": "Web cifrado seguro (no vector de ataque)"},
}


@dataclass(frozen=True)
class AuditorConfig:
    """Configuración del auditor de puertos (python-nmap)."""

    # Puertos objetivo para escaneo IoT (los 17 del catálogo)
    target_ports: str = "21,23,53,80,135,139,443,445,502,1433,1883,1900,3306,3389,5672,5683,5900"

    # Timeout de escaneo nmap (segundos)
    scan_timeout: int = int(os.environ.get("NIDS_SCAN_TIMEOUT", "120"))

    # Argumentos nmap por defecto
    nmap_args: str = os.environ.get("NIDS_NMAP_ARGS", "-sV -T4")

    # Catálogo de servicios IoT
    service_catalog: dict[int, dict[str, str]] = field(
        default_factory=lambda: IOT_SERVICE_CATALOG.copy()
    )


# ╔══════════════════════════════════════════════════════════════╗
# ║  BLOQUE 5: API                                              ║
# ╚══════════════════════════════════════════════════════════════╝


@dataclass(frozen=True)
class APIConfig:
    """Configuración del servidor FastAPI."""

    host: str = os.environ.get("NIDS_API_HOST", "127.0.0.1")
    port: int = int(os.environ.get("NIDS_API_PORT", "8000"))
    cors_origins: tuple[str, ...] = ("http://localhost:8000", "http://127.0.0.1:8000")
    ws_broadcast_interval: float = float(os.environ.get("NIDS_WS_INTERVAL", "2.0"))


# ╔══════════════════════════════════════════════════════════════╗
# ║  BLOQUE 6: DATABASE (POSTGRESQL / SQLITE)                    ║
# ╚══════════════════════════════════════════════════════════════╝


@dataclass(frozen=True)
class DatabaseConfig:
    """Configuración del motor de persistencia relacional."""

    engine: str = os.environ.get("NIDS_DB_ENGINE", "postgresql")
    host: str = os.environ.get("NIDS_PG_HOST", "localhost")
    port: int = int(os.environ.get("NIDS_PG_PORT", "5432"))
    user: str = os.environ.get("NIDS_PG_USER", "postgres")
    password: str = os.environ.get("NIDS_PG_PASSWORD", "123456")
    dbname: str = os.environ.get("NIDS_PG_DB", "nids")
    sqlite_path: Path = BASE_DIR / "data" / "nids.db"


# ──────────────────────────────────────────────
# Instancia global de configuración (6 bloques)
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class Settings:
    """Contenedor raíz inmutable de toda la configuración."""

    paths: PathsConfig = field(default_factory=PathsConfig)
    ml: MLConfig = field(default_factory=MLConfig)
    sniffer: SnifferConfig = field(default_factory=SnifferConfig)
    auditor: AuditorConfig = field(default_factory=AuditorConfig)
    api: APIConfig = field(default_factory=APIConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)


settings = Settings()
settings.paths.ensure_dirs()
