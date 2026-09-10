"""
config.py — Configuración centralizada del NIDS.

Utiliza dataclasses para tipado estricto y variables de entorno
para sobreescribir valores por defecto en producción.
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


@dataclass(frozen=True)
class PathsConfig:
    """Rutas del proyecto."""

    base: Path = BASE_DIR
    data_raw: Path = BASE_DIR / "data" / "raw"
    data_processed: Path = BASE_DIR / "data" / "processed"
    models: Path = BASE_DIR / "models"
    static: Path = BASE_DIR / "static"

    # Archivos específicos
    dataset_csv: Path = field(default=BASE_DIR / "data" / "raw" / "iot23_combined.csv")
    trained_model: Path = field(default=BASE_DIR / "models" / "rf_nids_model.joblib")

    def ensure_dirs(self) -> None:
        """Crea los directorios necesarios si no existen."""
        for d in (self.data_raw, self.data_processed, self.models, self.static):
            d.mkdir(parents=True, exist_ok=True)


@dataclass(frozen=True)
class MLConfig:
    """Hiperparámetros del pipeline de Machine Learning."""

    test_size: float = 0.25
    random_state: int = 42
    n_estimators: int = 200
    max_depth: int | None = None
    class_weight: str = "balanced"
    n_jobs: int = -1

    # Columnas de features NetFlow (orden esperado en el CSV)
    feature_columns: tuple[str, ...] = (
        "duration",
        "orig_bytes",
        "resp_bytes",
        "orig_pkts",
        "orig_ip_bytes",
        "resp_pkts",
        "resp_ip_bytes",
    )
    label_column: str = "label"

    # Etiquetas que se consideran benignas
    benign_labels: tuple[str, ...] = ("Benign", "benign", "-")


@dataclass(frozen=True)
class SnifferConfig:
    """Configuración del motor de captura de paquetes."""

    # Interfaz de red (None = autodetección)
    interface: str | None = os.environ.get("NIDS_INTERFACE", None)

    # Sliding Window — tiempo (segundos) tras el cual un flujo inactivo se considera terminado
    flow_timeout: float = float(os.environ.get("NIDS_FLOW_TIMEOUT", "30.0"))

    # Intervalo (segundos) entre barridos de flujos expirados
    flush_interval: float = float(os.environ.get("NIDS_FLUSH_INTERVAL", "5.0"))

    # Filtro BPF opcional (ej: "tcp or udp")
    bpf_filter: str | None = os.environ.get("NIDS_BPF_FILTER", "ip")


@dataclass(frozen=True)
class ScannerConfig:
    """Configuración del auditor de puertos."""

    # Puertos a escanear por defecto
    default_ports: str = "21-23,25,53,80,110,135,139,443,445,1433,1883,3306,3389,5900,8080,8443,49152-49160"

    # Timeout por host (ms)
    timeout_ms: int = int(os.environ.get("NIDS_SCAN_TIMEOUT", "5000"))

    # Puertos comúnmente vulnerables en IoT
    iot_vuln_ports: dict[int, str] = field(default_factory=lambda: {
        23: "Telnet — acceso remoto sin cifrar",
        80: "HTTP — interfaz web sin cifrar",
        443: "HTTPS — verificar certificado",
        1883: "MQTT — protocolo IoT sin autenticación por defecto",
        1900: "UPnP/SSDP — descubrimiento inseguro",
        5353: "mDNS — descubrimiento inseguro",
        8080: "HTTP-Proxy — interfaz web alternativa",
        8443: "HTTPS-Alt — interfaz web alternativa",
        49152: "Puerto efímero — posible C2",
        502: "Modbus — protocolo SCADA sin autenticación",
    })


@dataclass(frozen=True)
class APIConfig:
    """Configuración del servidor FastAPI."""

    host: str = os.environ.get("NIDS_HOST", "0.0.0.0")
    port: int = int(os.environ.get("NIDS_PORT", "8000"))
    cors_origins: list[str] = field(default_factory=lambda: ["*"])
    max_incidents: int = 1000  # máximo de incidentes en memoria


# ──────────────────────────────────────────────
# Instancia global de configuración
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class Settings:
    """Contenedor raíz de toda la configuración."""

    paths: PathsConfig = field(default_factory=PathsConfig)
    ml: MLConfig = field(default_factory=MLConfig)
    sniffer: SnifferConfig = field(default_factory=SnifferConfig)
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    api: APIConfig = field(default_factory=APIConfig)


settings = Settings()
settings.paths.ensure_dirs()
