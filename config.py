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

    # Archivos específicos
    trained_model: Path = field(default=BASE_DIR / "models" / "model_rf.joblib")
    alerts_json: Path = field(default=BASE_DIR / "data" / "flow_alerts.json")

    def ensure_dirs(self) -> None:
        """Crea los directorios necesarios si no existen."""
        for d in (self.data_raw, self.data_processed, self.models):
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

    # Columnas de features (10 features IoT-23 / NetFlow)
    feature_columns: tuple[str, ...] = (
        "duration",
        "orig_bytes",
        "resp_bytes",
        "orig_pkts",
        "resp_pkts",
        "proto_tcp",
        "proto_udp",
        "service_dns",
        "service_http",
        "failed_logins",
    )
    label_column: str = "label"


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


# ──────────────────────────────────────────────
# Instancia global de configuración
# ──────────────────────────────────────────────
@dataclass(frozen=True)
class Settings:
    """Contenedor raíz de toda la configuración."""

    paths: PathsConfig = field(default_factory=PathsConfig)
    ml: MLConfig = field(default_factory=MLConfig)
    sniffer: SnifferConfig = field(default_factory=SnifferConfig)


settings = Settings()
settings.paths.ensure_dirs()
