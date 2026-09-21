"""
deps.py — Dependencias inyectables (singletons) para la API FastAPI.

Gestiona instancias únicas de FlowAggregator, MLPredictor,
AlertWriter y PortScanner, exponiéndolas como dependencias
de FastAPI para inyección en endpoints.
"""

from __future__ import annotations

import logging
import sys
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import settings  # noqa: E402
from src.network.sniffer import (  # noqa: E402
    FlowAggregator,
    MLPredictor,
    AlertWriter,
    sniffer_active,
)

log = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# Singletons
# ──────────────────────────────────────────────

_aggregator: FlowAggregator | None = None
_predictor: MLPredictor | None = None
_writer: AlertWriter | None = None
_start_time: float = time.time()


def get_aggregator() -> FlowAggregator:
    """Retorna el singleton del FlowAggregator."""
    global _aggregator
    if _aggregator is None:
        _aggregator = FlowAggregator()
    return _aggregator


def get_predictor() -> MLPredictor:
    """Retorna el singleton del MLPredictor."""
    global _predictor
    if _predictor is None:
        _predictor = MLPredictor()
    return _predictor


def get_writer() -> AlertWriter:
    """Retorna el singleton del AlertWriter."""
    global _writer
    if _writer is None:
        _writer = AlertWriter()
    return _writer


def get_uptime() -> float:
    """Retorna los segundos desde el arranque del servidor."""
    return time.time() - _start_time


def get_scanner():
    """Retorna una instancia del PortScanner.

    Raises:
        NmapNotAvailableError si nmap no está disponible.
    """
    from src.auditor.scanner import PortScanner
    return PortScanner()
