"""
run_server.py — Punto de entrada del servidor NIDS (FastAPI + Frontend).

Inicia el servidor FastAPI con uvicorn, sirviendo la API REST,
los WebSockets y el frontend web estático.

Uso:
    python run_server.py
    python run_server.py --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


def main() -> None:
    """Arranca el servidor NIDS."""
    from config import settings

    parser = argparse.ArgumentParser(
        description="NIDS — Servidor API + Frontend",
    )
    parser.add_argument("--host", type=str, default=settings.api.host, help="Host del servidor")
    parser.add_argument("--port", type=int, default=settings.api.port, help="Puerto del servidor")
    parser.add_argument("--reload", action="store_true", help="Hot-reload para desarrollo")
    args = parser.parse_args()

    import uvicorn

    print("=" * 60)
    print("  NIDS — Network Intrusion Detection System")
    print(f"  API:      http://{args.host}:{args.port}/docs")
    print(f"  Frontend: http://{args.host}:{args.port}/")
    print(f"  WS:       ws://{args.host}:{args.port}/ws/alerts")
    print("=" * 60)

    uvicorn.run(
        "src.api.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level="info",
    )


if __name__ == "__main__":
    main()
