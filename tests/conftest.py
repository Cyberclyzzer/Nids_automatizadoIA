"""
conftest.py — Fixtures compartidas para el test suite del NIDS.
"""

import sys
from pathlib import Path

import pytest

# Asegurar que el directorio raíz del proyecto esté en el path
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
