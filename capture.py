"""Punto de entrada — Captura de tráfico de red con inferencia ML.

Uso:
    python capture.py                  # Captura real (admin + Npcap)
    python capture.py --simulate       # Modo simulación
    python capture.py --simulate -d 60 # Simulación por 60 segundos
"""

from src.network.sniffer import main

if __name__ == "__main__":
    main()
