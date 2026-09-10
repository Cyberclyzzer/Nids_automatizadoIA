# NIDS — Network Intrusion Detection System

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-009688?logo=fastapi&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.3+-F7931E?logo=scikit-learn&logoColor=white)
![License](https://img.shields.io/badge/License-Academic-blue)

Sistema de Detección de Intrusiones de Red basado en Machine Learning para redes domésticas e IoT. Detecta botnets mediante análisis de metadatos NetFlow (5-tuple) sin realizar Inspección Profunda de Paquetes (DPI), preservando la privacidad del usuario.

## Arquitectura

```
┌─────────────┐     ┌──────────────────┐     ┌──────────────┐
│   Scapy     │────▶│  FlowAggregator  │────▶│  ML Pipeline │
│  Sniffer    │     │ (Sliding Window) │     │(Random Forest)│
└─────────────┘     └──────────────────┘     └──────┬───────┘
                                                     │
┌─────────────┐     ┌──────────────────┐     ┌──────▼───────┐
│   Nmap      │────▶│  Port Scanner    │────▶│   FastAPI    │
│  Auditor    │     │ (Vuln Detection) │     │  + WebSocket │
└─────────────┘     └──────────────────┘     └──────┬───────┘
                                                     │
                                              ┌──────▼───────┐
                                              │  Dashboard   │
                                              │  (Frontend)  │
                                              └──────────────┘
```

## Requisitos Previos

### Software
- **Python** 3.10 o superior
- **Npcap** (Windows) — [Descargar](https://npcap.com/) — necesario para captura de paquetes
- **Nmap** — [Descargar](https://nmap.org/download.html) — necesario para auditoría de puertos

### Instalación

```bash
# Clonar el repositorio
git clone <repo-url>
cd tesis

# Crear entorno virtual
python -m venv venv

# Activar entorno virtual
# Windows:
venv\Scripts\activate
# Linux:
source venv/bin/activate

# Instalar dependencias
pip install -r requirements.txt
```

## Uso

### 1. Entrenar el modelo ML

Coloca tu CSV del dataset IoT-23 en `data/raw/iot23_combined.csv` y ejecuta:

```bash
python -m src.ml_engine.pipeline
```

El modelo entrenado se guarda en `models/rf_nids_model.joblib`.

### 2. Iniciar el servidor

```bash
# Opción 1: Directamente
python -m src.api.main

# Opción 2: Con uvicorn
uvicorn src.api.main:app --host 0.0.0.0 --port 8000
```

### 3. Abrir el dashboard

Navega a `http://localhost:8000` en tu navegador.

### 4. Iniciar la captura

Desde el dashboard, presiona **"Iniciar Captura"**, o vía API:

```bash
curl -X POST http://localhost:8000/api/sniffer/start
```

## Estructura del Proyecto

```
tesis/
├── data/raw/                    # Dataset IoT-23 (CSV)
├── models/                      # Modelos entrenados (.joblib)
├── src/
│   ├── ml_engine/pipeline.py    # Pipeline ML: transformadores + Random Forest
│   ├── network/sniffer.py       # Captura Scapy + agregación de flujos
│   ├── auditor/scanner.py       # Auditoría de puertos con Nmap
│   └── api/main.py              # Servidor FastAPI + WebSockets
├── static/                      # Frontend dashboard
│   ├── index.html
│   ├── style.css
│   └── app.js
├── config.py                    # Configuración centralizada
└── requirements.txt
```

## API Endpoints

| Método | Ruta | Descripción |
|--------|------|-------------|
| `GET` | `/api/status` | Estado del sistema |
| `GET` | `/api/incidents` | Historial de incidentes |
| `GET` | `/api/stats` | Estadísticas agregadas |
| `POST` | `/api/sniffer/start` | Iniciar captura |
| `POST` | `/api/sniffer/stop` | Detener captura |
| `POST` | `/api/scan` | Escanear puertos |
| `WS` | `/ws/alerts` | Stream de alertas |
| `WS` | `/ws/telemetry` | Telemetría en vivo |

## Variables de Entorno

| Variable | Default | Descripción |
|----------|---------|-------------|
| `NIDS_HOST` | `0.0.0.0` | Host del servidor |
| `NIDS_PORT` | `8000` | Puerto del servidor |
| `NIDS_INTERFACE` | auto | Interfaz de red |
| `NIDS_FLOW_TIMEOUT` | `30.0` | Timeout de flujos (seg) |
| `NIDS_BPF_FILTER` | `ip` | Filtro BPF para captura |

## Notas

- El sniffer requiere **permisos de administrador** para captura en modo raw.
- En Windows, asegúrate de que **Npcap** esté instalado con la opción "WinPcap API-compatible".
- El modelo ML debe entrenarse antes de que la detección funcione.
