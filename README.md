# NIDS — Network Intrusion Detection System

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.3+-F7931E?logo=scikit-learn&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.28+-FF4B4B?logo=streamlit&logoColor=white)
![License](https://img.shields.io/badge/License-Academic-blue)

Sistema de Detección de Intrusiones de Red basado en **Random Forest** para redes domésticas e IoT.
Detecta botnets mediante análisis de metadatos NetFlow (5-tuple) sin inspección profunda de paquetes,
preservando la privacidad del usuario.

## Arquitectura

```
tesis/
├── config.py                         # Configuración centralizada
├── requirements.txt                  # Dependencias
├── README.md
├── .gitignore
│
├── data/                             # Datos (auto-generados)
│   ├── raw/                          #   Dataset sintético CSV
│   └── flow_alerts.json              #   Alertas del sniffer
│
├── models/                           # Modelos entrenados
│   └── model_rf.joblib               #   Random Forest serializado
│
├── src/                              # Código fuente
│   ├── __init__.py
│   ├── ml_engine/                    # Motor de Machine Learning
│   │   ├── __init__.py
│   │   └── trainer.py                #   Dataset sintético + RF + evaluación
│   ├── network/                      # Captura de red
│   │   ├── __init__.py
│   │   └── sniffer.py                #   Scapy + agregación + inferencia ML
│   └── dashboard/                    # Interfaz de usuario
│       ├── __init__.py
│       └── app.py                    #   Dashboard Streamlit
│
├── train.py                          # Entry point → entrenamiento
└── capture.py                        # Entry point → sniffer
```

## Flujo de Datos

```
┌──────────────┐     ┌───────────────────┐     ┌───────────────┐
│    Scapy     │────▶│  FlowAggregator   │────▶│  MLPredictor  │
│   Sniffer    │     │ (Sliding Window)  │     │(Random Forest)│
└──────────────┘     └───────────────────┘     └───────┬───────┘
                                                        │
┌──────────────┐     ┌───────────────────┐     ┌───────▼───────┐
│  Simulador   │────▶│   AlertWriter     │────▶│  flow_alerts  │
│  (--simulate)│     │    (JSON)         │     │    .json      │
└──────────────┘     └───────────────────┘     └───────┬───────┘
                                                        │
                                                ┌───────▼───────┐
                                                │   Streamlit   │
                                                │   Dashboard   │
                                                └───────────────┘
```

## Requisitos Previos

- **Python** 3.10 o superior
- **Npcap** (Windows) — [Descargar](https://npcap.com/) — solo si usas captura real

## Instalación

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

## Uso Rápido

### Paso 1 — Entrenar el modelo

```bash
python train.py
```

Genera un dataset sintético IoT-23 (5000 muestras, 10 features), entrena un Random Forest
y exporta `models/model_rf.joblib`.

### Paso 2 — Iniciar el sniffer

```bash
# Modo simulación (sin privilegios, ideal para demo)
python capture.py --simulate

# Simulación por 2 minutos
python capture.py --simulate -d 120

# Captura real (requiere admin + Npcap en Windows)
python capture.py
```

Los resultados se guardan en `data/flow_alerts.json`.

### Paso 3 — Abrir el dashboard

```bash
streamlit run src/dashboard/app.py
```

Navega a `http://localhost:8501`. El dashboard se actualiza automáticamente cada 5 segundos.

## Features del Modelo (10)

| Feature | Descripción |
|---------|-------------|
| `duration` | Duración del flujo (segundos) |
| `orig_bytes` | Bytes enviados por el origen |
| `resp_bytes` | Bytes enviados por el destino |
| `orig_pkts` | Paquetes enviados por el origen |
| `resp_pkts` | Paquetes enviados por el destino |
| `proto_tcp` | 1 si protocolo TCP |
| `proto_udp` | 1 si protocolo UDP |
| `service_dns` | 1 si puerto 53 (DNS) involucrado |
| `service_http` | 1 si puerto 80/443 (HTTP/S) involucrado |
| `failed_logins` | Intentos de login fallidos |

## Variables de Entorno

| Variable | Default | Descripción |
|----------|---------|-------------|
| `NIDS_INTERFACE` | auto | Interfaz de red para captura |
| `NIDS_FLOW_TIMEOUT` | `10.0` | Timeout de flujos (segundos) |
| `NIDS_FLUSH_INTERVAL` | `2.0` | Intervalo de flush (segundos) |
| `NIDS_BPF_FILTER` | `ip` | Filtro BPF para Scapy |

## Notas

- El sniffer requiere **permisos de administrador** para captura real.
- En Windows, asegúrate de tener **Npcap** instalado.
- Usa `--simulate` para pruebas sin privilegios.
- El modelo debe entrenarse (`python train.py`) antes de usar el sniffer.
