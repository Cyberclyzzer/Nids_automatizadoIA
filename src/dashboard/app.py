"""
app.py — Dashboard Streamlit del NIDS (Network Intrusion Detection System).

Panel de control interactivo en tiempo real que muestra:
- Métricas KPI: flujos analizados, IPs monitorizadas, alertas activas
- Tabla interactiva de eventos sospechosos con color-coding por severidad
- Módulo de recomendaciones correctivas (bloqueo iptables/netsh, aislamiento)
- Gráfico de barras de actividad por puerto (Plotly interactivo)

Lee datos de 'data/flow_alerts.json' (generado por el sniffer).

Uso:
    streamlit run src/dashboard/app.py
"""

from __future__ import annotations

import json
import platform
import sys
import time
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# ──────────────────────────────────────────────
# Resolución de rutas
# ──────────────────────────────────────────────

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import settings  # noqa: E402

IS_WINDOWS = platform.system() == "Windows"
ALERTS_PATH = settings.paths.alerts_json
REFRESH_INTERVAL = 5


# ╔══════════════════════════════════════════════════════════════╗
# ║  CONFIGURACIÓN DE PÁGINA Y TEMA                              ║
# ╚══════════════════════════════════════════════════════════════╝


st.set_page_config(
    page_title="NIDS — Sistema de Detección de Intrusiones",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# CSS personalizado — tema premium oscuro
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');
    html, body, [class*="css"] { font-family: 'Inter', sans-serif; }

    .main-header {
        background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);
        padding: 1.5rem 2rem;
        border-radius: 16px;
        margin-bottom: 1.5rem;
        border: 1px solid rgba(255,255,255,0.08);
        box-shadow: 0 8px 32px rgba(0,0,0,0.3);
    }
    .main-header h1 { color: #fff; font-size: 2rem; font-weight: 700; margin: 0; letter-spacing: -0.5px; }
    .main-header p  { color: rgba(255,255,255,0.6); font-size: 0.95rem; margin: 0.3rem 0 0 0; }

    .kpi-card {
        background: linear-gradient(135deg, #1a1a2e, #16213e);
        padding: 1.4rem 1.6rem; border-radius: 14px;
        border: 1px solid rgba(255,255,255,0.06);
        box-shadow: 0 4px 20px rgba(0,0,0,0.2);
        transition: transform 0.2s ease, box-shadow 0.2s ease;
    }
    .kpi-card:hover { transform: translateY(-2px); box-shadow: 0 8px 30px rgba(0,0,0,0.3); }
    .kpi-value  { font-size: 2.4rem; font-weight: 700; margin: 0.3rem 0; letter-spacing: -1px; }
    .kpi-label  { font-size: 0.85rem; color: rgba(255,255,255,0.5); text-transform: uppercase; letter-spacing: 1px; font-weight: 500; }
    .kpi-icon   { font-size: 1.6rem; margin-bottom: 0.3rem; }

    .status-bar {
        background: rgba(46,213,115,0.08); border: 1px solid rgba(46,213,115,0.2);
        border-radius: 10px; padding: 0.6rem 1rem; font-size: 0.85rem; color: rgba(255,255,255,0.7);
    }
    .status-offline { background: rgba(255,71,87,0.08); border: 1px solid rgba(255,71,87,0.2); }

    .sidebar-info {
        background: rgba(255,255,255,0.03); border-radius: 10px; padding: 1rem;
        border: 1px solid rgba(255,255,255,0.06); margin-bottom: 1rem;
    }

    footer { visibility: hidden; }
    #MainMenu { visibility: hidden; }
</style>
""", unsafe_allow_html=True)


# ╔══════════════════════════════════════════════════════════════╗
# ║  CARGA DE DATOS                                              ║
# ╚══════════════════════════════════════════════════════════════╝


@st.cache_data(ttl=REFRESH_INTERVAL)
def load_alert_data() -> dict:
    """Carga datos de alertas desde el JSON generado por el sniffer."""
    try:
        if ALERTS_PATH.exists():
            with open(ALERTS_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        return {"flows": [], "total_flows": 0, "total_threats": 0, "unique_ips": 0}
    except Exception as e:
        st.error(f"Error leyendo datos: {e}")
        return {"flows": [], "total_flows": 0, "total_threats": 0, "unique_ips": 0}


def severity_emoji(sev: str) -> str:
    return {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}.get(sev, "⚪")


# ╔══════════════════════════════════════════════════════════════╗
# ║  HEADER                                                      ║
# ╚══════════════════════════════════════════════════════════════╝


st.markdown("""
<div class="main-header">
    <h1>🛡️ NIDS — Network Intrusion Detection System</h1>
    <p>Panel de control en tiempo real · Random Forest · Detección de amenazas IoT</p>
</div>
""", unsafe_allow_html=True)


# ╔══════════════════════════════════════════════════════════════╗
# ║  SIDEBAR                                                     ║
# ╚══════════════════════════════════════════════════════════════╝


with st.sidebar:
    st.markdown("### ⚙️ Configuración")
    st.markdown(f"""
    <div class="sidebar-info">
        <strong>📂 Fuente de datos</strong><br><code>{ALERTS_PATH.name}</code><br><br>
        <strong>🔄 Auto-refresh</strong><br>Cada {REFRESH_INTERVAL}s<br><br>
        <strong>💻 Plataforma</strong><br>{"Windows" if IS_WINDOWS else "Linux/macOS"}
    </div>
    """, unsafe_allow_html=True)

    if st.button("🔄 Actualizar ahora", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

    st.markdown("---")
    st.markdown("### 📋 Instrucciones")
    st.markdown("""
    1. **Entrenar modelo:**
       ```bash
       python train.py
       ```
    2. **Iniciar sniffer:**
       ```bash
       python capture.py --simulate
       ```
    3. Este dashboard se actualiza solo.
    """)

    st.markdown("---")
    st.markdown("### 🔍 Filtros")
    severity_filter = st.multiselect(
        "Severidad:", ["critical", "high", "medium", "low"],
        default=["critical", "high", "medium", "low"],
    )
    confidence_threshold = st.slider("Confianza mínima:", 0.0, 1.0, 0.5, 0.05)


# ╔══════════════════════════════════════════════════════════════╗
# ║  DATOS                                                       ║
# ╚══════════════════════════════════════════════════════════════╝


data = load_alert_data()
flows = data.get("flows", [])
total_flows = data.get("total_flows", len(flows))
total_threats = data.get("total_threats", 0)
unique_ips = data.get("unique_ips", 0)
last_updated = data.get("last_updated", "N/A")

df_all = pd.DataFrame(flows) if flows else pd.DataFrame()
df_threats = (
    df_all[df_all["is_threat"] == True].copy()
    if not df_all.empty and "is_threat" in df_all.columns
    else pd.DataFrame()
)

# Barra de estado
data_available = len(flows) > 0
status_cls = "status-bar" if data_available else "status-bar status-offline"
status_ico = "🟢" if data_available else "🔴"
status_txt = (
    f"Datos disponibles · Última actualización: {last_updated}"
    if data_available
    else "Sin datos — Ejecuta: python capture.py --simulate"
)
st.markdown(f'<div class="{status_cls}">{status_ico} {status_txt}</div>', unsafe_allow_html=True)
st.markdown("")


# ╔══════════════════════════════════════════════════════════════╗
# ║  MÉTRICAS KPI                                                ║
# ╚══════════════════════════════════════════════════════════════╝


c1, c2, c3, c4 = st.columns(4)

with c1:
    st.markdown(f"""<div class="kpi-card">
        <div class="kpi-icon">📊</div><div class="kpi-label">Flujos Analizados</div>
        <div class="kpi-value" style="color:#74b9ff;">{total_flows:,}</div>
    </div>""", unsafe_allow_html=True)
with c2:
    st.markdown(f"""<div class="kpi-card">
        <div class="kpi-icon">🌐</div><div class="kpi-label">IPs Monitorizadas</div>
        <div class="kpi-value" style="color:#a29bfe;">{unique_ips:,}</div>
    </div>""", unsafe_allow_html=True)
with c3:
    tc = "#ff4757" if total_threats > 0 else "#2ed573"
    st.markdown(f"""<div class="kpi-card">
        <div class="kpi-icon">🚨</div><div class="kpi-label">Alertas Maliciosas</div>
        <div class="kpi-value" style="color:{tc};">{total_threats:,}</div>
    </div>""", unsafe_allow_html=True)
with c4:
    st.markdown(f"""<div class="kpi-card">
        <div class="kpi-icon">✅</div><div class="kpi-label">Flujos Normales</div>
        <div class="kpi-value" style="color:#2ed573;">{total_flows - total_threats:,}</div>
    </div>""", unsafe_allow_html=True)

st.markdown("")


# ╔══════════════════════════════════════════════════════════════╗
# ║  TABLA DE EVENTOS SOSPECHOSOS                                ║
# ╚══════════════════════════════════════════════════════════════╝


st.markdown("### 🔍 Eventos Sospechosos")

if not df_threats.empty:
    df_f = df_threats.copy()
    if "severity" in df_f.columns:
        df_f = df_f[df_f["severity"].isin(severity_filter)]
    if "confidence" in df_f.columns:
        df_f = df_f[df_f["confidence"] >= confidence_threshold]
    if "timestamp" in df_f.columns:
        df_f = df_f.sort_values("timestamp", ascending=False)

    if not df_f.empty:
        display = pd.DataFrame()
        if "timestamp" in df_f.columns:
            display["⏰ Hora"] = df_f["timestamp"].apply(lambda x: x.split("T")[1][:8] if "T" in str(x) else str(x))
        if "src_ip" in df_f.columns:
            display["🔴 IP Origen"] = df_f["src_ip"].values
        if "dst_ip" in df_f.columns:
            display["🟢 IP Destino"] = df_f["dst_ip"].values
        if "dst_port" in df_f.columns:
            display["🔌 Puerto"] = df_f["dst_port"].values
        if "proto_name" in df_f.columns:
            display["📡 Proto"] = df_f["proto_name"].values
        if "confidence" in df_f.columns:
            display["📊 Confianza"] = df_f["confidence"].apply(lambda x: f"{x*100:.1f}%").values
        if "severity" in df_f.columns:
            display["⚠️ Severidad"] = df_f["severity"].apply(lambda x: f"{severity_emoji(x)} {x.upper()}").values

        st.dataframe(display.head(50), use_container_width=True, hide_index=True, height=350)
        st.caption(f"Mostrando {min(len(df_f), 50)} de {len(df_f)} eventos")
    else:
        st.info("No hay eventos con los filtros seleccionados.")
else:
    if data_available:
        st.success("✅ Sin amenazas detectadas. Tráfico normal.")
    else:
        st.info("📭 Sin datos. Ejecuta el sniffer para comenzar.")

st.markdown("")


# ╔══════════════════════════════════════════════════════════════╗
# ║  GRÁFICOS                                                    ║
# ╚══════════════════════════════════════════════════════════════╝


col_left, col_right = st.columns(2)

with col_left:
    st.markdown("### 📊 Actividad por Puerto")
    if not df_all.empty and "dst_port" in df_all.columns:
        pc = df_all["dst_port"].value_counts().head(15).reset_index()
        pc.columns = ["Puerto", "Flujos"]
        pc["Puerto"] = pc["Puerto"].astype(str)
        sus = {"23", "445", "502", "1883", "3389", "5900", "4444", "6667", "31337"}
        pc["Tipo"] = pc["Puerto"].apply(lambda p: "⚠️ Sospechoso" if p in sus else "✅ Normal")

        fig = px.bar(
            pc, x="Puerto", y="Flujos", color="Tipo",
            color_discrete_map={"⚠️ Sospechoso": "#ff4757", "✅ Normal": "#74b9ff"},
            template="plotly_dark",
        )
        fig.update_layout(
            plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
            font=dict(family="Inter", size=12),
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
            margin=dict(l=20, r=20, t=30, b=20), height=400,
            xaxis_title="Puerto Destino", yaxis_title="Flujos",
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("Sin datos de puertos.")

with col_right:
    st.markdown("### 🎯 Distribución de Severidad")
    if not df_threats.empty and "severity" in df_threats.columns:
        sc = df_threats["severity"].value_counts().reset_index()
        sc.columns = ["Severidad", "Cantidad"]
        colors_map = {"critical": "#ff4757", "high": "#ff6b35", "medium": "#ffa502", "low": "#3498db"}

        fig2 = go.Figure(data=[go.Pie(
            labels=sc["Severidad"].str.upper(), values=sc["Cantidad"], hole=0.55,
            marker=dict(
                colors=[colors_map.get(s, "#95a5a6") for s in sc["Severidad"]],
                line=dict(color="rgba(0,0,0,0.3)", width=2),
            ),
            textinfo="label+percent", textfont=dict(size=13, family="Inter"),
        )])
        fig2.update_layout(
            plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
            font=dict(family="Inter", size=12, color="white"), showlegend=False,
            margin=dict(l=20, r=20, t=30, b=20), height=400,
            annotations=[dict(
                text=f"<b>{len(df_threats)}</b><br>alertas", x=0.5, y=0.5,
                font=dict(size=20, color="white", family="Inter"), showarrow=False,
            )],
        )
        st.plotly_chart(fig2, use_container_width=True)
    else:
        st.info("Sin datos de severidad.")

st.markdown("")


# ╔══════════════════════════════════════════════════════════════╗
# ║  RECOMENDACIONES CORRECTIVAS                                 ║
# ╚══════════════════════════════════════════════════════════════╝


st.markdown("### 🛠️ Recomendaciones Correctivas")

if not df_threats.empty and "src_ip" in df_threats.columns:
    threat_ips = df_threats.groupby("src_ip").agg(
        total_alerts=("src_ip", "count"),
        avg_confidence=("confidence", "mean"),
        ports_targeted=("dst_port", lambda x: list(x.unique())),
    ).sort_values("total_alerts", ascending=False).head(10)

    for ip, row in threat_ips.iterrows():
        avg_c = row["avg_confidence"]
        total = row["total_alerts"]
        ports = row["ports_targeted"]

        if avg_c >= 0.90:
            se, st_txt = "🔴", "CRÍTICA"
        elif avg_c >= 0.75:
            se, st_txt = "🟠", "ALTA"
        elif avg_c >= 0.60:
            se, st_txt = "🟡", "MEDIA"
        else:
            se, st_txt = "🔵", "BAJA"

        with st.expander(
            f"{se} **{ip}** — {total} alertas — Confianza: {avg_c*100:.1f}% — {st_txt}",
            expanded=(avg_c >= 0.85),
        ):
            st.markdown(f"**Puertos afectados:** `{', '.join(map(str, ports))}`")

            st.markdown("---")
            st.markdown("#### 🔒 Acciones Correctivas")

            # Bloqueo de IP
            st.markdown("**1. Bloqueo de IP:**")
            if IS_WINDOWS:
                cmd = f'netsh advfirewall firewall add rule name="NIDS_Block_{ip}" dir=in action=block remoteip={ip}'
                uncmd = f'netsh advfirewall firewall delete rule name="NIDS_Block_{ip}"'
            else:
                cmd = f"sudo iptables -A INPUT -s {ip} -j DROP"
                uncmd = f"sudo iptables -D INPUT -s {ip} -j DROP"
            st.code(cmd, language="bash")
            st.caption(f"Desbloquear: `{uncmd}`")

            # Aislamiento de puertos
            st.markdown("**2. Aislamiento de puertos:**")
            for port in ports[:5]:
                if IS_WINDOWS:
                    pcmd = f'netsh advfirewall firewall add rule name="NIDS_Port_{port}" dir=in action=block localport={port} protocol=tcp'
                else:
                    pcmd = f"sudo iptables -A INPUT -p tcp --dport {port} -j DROP"
                st.code(pcmd, language="bash")

            # Advertencia firmware
            st.markdown("**3. Verificación de firmware:**")
            st.warning(
                f"⚠️ **Verifica el firmware** del dispositivo en {ip}. "
                "Las botnets IoT explotan firmware desactualizado y credenciales por defecto."
                "\n\n**Acciones:**"
                "\n- Actualiza el firmware a la última versión"
                "\n- Cambia credenciales por defecto (admin/admin)"
                "\n- Deshabilita servicios innecesarios (Telnet, UPnP)"
                "\n- Aísla el dispositivo en una VLAN dedicada"
            )
else:
    if data_available:
        st.success("✅ Sin IPs maliciosas. Red limpia.")
    else:
        st.info("📭 Las recomendaciones aparecerán al detectar amenazas.")

st.markdown("")


# ╔══════════════════════════════════════════════════════════════╗
# ║  TIMELINE DE AMENAZAS                                        ║
# ╚══════════════════════════════════════════════════════════════╝


if not df_threats.empty and "timestamp" in df_threats.columns:
    st.markdown("### 📈 Timeline de Amenazas")
    try:
        df_tl = df_threats.copy()
        df_tl["ts"] = pd.to_datetime(df_tl["timestamp"], errors="coerce")
        df_tl = df_tl.dropna(subset=["ts"])
        if not df_tl.empty:
            df_tl["min"] = df_tl["ts"].dt.floor("min")
            tl = df_tl.groupby("min").size().reset_index(name="Amenazas")

            fig3 = px.area(tl, x="min", y="Amenazas", template="plotly_dark", color_discrete_sequence=["#ff4757"])
            fig3.update_layout(
                plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
                font=dict(family="Inter", size=12), margin=dict(l=20, r=20, t=20, b=20),
                height=300, xaxis_title="Tiempo", yaxis_title="Amenazas/minuto",
            )
            fig3.update_traces(fill="tozeroy", fillcolor="rgba(255,71,87,0.15)", line=dict(color="#ff4757", width=2))
            st.plotly_chart(fig3, use_container_width=True)
    except Exception as e:
        st.warning(f"Error en timeline: {e}")


# ╔══════════════════════════════════════════════════════════════╗
# ║  TABLA COMPLETA                                              ║
# ╚══════════════════════════════════════════════════════════════╝


with st.expander("📋 Ver todos los flujos analizados", expanded=False):
    if not df_all.empty:
        vcols = [c for c in [
            "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
            "proto_name", "label", "confidence", "duration", "orig_bytes", "resp_bytes",
        ] if c in df_all.columns]
        if vcols:
            dv = df_all[vcols].copy()
            if "timestamp" in dv.columns:
                dv = dv.sort_values("timestamp", ascending=False)
            st.dataframe(dv.head(100), use_container_width=True, hide_index=True, height=400)
            st.caption(f"{min(len(dv), 100)} de {len(df_all)} flujos")
    else:
        st.info("Sin flujos.")


# ╔══════════════════════════════════════════════════════════════╗
# ║  FOOTER + AUTO-REFRESH                                       ║
# ╚══════════════════════════════════════════════════════════════╝


st.markdown("---")
st.markdown(
    "<div style='text-align:center; color:rgba(255,255,255,0.3); font-size:0.8rem;'>"
    f"🛡️ NIDS · Random Forest · Scapy · Streamlit · Auto-refresh: {REFRESH_INTERVAL}s"
    "</div>",
    unsafe_allow_html=True,
)

time.sleep(REFRESH_INTERVAL)
st.rerun()
