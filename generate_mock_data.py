import pandas as pd
import numpy as np
import os
from pathlib import Path

# Asegurar que el directorio existe
data_dir = Path("data/raw")
data_dir.mkdir(parents=True, exist_ok=True)

# Parámetros
n_samples = 1000
np.random.seed(42)

# Features
duration = np.random.uniform(0.1, 100.0, n_samples)
orig_bytes = np.random.randint(40, 1500, n_samples)
resp_bytes = np.random.randint(0, 5000, n_samples)
orig_pkts = np.random.randint(1, 100, n_samples)
orig_ip_bytes = orig_bytes + np.random.randint(0, 100, n_samples)
resp_pkts = np.random.randint(0, 100, n_samples)
resp_ip_bytes = resp_bytes + np.random.randint(0, 100, n_samples)

# Etiquetas ("Benign", "Malicious")
labels = np.random.choice(["Benign", "Malicious"], size=n_samples, p=[0.7, 0.3])

# Crear DataFrame
df = pd.DataFrame({
    "duration": duration,
    "orig_bytes": orig_bytes,
    "resp_bytes": resp_bytes,
    "orig_pkts": orig_pkts,
    "orig_ip_bytes": orig_ip_bytes,
    "resp_pkts": resp_pkts,
    "resp_ip_bytes": resp_ip_bytes,
    "label": labels
})

# Inyectar algunos NaNs y valores infinitos para probar los transformadores
df.loc[10:20, "duration"] = np.nan
df.loc[30:40, "orig_bytes"] = np.inf

# Guardar CSV
csv_path = data_dir / "iot23_combined.csv"
df.to_csv(csv_path, index=False)
print(f"✅ Creado dataset sintético en: {csv_path} ({n_samples} flujos)")
