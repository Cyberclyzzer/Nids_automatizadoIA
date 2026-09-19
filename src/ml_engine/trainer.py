"""
trainer.py — Entrenamiento del modelo Random Forest para el NIDS.

Genera un dataset sintético con las 10 características clásicas del dataset
IoT-23 / NetFlow, limpia datos (NaN, infinitos), entrena un RandomForestClassifier
y exporta el modelo entrenado como 'model_rf.joblib'.

Features:
    duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts,
    proto_tcp, proto_udp, service_dns, service_http, failed_logins

Uso:
    python train.py
    python -m src.ml_engine.trainer
"""

from __future__ import annotations

import sys
import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

# ──────────────────────────────────────────────
# Resolución de rutas
# ──────────────────────────────────────────────

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import settings  # noqa: E402

log = logging.getLogger(__name__)


# ╔══════════════════════════════════════════════════════════════╗
# ║  GENERACIÓN DE DATASET SINTÉTICO                             ║
# ╚══════════════════════════════════════════════════════════════╝


def generate_synthetic_dataset(
    n_samples: int = 5000,
    random_state: int = 42,
) -> pd.DataFrame:
    """Genera un dataset sintético inspirado en IoT-23 / NetFlow.

    El dataset contiene patrones realistas:
    - Tráfico benigno: conexiones cortas, pocos bytes, sin failed_logins
    - Tráfico botnet/malicioso: conexiones largas, muchos bytes, múltiples
      intentos de login fallidos, uso de puertos sospechosos

    Args:
        n_samples: Número total de muestras a generar.
        random_state: Semilla para reproducibilidad.

    Returns:
        DataFrame con las 10 features + columna 'label' (0=Normal, 1=Amenaza).
    """
    rng = np.random.RandomState(random_state)
    n_benign = int(n_samples * 0.70)
    n_malicious = n_samples - n_benign

    log.info("Generando %d muestras benignas y %d maliciosas ...", n_benign, n_malicious)

    # ── Tráfico benigno ──
    benign = pd.DataFrame({
        "duration":      rng.exponential(scale=5.0, size=n_benign),
        "orig_bytes":    rng.randint(40, 1500, size=n_benign),
        "resp_bytes":    rng.randint(40, 5000, size=n_benign),
        "orig_pkts":     rng.randint(1, 20, size=n_benign),
        "resp_pkts":     rng.randint(1, 30, size=n_benign),
        "proto_tcp":     rng.choice([0, 1], size=n_benign, p=[0.3, 0.7]),
        "proto_udp":     np.zeros(n_benign),
        "service_dns":   rng.choice([0, 1], size=n_benign, p=[0.7, 0.3]),
        "service_http":  rng.choice([0, 1], size=n_benign, p=[0.4, 0.6]),
        "failed_logins": rng.choice([0, 1], size=n_benign, p=[0.95, 0.05]),
        "label":         np.zeros(n_benign, dtype=int),
    })
    benign["proto_udp"] = 1 - benign["proto_tcp"]

    # ── Tráfico malicioso / botnet ──
    malicious = pd.DataFrame({
        "duration":      rng.exponential(scale=120.0, size=n_malicious),
        "orig_bytes":    rng.randint(500, 50000, size=n_malicious),
        "resp_bytes":    rng.randint(100, 30000, size=n_malicious),
        "orig_pkts":     rng.randint(10, 500, size=n_malicious),
        "resp_pkts":     rng.randint(5, 200, size=n_malicious),
        "proto_tcp":     rng.choice([0, 1], size=n_malicious, p=[0.4, 0.6]),
        "proto_udp":     np.zeros(n_malicious),
        "service_dns":   rng.choice([0, 1], size=n_malicious, p=[0.5, 0.5]),
        "service_http":  rng.choice([0, 1], size=n_malicious, p=[0.6, 0.4]),
        "failed_logins": rng.randint(0, 15, size=n_malicious),
        "label":         np.ones(n_malicious, dtype=int),
    })
    malicious["proto_udp"] = 1 - malicious["proto_tcp"]

    # ── Combinar y mezclar ──
    df = pd.concat([benign, malicious], ignore_index=True)
    df = df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)

    # ── Inyectar ruido realista (NaN e infinitos) ──
    noise_nan = rng.choice(len(df), size=int(len(df) * 0.02), replace=False)
    df.loc[noise_nan[:len(noise_nan) // 2], "duration"] = np.nan
    df.loc[noise_nan[len(noise_nan) // 2:], "orig_bytes"] = np.nan

    noise_inf = rng.choice(len(df), size=int(len(df) * 0.01), replace=False)
    df.loc[noise_inf, "resp_bytes"] = np.inf

    log.info(
        "Dataset generado: %d filas × %d columnas (NaN: %d, Inf: %d)",
        len(df), len(df.columns),
        df.isna().sum().sum(),
        np.isinf(df.select_dtypes(include=[np.number]).values).sum(),
    )
    return df


# ╔══════════════════════════════════════════════════════════════╗
# ║  LIMPIEZA DE DATOS                                           ║
# ╚══════════════════════════════════════════════════════════════╝


def clean_data(df: pd.DataFrame, feature_cols: list[str]) -> pd.DataFrame:
    """Limpia el dataset: reemplaza infinitos por NaN e imputa con mediana.

    Args:
        df: DataFrame con posibles NaN e infinitos.
        feature_cols: Lista de columnas de features a limpiar.

    Returns:
        DataFrame limpio sin NaN ni infinitos en las features.
    """
    log.info("Limpiando datos (NaN e infinitos) ...")
    df_clean = df.copy()

    for col in feature_cols:
        df_clean[col] = df_clean[col].replace([np.inf, -np.inf], np.nan)
        median_val = df_clean[col].median()
        nan_count = df_clean[col].isna().sum()
        if nan_count > 0:
            df_clean[col] = df_clean[col].fillna(median_val)
            log.info("  → '%s': %d valores imputados (mediana=%.2f)", col, nan_count, median_val)

    remaining_nan = df_clean[feature_cols].isna().sum().sum()
    remaining_inf = np.isinf(df_clean[feature_cols].select_dtypes(include=[np.number]).values).sum()
    log.info("Limpieza completada: NaN=%d, Inf=%d", remaining_nan, remaining_inf)
    return df_clean


# ╔══════════════════════════════════════════════════════════════╗
# ║  ENTRENAMIENTO Y EVALUACIÓN                                  ║
# ╚══════════════════════════════════════════════════════════════╝


def train_model(
    df: pd.DataFrame,
    feature_cols: list[str],
    label_col: str = "label",
) -> tuple[RandomForestClassifier, StandardScaler, dict[str, Any]]:
    """Entrena un RandomForestClassifier y evalúa su rendimiento.

    Args:
        df: DataFrame limpio con features y etiquetas.
        feature_cols: Columnas de features.
        label_col: Nombre de la columna de etiquetas.

    Returns:
        Tupla (clasificador, escalador, métricas).
    """
    X = df[feature_cols].values.astype(np.float64)
    y = df[label_col].values.astype(int)

    log.info("Distribución: Normal=%d, Amenaza=%d", (y == 0).sum(), (y == 1).sum())

    # ── Split estratificado ──
    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=settings.ml.test_size,
        random_state=settings.ml.random_state,
        stratify=y,
    )
    log.info("Split: entrenamiento=%d, prueba=%d", len(X_train), len(X_test))

    # ── Escalado ──
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # ── Entrenamiento ──
    log.info("Entrenando RandomForestClassifier (n_estimators=%d) ...", settings.ml.n_estimators)
    clf = RandomForestClassifier(
        n_estimators=settings.ml.n_estimators,
        max_depth=settings.ml.max_depth,
        class_weight=settings.ml.class_weight,
        n_jobs=settings.ml.n_jobs,
        random_state=settings.ml.random_state,
        verbose=0,
    )

    try:
        clf.fit(X_train_scaled, y_train)
        log.info("✅ Entrenamiento completado")
    except Exception as e:
        log.error("❌ Error durante el entrenamiento: %s", e)
        raise

    # ── Evaluación ──
    y_pred = clf.predict(X_test_scaled)
    target_names = ["Normal (0)", "Amenaza (1)"]

    report_str = classification_report(y_test, y_pred, target_names=target_names)
    report_dict = classification_report(y_test, y_pred, target_names=target_names, output_dict=True)
    cm = confusion_matrix(y_test, y_pred)
    f1 = f1_score(y_test, y_pred, average="weighted")

    log.info("\n" + "=" * 60)
    log.info("  CLASSIFICATION REPORT")
    log.info("=" * 60)
    log.info("\n%s", report_str)
    log.info("Confusion Matrix:\n%s", cm)
    log.info("F1-Score (weighted): %.4f", f1)
    log.info("Accuracy: %.4f", report_dict["accuracy"])

    # ── Importancia de features ──
    importances = clf.feature_importances_
    feature_importance = sorted(zip(feature_cols, importances), key=lambda x: x[1], reverse=True)
    log.info("\n── Importancia de Features ──")
    for feat, imp in feature_importance:
        log.info("  %-20s → %.4f", feat, imp)

    metrics = {
        "accuracy": report_dict["accuracy"],
        "f1_weighted": f1,
        "classification_report": report_dict,
        "confusion_matrix": cm.tolist(),
        "feature_importance": {feat: float(imp) for feat, imp in feature_importance},
    }
    return clf, scaler, metrics


# ╔══════════════════════════════════════════════════════════════╗
# ║  EXPORTACIÓN Y CARGA DEL MODELO                              ║
# ╚══════════════════════════════════════════════════════════════╝


def export_model(
    clf: RandomForestClassifier,
    scaler: StandardScaler,
    feature_cols: list[str],
    path: Path | None = None,
) -> Path:
    """Serializa el modelo, escalador y metadata con joblib.

    Args:
        clf: Clasificador entrenado.
        scaler: Escalador ajustado.
        feature_cols: Lista de columnas de features.
        path: Ruta de destino. None usa la ruta de config.

    Returns:
        Path absoluta del archivo exportado.
    """
    path = path or settings.paths.trained_model
    path.parent.mkdir(parents=True, exist_ok=True)

    model_bundle = {
        "classifier": clf,
        "scaler": scaler,
        "feature_columns": feature_cols,
        "classes": {0: "Normal", 1: "Amenaza"},
    }

    try:
        joblib.dump(model_bundle, path)
        size_mb = path.stat().st_size / (1024 * 1024)
        log.info("✅ Modelo exportado: %s (%.2f MB)", path, size_mb)
        return path.resolve()
    except Exception as e:
        log.error("❌ Error exportando modelo: %s", e)
        raise


def load_model(path: Path | None = None) -> dict:
    """Carga un bundle de modelo previamente entrenado.

    Args:
        path: Ruta al archivo .joblib. None usa la ruta de config.

    Returns:
        Diccionario con 'classifier', 'scaler', 'feature_columns', 'classes'.

    Raises:
        FileNotFoundError: Si el archivo no existe.
    """
    path = path or settings.paths.trained_model
    if not path.exists():
        raise FileNotFoundError(f"Modelo no encontrado: {path}")
    bundle = joblib.load(path)
    log.info("Modelo cargado desde %s", path)
    return bundle


def predict_flow(
    bundle: dict,
    flow_features: list[float] | np.ndarray,
) -> tuple[str, float]:
    """Realiza predicción sobre un vector de features de un flujo.

    Args:
        bundle: Bundle del modelo (dict con classifier, scaler, etc.).
        flow_features: Vector numérico con las 10 features.

    Returns:
        Tupla (etiqueta, confianza).
    """
    X = np.array(flow_features).reshape(1, -1)
    X_scaled = bundle["scaler"].transform(X)
    prediction = bundle["classifier"].predict(X_scaled)[0]
    probabilities = bundle["classifier"].predict_proba(X_scaled)[0]
    confidence = float(np.max(probabilities))
    label = bundle["classes"].get(int(prediction), "Desconocido")
    return label, confidence


# ╔══════════════════════════════════════════════════════════════╗
# ║  PUNTO DE ENTRADA                                            ║
# ╚══════════════════════════════════════════════════════════════╝


def main() -> None:
    """Flujo completo: genera datos → limpia → entrena → evalúa → exporta."""
    feature_cols = list(settings.ml.feature_columns)

    log.info("=" * 60)
    log.info("  NIDS — Entrenamiento del Modelo Random Forest")
    log.info("=" * 60)

    # 1. Generar dataset sintético
    log.info("\n📊 Fase 1: Generación de dataset sintético")
    try:
        df = generate_synthetic_dataset(random_state=settings.ml.random_state)
    except Exception as e:
        log.error("Error generando dataset: %s", e)
        sys.exit(1)

    # Guardar CSV para referencia
    try:
        csv_path = settings.paths.data_raw / "synthetic_iot23.csv"
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(csv_path, index=False)
        log.info("Dataset guardado en: %s", csv_path)
    except Exception as e:
        log.warning("No se pudo guardar CSV: %s (continuando...)", e)

    # 2. Limpiar datos
    log.info("\n🧹 Fase 2: Limpieza de datos")
    try:
        df_clean = clean_data(df, feature_cols)
    except Exception as e:
        log.error("Error limpiando datos: %s", e)
        sys.exit(1)

    # 3. Entrenar modelo
    log.info("\n🤖 Fase 3: Entrenamiento del modelo")
    try:
        clf, scaler, metrics = train_model(df_clean, feature_cols)
    except Exception as e:
        log.error("Error entrenando modelo: %s", e)
        sys.exit(1)

    # 4. Exportar modelo
    log.info("\n💾 Fase 4: Exportación del modelo")
    try:
        export_model(clf, scaler, feature_cols)
    except Exception as e:
        log.error("Error exportando modelo: %s", e)
        sys.exit(1)

    # 5. Verificar carga
    log.info("\n🔍 Fase 5: Verificación de carga")
    try:
        bundle = load_model()
        dummy = [0.0] * len(feature_cols)
        label, conf = predict_flow(bundle, dummy)
        log.info("✅ Verificación: predicción=%s, confianza=%.4f", label, conf)
    except Exception as e:
        log.error("❌ Verificación fallida: %s", e)
        sys.exit(1)

    log.info("\n" + "=" * 60)
    log.info("  ✅ Entrenamiento finalizado exitosamente")
    log.info("  Modelo: %s", settings.paths.trained_model)
    log.info("  Accuracy: %.4f | F1-Score: %.4f", metrics["accuracy"], metrics["f1_weighted"])
    log.info("=" * 60)


if __name__ == "__main__":
    main()
