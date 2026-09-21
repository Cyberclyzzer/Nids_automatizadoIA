"""
trainer.py — Entrenamiento del modelo Random Forest para el NIDS.

Pipeline formal scikit-learn con transformadores custom:
    InfinityReplacer → NaNImputer → FeatureScaler → RandomForestClassifier

Vector de 7 features NetFlow bidireccional:
    duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts, total_bytes, total_pkts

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
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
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
# ║  TRANSFORMADORES CUSTOM DEL PIPELINE                         ║
# ╚══════════════════════════════════════════════════════════════╝


class InfinityReplacer(BaseEstimator, TransformerMixin):
    """Reemplaza valores ±Inf por la mediana de cada columna.

    En el fit() calcula las medianas ignorando Inf/NaN.
    En el transform() reemplaza ±Inf por la mediana correspondiente.
    """

    def __init__(self) -> None:
        self.medians_: np.ndarray | None = None

    def fit(self, X: np.ndarray, y: Any = None) -> "InfinityReplacer":
        """Calcula la mediana de cada columna ignorando Inf y NaN."""
        X_clean = X.copy().astype(np.float64)
        X_clean[~np.isfinite(X_clean)] = np.nan
        self.medians_ = np.nanmedian(X_clean, axis=0)
        # Si toda la columna es NaN/Inf, usar 0.0
        self.medians_ = np.where(np.isnan(self.medians_), 0.0, self.medians_)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        """Reemplaza ±Inf por la mediana de la columna."""
        X_out = X.copy().astype(np.float64)
        for col_idx in range(X_out.shape[1]):
            mask = np.isinf(X_out[:, col_idx])
            if mask.any():
                X_out[mask, col_idx] = self.medians_[col_idx]
        return X_out


class NaNImputer(BaseEstimator, TransformerMixin):
    """Imputa valores NaN con la mediana de cada columna.

    En el fit() calcula las medianas (post-InfinityReplacer, ya sin Inf).
    En el transform() rellena NaN con la mediana.
    """

    def __init__(self) -> None:
        self.medians_: np.ndarray | None = None

    def fit(self, X: np.ndarray, y: Any = None) -> "NaNImputer":
        """Calcula la mediana de cada columna ignorando NaN."""
        self.medians_ = np.nanmedian(X.astype(np.float64), axis=0)
        self.medians_ = np.where(np.isnan(self.medians_), 0.0, self.medians_)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        """Reemplaza NaN por la mediana de la columna."""
        X_out = X.copy().astype(np.float64)
        for col_idx in range(X_out.shape[1]):
            mask = np.isnan(X_out[:, col_idx])
            if mask.any():
                X_out[mask, col_idx] = self.medians_[col_idx]
        return X_out


class FeatureScaler(BaseEstimator, TransformerMixin):
    """Estandarización de features (media=0, varianza=1).

    Wrapper sobre StandardScaler para mantener consistencia
    en el naming del pipeline de la tesis.
    """

    def __init__(self) -> None:
        self._scaler = StandardScaler()

    def fit(self, X: np.ndarray, y: Any = None) -> "FeatureScaler":
        """Ajusta el escalador a los datos."""
        self._scaler.fit(X)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        """Aplica estandarización z-score."""
        return self._scaler.transform(X)


# ╔══════════════════════════════════════════════════════════════╗
# ║  CONSTRUCCIÓN DEL PIPELINE                                   ║
# ╚══════════════════════════════════════════════════════════════╝


def build_pipeline(
    n_estimators: int = 200,
    max_depth: int | None = None,
    class_weight: str = "balanced",
    n_jobs: int = -1,
    random_state: int = 42,
) -> Pipeline:
    """Construye el pipeline completo: limpieza → escalado → clasificación.

    Pipeline:
        1. InfinityReplacer — reemplaza ±Inf por mediana
        2. NaNImputer       — imputa NaN con mediana
        3. FeatureScaler    — estandarización z-score
        4. RandomForestClassifier — clasificador final

    Returns:
        sklearn.pipeline.Pipeline configurado.
    """
    return Pipeline([
        ("infinity_replacer", InfinityReplacer()),
        ("nan_imputer", NaNImputer()),
        ("feature_scaler", FeatureScaler()),
        ("classifier", RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            class_weight=class_weight,
            n_jobs=n_jobs,
            random_state=random_state,
            verbose=0,
        )),
    ])


# ╔══════════════════════════════════════════════════════════════╗
# ║  GENERACIÓN DE DATASET SINTÉTICO (7 FEATURES)               ║
# ╚══════════════════════════════════════════════════════════════╝


def generate_synthetic_dataset(
    n_samples: int = 5000,
    random_state: int = 42,
) -> pd.DataFrame:
    """Genera un dataset sintético inspirado en IoT-23 / NetFlow.

    El dataset contiene patrones realistas con 7 features NetFlow:
    - Tráfico benigno: conexiones cortas, pocos bytes, flujos ligeros
    - Tráfico botnet/malicioso: conexiones largas, muchos bytes, flujos pesados

    Features: duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts,
              total_bytes (derivada), total_pkts (derivada)

    Args:
        n_samples: Número total de muestras a generar.
        random_state: Semilla para reproducibilidad.

    Returns:
        DataFrame con las 7 features + columna 'label' (0=Normal, 1=Amenaza).
    """
    rng = np.random.RandomState(random_state)
    n_benign = int(n_samples * 0.70)
    n_malicious = n_samples - n_benign

    log.info("Generando %d muestras benignas y %d maliciosas ...", n_benign, n_malicious)

    # ── Tráfico benigno ──
    benign = pd.DataFrame({
        "duration":      rng.exponential(scale=5.0, size=n_benign),
        "orig_bytes":    rng.randint(40, 1500, size=n_benign).astype(float),
        "resp_bytes":    rng.randint(40, 5000, size=n_benign).astype(float),
        "orig_pkts":     rng.randint(1, 20, size=n_benign).astype(float),
        "resp_pkts":     rng.randint(1, 30, size=n_benign).astype(float),
        "label":         np.zeros(n_benign, dtype=int),
    })

    # ── Tráfico malicioso / botnet ──
    malicious = pd.DataFrame({
        "duration":      rng.exponential(scale=120.0, size=n_malicious),
        "orig_bytes":    rng.randint(500, 50000, size=n_malicious).astype(float),
        "resp_bytes":    rng.randint(100, 30000, size=n_malicious).astype(float),
        "orig_pkts":     rng.randint(10, 500, size=n_malicious).astype(float),
        "resp_pkts":     rng.randint(5, 200, size=n_malicious).astype(float),
        "label":         np.ones(n_malicious, dtype=int),
    })

    # ── Combinar y mezclar ──
    df = pd.concat([benign, malicious], ignore_index=True)
    df = df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)

    # ── Features derivadas ──
    df["total_bytes"] = df["orig_bytes"] + df["resp_bytes"]
    df["total_pkts"] = df["orig_pkts"] + df["resp_pkts"]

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
# ║  ENTRENAMIENTO Y EVALUACIÓN                                  ║
# ╚══════════════════════════════════════════════════════════════╝


def train_model(
    df: pd.DataFrame,
    feature_cols: list[str],
    label_col: str = "label",
) -> tuple[Pipeline, dict[str, Any]]:
    """Entrena el pipeline completo y evalúa su rendimiento.

    Args:
        df: DataFrame con features y etiquetas (puede contener NaN/Inf).
        feature_cols: Columnas de features.
        label_col: Nombre de la columna de etiquetas.

    Returns:
        Tupla (pipeline_entrenado, métricas).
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

    # ── Construir y entrenar pipeline ──
    log.info("Entrenando pipeline: InfinityReplacer → NaNImputer → FeatureScaler → RF(n=%d) ...",
             settings.ml.n_estimators)

    pipeline = build_pipeline(
        n_estimators=settings.ml.n_estimators,
        max_depth=settings.ml.max_depth,
        class_weight=settings.ml.class_weight,
        n_jobs=settings.ml.n_jobs,
        random_state=settings.ml.random_state,
    )

    try:
        pipeline.fit(X_train, y_train)
        log.info("✅ Pipeline entrenado exitosamente")
    except Exception as e:
        log.error("❌ Error durante el entrenamiento: %s", e)
        raise

    # ── Evaluación ──
    y_pred = pipeline.predict(X_test)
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
    clf = pipeline.named_steps["classifier"]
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
    return pipeline, metrics


# ╔══════════════════════════════════════════════════════════════╗
# ║  EXPORTACIÓN Y CARGA DEL MODELO                              ║
# ╚══════════════════════════════════════════════════════════════╝


def export_model(
    pipeline: Pipeline,
    feature_cols: list[str],
    metrics: dict[str, Any] | None = None,
    path: Path | None = None,
) -> Path:
    """Serializa el pipeline completo y metadata con joblib.

    El bundle contiene:
        - pipeline: Pipeline sklearn completo (InfinityReplacer → NaNImputer → FeatureScaler → RF)
        - feature_columns: Lista de nombres de features
        - classes: Mapeo de etiquetas numéricas a texto
        - metrics: Métricas de evaluación (si se proveen)

    Args:
        pipeline: Pipeline entrenado.
        feature_cols: Lista de columnas de features.
        metrics: Métricas del entrenamiento (opcional).
        path: Ruta de destino. None usa la ruta de config.

    Returns:
        Path absoluta del archivo exportado.
    """
    path = path or settings.paths.trained_model
    path.parent.mkdir(parents=True, exist_ok=True)

    model_bundle = {
        "pipeline": pipeline,
        "feature_columns": feature_cols,
        "classes": {0: "Normal", 1: "Amenaza"},
        "metrics": metrics,
    }

    try:
        joblib.dump(model_bundle, path)
        size_mb = path.stat().st_size / (1024 * 1024)
        log.info("✅ Pipeline exportado: %s (%.2f MB)", path, size_mb)
        return path.resolve()
    except Exception as e:
        log.error("❌ Error exportando modelo: %s", e)
        raise


def load_model(path: Path | None = None) -> dict:
    """Carga un bundle de pipeline previamente entrenado.

    Args:
        path: Ruta al archivo .joblib. None usa la ruta de config.

    Returns:
        Diccionario con 'pipeline', 'feature_columns', 'classes'.

    Raises:
        FileNotFoundError: Si el archivo no existe.
    """
    path = path or settings.paths.trained_model
    if not path.exists():
        raise FileNotFoundError(f"Modelo no encontrado: {path}")
    bundle = joblib.load(path)
    log.info("Pipeline cargado desde %s", path)
    return bundle


def predict_flow(
    bundle: dict,
    flow_features: list[float] | np.ndarray,
) -> tuple[str, float]:
    """Realiza predicción sobre un vector de features de un flujo.

    Args:
        bundle: Bundle del pipeline (dict con pipeline, classes, etc.).
        flow_features: Vector numérico con las 7 features.

    Returns:
        Tupla (etiqueta, confianza).
    """
    X = np.array(flow_features).reshape(1, -1)
    pipeline = bundle["pipeline"]
    prediction = pipeline.predict(X)[0]
    probabilities = pipeline.predict_proba(X)[0]
    confidence = float(np.max(probabilities))
    label = bundle["classes"].get(int(prediction), "Desconocido")
    return label, confidence


# ╔══════════════════════════════════════════════════════════════╗
# ║  PUNTO DE ENTRADA                                            ║
# ╚══════════════════════════════════════════════════════════════╝


def main() -> None:
    """Flujo completo: genera datos → entrena pipeline → evalúa → exporta."""
    feature_cols = list(settings.ml.feature_columns)

    log.info("=" * 60)
    log.info("  NIDS — Entrenamiento del Pipeline ML")
    log.info("  Pipeline: InfinityReplacer → NaNImputer → FeatureScaler → RF")
    log.info("  Features: %d (%s)", len(feature_cols), ", ".join(feature_cols))
    log.info("=" * 60)

    # 1. Generar dataset sintético
    log.info("\n📊 Fase 1: Generación de dataset sintético (7 features)")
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

    # 2. Entrenar pipeline (limpieza integrada en el pipeline)
    log.info("\n🤖 Fase 2: Entrenamiento del pipeline ML")
    try:
        pipeline, metrics = train_model(df, feature_cols)
    except Exception as e:
        log.error("Error entrenando pipeline: %s", e)
        sys.exit(1)

    # 3. Exportar pipeline
    log.info("\n💾 Fase 3: Exportación del pipeline")
    try:
        export_model(pipeline, feature_cols, metrics)
    except Exception as e:
        log.error("Error exportando pipeline: %s", e)
        sys.exit(1)

    # 4. Verificar carga
    log.info("\n🔍 Fase 4: Verificación de carga")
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
    log.info("  Pipeline: %s", settings.paths.trained_model)
    log.info("  Accuracy: %.4f | F1-Score: %.4f", metrics["accuracy"], metrics["f1_weighted"])
    log.info("=" * 60)


if __name__ == "__main__":
    main()
