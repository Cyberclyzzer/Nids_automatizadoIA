"""
pipeline.py — Pipeline de Machine Learning para detección de intrusiones.

Implementa transformadores personalizados compatibles con scikit-learn para
limpiar datos NetFlow (infinitos, NaN) y un pipeline completo con
Random Forest como clasificador principal.

Uso:
    # Entrenamiento
    python -m src.ml_engine.pipeline

    # En código
    from src.ml_engine.pipeline import load_model, predict_flow
    model = load_model("models/rf_nids_model.joblib")
    label, confidence = predict_flow(model, feature_vector)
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
from sklearn.preprocessing import LabelEncoder, StandardScaler

# Asegura que el paquete raíz esté en sys.path cuando se ejecuta como script
_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import settings, logger  # noqa: E402

log = logging.getLogger(__name__)


# ╔══════════════════════════════════════════════════════════════╗
# ║  TRANSFORMADORES PERSONALIZADOS                              ║
# ╚══════════════════════════════════════════════════════════════╝


class InfinityReplacer(BaseEstimator, TransformerMixin):
    """Reemplaza valores ±inf por NaN y luego imputa con la mediana.

    Se ajusta (fit) calculando la mediana de cada columna ignorando
    los valores infinitos, y en transform los reemplaza.
    """

    def __init__(self) -> None:
        self.medians_: np.ndarray | None = None

    def fit(self, X: np.ndarray, y: Any = None) -> "InfinityReplacer":
        """Calcula la mediana de cada feature excluyendo ±inf."""
        X_clean = np.where(np.isinf(X), np.nan, X)
        self.medians_ = np.nanmedian(X_clean, axis=0)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        """Reemplaza ±inf con la mediana pre-calculada."""
        X_out = X.copy().astype(np.float64)
        for col_idx in range(X_out.shape[1]):
            mask = np.isinf(X_out[:, col_idx])
            X_out[mask, col_idx] = self.medians_[col_idx]
        return X_out


class NaNImputer(BaseEstimator, TransformerMixin):
    """Imputa valores NaN restantes con la mediana de cada columna.

    Actúa como segunda capa de limpieza después de InfinityReplacer.
    """

    def __init__(self) -> None:
        self.medians_: np.ndarray | None = None

    def fit(self, X: np.ndarray, y: Any = None) -> "NaNImputer":
        """Calcula la mediana de cada columna."""
        self.medians_ = np.nanmedian(X, axis=0)
        # Si una columna entera es NaN, usar 0.0
        self.medians_ = np.nan_to_num(self.medians_, nan=0.0)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        """Reemplaza NaN con la mediana pre-calculada."""
        X_out = X.copy().astype(np.float64)
        for col_idx in range(X_out.shape[1]):
            mask = np.isnan(X_out[:, col_idx])
            X_out[mask, col_idx] = self.medians_[col_idx]
        return X_out


class FeatureScaler(BaseEstimator, TransformerMixin):
    """Wrapper sobre StandardScaler para integración en el pipeline."""

    def __init__(self) -> None:
        self.scaler_ = StandardScaler()

    def fit(self, X: np.ndarray, y: Any = None) -> "FeatureScaler":
        """Ajusta el escalador a los datos."""
        self.scaler_.fit(X)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        """Escala las features (media=0, varianza=1)."""
        return self.scaler_.transform(X)


# ╔══════════════════════════════════════════════════════════════╗
# ║  FUNCIONES DEL PIPELINE                                      ║
# ╚══════════════════════════════════════════════════════════════╝


def load_and_prepare_data(
    csv_path: str | Path,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, LabelEncoder]:
    """Carga el dataset IoT-23 y lo prepara para entrenamiento.

    Args:
        csv_path: Ruta al archivo CSV con datos etiquetados.

    Returns:
        Tupla (X_train, X_test, y_train, y_test, label_encoder).

    Raises:
        FileNotFoundError: Si el CSV no existe.
        KeyError: Si faltan columnas esperadas.
    """
    csv_path = Path(csv_path)
    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset no encontrado: {csv_path}")

    log.info("Cargando dataset desde %s ...", csv_path)
    df = pd.read_csv(csv_path, low_memory=False)
    log.info("Dataset cargado: %d filas × %d columnas", *df.shape)

    # ── Validar que existan las columnas esperadas ──
    feature_cols = list(settings.ml.feature_columns)
    label_col = settings.ml.label_column

    missing_cols = [c for c in feature_cols + [label_col] if c not in df.columns]
    if missing_cols:
        raise KeyError(
            f"Columnas faltantes en el CSV: {missing_cols}. "
            f"Columnas disponibles: {list(df.columns)}"
        )

    # ── Binarizar etiquetas ──
    df["_binary_label"] = df[label_col].apply(
        lambda x: "Benign" if str(x).strip() in settings.ml.benign_labels else "Malicious"
    )
    log.info(
        "Distribución de clases:\n%s",
        df["_binary_label"].value_counts().to_string(),
    )

    # ── Extraer features y convertir a numérico ──
    X = df[feature_cols].apply(pd.to_numeric, errors="coerce").values.astype(np.float64)

    le = LabelEncoder()
    y = le.fit_transform(df["_binary_label"].values)

    # ── Split estratificado ──
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=settings.ml.test_size,
        random_state=settings.ml.random_state,
        stratify=y,
    )

    log.info(
        "Split: entrenamiento=%d, prueba=%d",
        X_train.shape[0],
        X_test.shape[0],
    )
    return X_train, X_test, y_train, y_test, le


def build_pipeline() -> Pipeline:
    """Construye el pipeline completo de ML.

    Pipeline:
        InfinityReplacer → NaNImputer → FeatureScaler → RandomForestClassifier

    Returns:
        sklearn.Pipeline configurado (no entrenado).
    """
    pipeline = Pipeline(
        steps=[
            ("infinity_replacer", InfinityReplacer()),
            ("nan_imputer", NaNImputer()),
            ("scaler", FeatureScaler()),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=settings.ml.n_estimators,
                    max_depth=settings.ml.max_depth,
                    class_weight=settings.ml.class_weight,
                    n_jobs=settings.ml.n_jobs,
                    random_state=settings.ml.random_state,
                    verbose=0,
                ),
            ),
        ]
    )
    log.info("Pipeline construido: %s", [name for name, _ in pipeline.steps])
    return pipeline


def train_and_evaluate(
    pipeline: Pipeline,
    X_train: np.ndarray,
    X_test: np.ndarray,
    y_train: np.ndarray,
    y_test: np.ndarray,
    label_encoder: LabelEncoder,
) -> dict[str, Any]:
    """Entrena el pipeline y evalúa métricas de rendimiento.

    Args:
        pipeline: Pipeline de sklearn (no entrenado).
        X_train, X_test: Features de entrenamiento y prueba.
        y_train, y_test: Etiquetas codificadas.
        label_encoder: Encoder para traducir clases numéricas a nombres.

    Returns:
        Diccionario con métricas: accuracy, f1_weighted, classification_report,
        confusion_matrix.
    """
    log.info("Iniciando entrenamiento del modelo ...")
    pipeline.fit(X_train, y_train)
    log.info("Entrenamiento completado.")

    y_pred = pipeline.predict(X_test)
    class_names = list(label_encoder.classes_)

    report = classification_report(
        y_test, y_pred, target_names=class_names, output_dict=True
    )
    report_str = classification_report(
        y_test, y_pred, target_names=class_names
    )
    cm = confusion_matrix(y_test, y_pred)
    f1 = f1_score(y_test, y_pred, average="weighted")

    log.info("\n── Classification Report ──\n%s", report_str)
    log.info("Confusion Matrix:\n%s", cm)
    log.info("F1-Score (weighted): %.4f", f1)

    return {
        "accuracy": report["accuracy"],
        "f1_weighted": f1,
        "classification_report": report,
        "classification_report_str": report_str,
        "confusion_matrix": cm.tolist(),
        "class_names": class_names,
    }


def export_model(pipeline: Pipeline, path: str | Path) -> Path:
    """Serializa el pipeline entrenado con joblib.

    Args:
        pipeline: Pipeline ya entrenado.
        path: Ruta de destino (.joblib).

    Returns:
        Path absoluta del archivo exportado.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, path)
    size_mb = path.stat().st_size / (1024 * 1024)
    log.info("Modelo exportado: %s (%.2f MB)", path, size_mb)
    return path.resolve()


def load_model(path: str | Path) -> Pipeline:
    """Carga un pipeline previamente entrenado.

    Args:
        path: Ruta al archivo .joblib.

    Returns:
        Pipeline de sklearn listo para inferencia.

    Raises:
        FileNotFoundError: Si el archivo no existe.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Modelo no encontrado: {path}")
    pipeline = joblib.load(path)
    log.info("Modelo cargado desde %s", path)
    return pipeline


def predict_flow(
    pipeline: Pipeline,
    flow_features: list[float] | np.ndarray,
) -> tuple[str, float]:
    """Realiza predicción sobre un vector de features de un flujo individual.

    Args:
        pipeline: Pipeline entrenado.
        flow_features: Vector numérico con las features del flujo
                        (mismo orden que feature_columns en config).

    Returns:
        Tupla (etiqueta_predicha, confianza).
        La confianza es la probabilidad máxima de la clase predicha.
    """
    X = np.array(flow_features).reshape(1, -1)
    prediction = pipeline.predict(X)[0]
    probabilities = pipeline.predict_proba(X)[0]
    confidence = float(np.max(probabilities))

    # Mapear el índice numérico a etiqueta legible
    label = "Malicious" if prediction == 1 else "Benign"
    return label, confidence


# ╔══════════════════════════════════════════════════════════════╗
# ║  PUNTO DE ENTRADA — Entrenamiento desde CLI                  ║
# ╚══════════════════════════════════════════════════════════════╝

def main() -> None:
    """Flujo completo: carga datos → entrena → evalúa → exporta."""
    csv_path = settings.paths.dataset_csv
    model_path = settings.paths.trained_model

    log.info("=" * 60)
    log.info("  NIDS — Entrenamiento del Pipeline de ML")
    log.info("=" * 60)

    # 1. Datos
    X_train, X_test, y_train, y_test, le = load_and_prepare_data(csv_path)

    # 2. Pipeline
    pipeline = build_pipeline()

    # 3. Entrenamiento y evaluación
    metrics = train_and_evaluate(pipeline, X_train, X_test, y_train, y_test, le)

    # 4. Exportación
    export_model(pipeline, model_path)

    # 5. Verificación rápida de carga
    loaded = load_model(model_path)
    dummy_features = [0.0] * len(settings.ml.feature_columns)
    label, conf = predict_flow(loaded, dummy_features)
    log.info("Verificación de inferencia: label=%s, confidence=%.4f", label, conf)

    log.info("=" * 60)
    log.info("  Entrenamiento finalizado con éxito")
    log.info("=" * 60)


if __name__ == "__main__":
    main()
