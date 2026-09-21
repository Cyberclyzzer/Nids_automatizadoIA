"""
test_ml_pipeline.py — Pruebas del pipeline ML con transformadores custom.

Cubre los Cuadros N°20-22 del documento de tesis:
    - Cuadro N°20: InfinityReplacer reemplaza Inf por mediana
    - Cuadro N°21: NaNImputer imputa NaN con mediana
    - Cuadro N°22: Pipeline completo maneja datos sucios (NaN + Inf)
"""

import numpy as np
import pytest

from src.ml_engine.trainer import (
    InfinityReplacer,
    NaNImputer,
    FeatureScaler,
    build_pipeline,
    generate_synthetic_dataset,
)


# ╔══════════════════════════════════════════════════════════════╗
# ║  CUADRO N°20: InfinityReplacer                              ║
# ╚══════════════════════════════════════════════════════════════╝


class TestInfinityReplacer:
    """Verifica que InfinityReplacer reemplaza ±Inf por la mediana."""

    def test_replaces_positive_inf(self):
        """Reemplaza +Inf por la mediana de la columna."""
        X = np.array([[1.0], [2.0], [3.0], [np.inf], [5.0]])
        replacer = InfinityReplacer()
        X_out = replacer.fit_transform(X)
        # Mediana de [1, 2, 3, 5] = 2.5
        assert np.isfinite(X_out).all(), "Quedan valores Inf"
        assert X_out[3, 0] == pytest.approx(2.5, abs=0.1)

    def test_replaces_negative_inf(self):
        """Reemplaza -Inf por la mediana de la columna."""
        X = np.array([[1.0], [2.0], [-np.inf], [4.0], [5.0]])
        replacer = InfinityReplacer()
        X_out = replacer.fit_transform(X)
        assert np.isfinite(X_out).all()
        # Mediana de [1, 2, 4, 5] = 3.0
        assert X_out[2, 0] == pytest.approx(3.0, abs=0.1)

    def test_no_change_without_inf(self):
        """Si no hay Inf, los datos no cambian."""
        X = np.array([[1.0, 2.0], [3.0, 4.0], [5.0, 6.0]])
        replacer = InfinityReplacer()
        X_out = replacer.fit_transform(X)
        np.testing.assert_array_equal(X_out, X)

    def test_multiple_columns(self):
        """Funciona correctamente con múltiples columnas."""
        X = np.array([
            [1.0, 10.0],
            [np.inf, 20.0],
            [3.0, np.inf],
            [4.0, 40.0],
        ])
        replacer = InfinityReplacer()
        X_out = replacer.fit_transform(X)
        assert np.isfinite(X_out).all()

    def test_all_inf_column_uses_zero(self):
        """Si toda la columna es Inf, usa 0.0 como reemplazo."""
        X = np.array([[np.inf], [np.inf], [np.inf]])
        replacer = InfinityReplacer()
        X_out = replacer.fit_transform(X)
        assert np.isfinite(X_out).all()
        np.testing.assert_array_equal(X_out, [[0.0], [0.0], [0.0]])


# ╔══════════════════════════════════════════════════════════════╗
# ║  CUADRO N°21: NaNImputer                                    ║
# ╚══════════════════════════════════════════════════════════════╝


class TestNaNImputer:
    """Verifica que NaNImputer imputa NaN con la mediana."""

    def test_replaces_nan(self):
        """Reemplaza NaN por la mediana de la columna."""
        X = np.array([[1.0], [np.nan], [3.0], [4.0], [5.0]])
        imputer = NaNImputer()
        X_out = imputer.fit_transform(X)
        assert not np.isnan(X_out).any(), "Quedan valores NaN"
        # Mediana de [1, 3, 4, 5] = 3.5
        assert X_out[1, 0] == pytest.approx(3.5, abs=0.1)

    def test_no_change_without_nan(self):
        """Si no hay NaN, los datos no cambian."""
        X = np.array([[1.0, 2.0], [3.0, 4.0]])
        imputer = NaNImputer()
        X_out = imputer.fit_transform(X)
        np.testing.assert_array_equal(X_out, X)

    def test_multiple_nan_same_column(self):
        """Múltiples NaN en la misma columna se reemplazan."""
        X = np.array([[np.nan], [2.0], [np.nan], [4.0]])
        imputer = NaNImputer()
        X_out = imputer.fit_transform(X)
        assert not np.isnan(X_out).any()
        # Mediana de [2, 4] = 3.0
        assert X_out[0, 0] == pytest.approx(3.0, abs=0.1)
        assert X_out[2, 0] == pytest.approx(3.0, abs=0.1)

    def test_all_nan_column_uses_zero(self):
        """Si toda la columna es NaN, usa 0.0."""
        X = np.array([[np.nan], [np.nan]])
        imputer = NaNImputer()
        X_out = imputer.fit_transform(X)
        assert not np.isnan(X_out).any()
        np.testing.assert_array_equal(X_out, [[0.0], [0.0]])


# ╔══════════════════════════════════════════════════════════════╗
# ║  CUADRO N°22: Pipeline completo con datos sucios            ║
# ╚══════════════════════════════════════════════════════════════╝


class TestPipelineWithDirtyData:
    """Verifica que el pipeline completo maneja NaN + Inf sin fallar."""

    def test_pipeline_with_nan_and_inf(self):
        """El pipeline no falla con datos que contienen NaN e Inf."""
        X = np.array([
            [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0],
            [np.nan, 2.0, np.inf, 4.0, 5.0, 6.0, 7.0],
            [3.0, np.nan, 5.0, 6.0, 7.0, 8.0, 9.0],
            [4.0, 5.0, 6.0, np.inf, 8.0, 9.0, 10.0],
            [5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0],
        ] * 20)  # 100 muestras
        y = np.array([0, 1, 0, 1, 0] * 20)

        pipeline = build_pipeline(n_estimators=10, random_state=42)
        pipeline.fit(X, y)

        predictions = pipeline.predict(X)
        assert len(predictions) == len(y)
        assert all(p in [0, 1] for p in predictions)

    def test_pipeline_predict_proba(self):
        """El pipeline produce probabilidades válidas."""
        X = np.array([
            [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0],
            [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0],
        ] * 50)
        y = np.array([0, 1] * 50)

        pipeline = build_pipeline(n_estimators=10, random_state=42)
        pipeline.fit(X, y)

        probas = pipeline.predict_proba(X)
        assert probas.shape == (100, 2)
        assert np.allclose(probas.sum(axis=1), 1.0, atol=1e-6)

    def test_pipeline_steps_are_correct(self):
        """El pipeline tiene los 4 pasos especificados."""
        pipeline = build_pipeline()
        step_names = [name for name, _ in pipeline.steps]
        assert step_names == ["infinity_replacer", "nan_imputer", "feature_scaler", "classifier"]

    def test_synthetic_dataset_has_7_features(self):
        """El dataset sintético contiene exactamente las 7 features."""
        from config import settings
        df = generate_synthetic_dataset(n_samples=100, random_state=42)
        for col in settings.ml.feature_columns:
            assert col in df.columns, f"Falta columna '{col}' en dataset"
        assert "label" in df.columns

    def test_synthetic_dataset_contains_noise(self):
        """El dataset inyecta NaN e Inf como ruido realista."""
        df = generate_synthetic_dataset(n_samples=1000, random_state=42)
        has_nan = df.isna().sum().sum() > 0
        has_inf = np.isinf(df.select_dtypes(include=[np.number]).values).sum() > 0
        assert has_nan, "Dataset no contiene NaN"
        assert has_inf, "Dataset no contiene Inf"


class TestFeatureScaler:
    """Verifica el wrapper de estandarización."""

    def test_standardizes_data(self):
        """Los datos estandarizados tienen media ≈ 0 y std ≈ 1."""
        X = np.array([[1.0], [2.0], [3.0], [4.0], [5.0]])
        scaler = FeatureScaler()
        X_out = scaler.fit_transform(X)
        assert X_out.mean() == pytest.approx(0.0, abs=0.01)
        assert X_out.std() == pytest.approx(1.0, abs=0.15)
