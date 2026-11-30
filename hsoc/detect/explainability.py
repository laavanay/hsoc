"""
SHAP (SHapley Additive exPlanations) Explainability Engine for H-SOC (Objective 3).

Provides real, mathematically grounded global and local feature attributions for:
  1. XGBoost Network Flow Classifier (via ``shap.TreeExplainer``)
  2. Isolation Forest Authentication Anomaly Detector (via ``shap.TreeExplainer``
     with sign-aligned anomaly direction so positive SHAP always means higher risk,
     falling back to ``shap.KernelExplainer`` if needed).

All computations work 100% offline using persisted bundles in ``data/models/``.
"""

from __future__ import annotations

import json
import logging
import math
import os
os.environ.setdefault("KMP_DUPLICATE_LIB_OK", "TRUE")
os.environ.setdefault("OMP_NUM_THREADS", "1")
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import shap

from hsoc.detect import train_auth, train_flow
from hsoc.detect.features import (
    AUTH_FEATURES,
    FEATURE_METADATA,
    FLOW_FEATURES,
    extract_incident_feature_vectors,
)

logger = logging.getLogger(__name__)

_ROOT = Path(__file__).parent.parent.parent
_DEFAULT_MODEL_DIR = _ROOT / "data" / "models"
_DEFAULT_RESULTS_DIR = _ROOT / "experiments" / "results"


def _sigmoid(x: float) -> float:
    x_clamped = max(-20.0, min(20.0, float(x)))
    return 1.0 / (1.0 + math.exp(-x_clamped))


def _scalar_expected_value(ev: Any) -> float:
    if isinstance(ev, (list, tuple, np.ndarray)):
        arr = np.asarray(ev).ravel()
        return float(arr[-1]) if len(arr) > 0 else 0.0
    return float(ev)


def _normalize_shap_array(values: Any, n_features: int) -> np.ndarray:
    """Normalize SHAP output across versions into 2D array (n_samples, n_features)."""
    arr = np.asarray(values, dtype=float)
    if arr.ndim == 3:
        # Binary classifier returning (n_samples, n_features, 2) -> take class 1
        arr = arr[:, :, -1]
    elif arr.ndim == 1:
        arr = arr.reshape(1, n_features)
    return arr


class ShapExplainabilityEngine:
    """
    Manages trained ML model bundles and real SHAP explainers for global and
    per-incident explainability (aligned with Objective 3).
    """

    def __init__(self, model_dir: Path | str = _DEFAULT_MODEL_DIR) -> None:
        self.model_dir = Path(model_dir)
        self._flow_bundle: dict[str, Any] | None = None
        self._auth_bundle: dict[str, Any] | None = None
        self._flow_explainer: Any = None
        self._auth_explainer: Any = None
        self._auth_explainer_type: str = "TreeExplainer"
        self._global_cache: dict[str, Any] | None = None

    def ensure_models_loaded(self) -> None:
        """Load trained XGBoost & Isolation Forest bundles, auto-training if absent."""
        flow_path = self.model_dir / "flow_model.pkl"
        auth_path = self.model_dir / "isolation_forest_auth.pkl"

        if not flow_path.exists():
            logger.info("flow_model.pkl not found; training XGBoost flow model...")
            train_flow.train(model_dir=str(self.model_dir))
        if not auth_path.exists():
            logger.info("isolation_forest_auth.pkl not found; training Isolation Forest auth model...")
            train_auth.train(model_dir=str(self.model_dir))

        if self._flow_bundle is None:
            loaded_flow = joblib.load(flow_path)
            if isinstance(loaded_flow, dict) and "model" in loaded_flow:
                self._flow_bundle = loaded_flow
            else:
                # Re-train structured bundle if an older raw model was present
                train_flow.train(model_dir=str(self.model_dir))
                self._flow_bundle = joblib.load(flow_path)

        if self._auth_bundle is None:
            loaded_auth = joblib.load(auth_path)
            if isinstance(loaded_auth, dict) and "model" in loaded_auth:
                self._auth_bundle = loaded_auth
            else:
                train_auth.train(model_dir=str(self.model_dir))
                self._auth_bundle = joblib.load(auth_path)

        if self._flow_explainer is None:
            self._flow_explainer = shap.TreeExplainer(self._flow_bundle["model"])

        if self._auth_explainer is None:
            iso_model = self._auth_bundle["model"]
            try:
                self._auth_explainer = shap.TreeExplainer(iso_model)
                self._auth_explainer_type = "TreeExplainer"
            except Exception as exc:
                logger.warning("TreeExplainer unavailable for IsolationForest (%s); using KernelExplainer.", exc)
                bg = shap.kmeans(self._auth_bundle["X_background"], 20)
                self._auth_explainer = shap.KernelExplainer(
                    lambda x: -iso_model.decision_function(pd.DataFrame(x, columns=AUTH_FEATURES)),
                    bg,
                )
                self._auth_explainer_type = "KernelExplainer"

    def _compute_auth_shap(self, X_df: pd.DataFrame) -> tuple[np.ndarray, float]:
        """
        Compute SHAP values for Isolation Forest, sign-aligned so that:
          positive SHAP value => pushes score toward ANOMALY (higher risk)
          negative SHAP value => pushes score toward NORMAL (lower risk)
        """
        if self._auth_explainer_type == "TreeExplainer":
            raw_vals = self._auth_explainer.shap_values(X_df)
            arr = _normalize_shap_array(raw_vals, len(AUTH_FEATURES))
            # IsolationForest TreeExplainer outputs path-length / normality contributions
            # where lower path length = more anomalous -> negate so +SHAP = higher anomaly risk.
            arr = -arr
            base_val = -_scalar_expected_value(self._auth_explainer.expected_value)
            return arr, base_val
        else:
            raw_vals = self._auth_explainer.shap_values(X_df, nsamples=64)
            arr = _normalize_shap_array(raw_vals, len(AUTH_FEATURES))
            base_val = _scalar_expected_value(self._auth_explainer.expected_value)
            return arr, base_val

    def compute_global_summary(self, force_recompute: bool = False) -> dict[str, Any]:
        """
        Compute global SHAP feature importance (mean |SHAP| and signed mean SHAP)
        for both XGBoost Flow Classifier and Isolation Forest Auth Anomaly Detector.
        """
        if self._global_cache is not None and not force_recompute:
            return self._global_cache

        self.ensure_models_loaded()
        assert self._flow_bundle is not None and self._auth_bundle is not None

        # 1. XGBoost Flow Global SHAP
        X_flow_eval: pd.DataFrame = self._flow_bundle["X_eval"][FLOW_FEATURES]
        flow_raw = self._flow_explainer.shap_values(X_flow_eval)
        flow_shap = _normalize_shap_array(flow_raw, len(FLOW_FEATURES))
        flow_base = _scalar_expected_value(self._flow_explainer.expected_value)

        flow_importance = []
        total_flow_imp = float(np.sum(np.mean(np.abs(flow_shap), axis=0))) or 1.0
        for idx, feat in enumerate(FLOW_FEATURES):
            col_vals = flow_shap[:, idx]
            mean_abs = float(np.mean(np.abs(col_vals)))
            mean_signed = float(np.mean(col_vals))
            meta = FEATURE_METADATA.get(feat, {"label": feat, "description": ""})
            flow_importance.append(
                {
                    "feature": feat,
                    "label": meta["label"],
                    "description": meta["description"],
                    "mean_abs_shap": round(mean_abs, 5),
                    "importance_pct": round((mean_abs / total_flow_imp) * 100.0, 2),
                    "mean_signed_shap": round(mean_signed, 5),
                    "max_abs_shap": round(float(np.max(np.abs(col_vals))), 5),
                    "mean_feature_value": round(float(X_flow_eval[feat].mean()), 3),
                }
            )
        flow_importance.sort(key=lambda r: r["mean_abs_shap"], reverse=True)

        # 2. Isolation Forest Auth Global SHAP
        X_auth_eval: pd.DataFrame = self._auth_bundle["X_eval"][AUTH_FEATURES]
        auth_shap, auth_base = self._compute_auth_shap(X_auth_eval)

        auth_importance = []
        total_auth_imp = float(np.sum(np.mean(np.abs(auth_shap), axis=0))) or 1.0
        for idx, feat in enumerate(AUTH_FEATURES):
            col_vals = auth_shap[:, idx]
            mean_abs = float(np.mean(np.abs(col_vals)))
            mean_signed = float(np.mean(col_vals))
            meta = FEATURE_METADATA.get(feat, {"label": feat, "description": ""})
            auth_importance.append(
                {
                    "feature": feat,
                    "label": meta["label"],
                    "description": meta["description"],
                    "mean_abs_shap": round(mean_abs, 5),
                    "importance_pct": round((mean_abs / total_auth_imp) * 100.0, 2),
                    "mean_signed_shap": round(mean_signed, 5),
                    "max_abs_shap": round(float(np.max(np.abs(col_vals))), 5),
                    "mean_feature_value": round(float(X_auth_eval[feat].mean()), 3),
                }
            )
        auth_importance.sort(key=lambda r: r["mean_abs_shap"], reverse=True)

        summary: dict[str, Any] = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "shap_version": shap.__version__,
            "objective_alignment": {
                "objective_id": "O3",
                "title": "Explainable Hybrid Detection & Attack Forecasting",
                "method": "SHAP (SHapley Additive exPlanations) — Game-theoretic additive feature attributions",
                "guarantee": "Exact local accuracy: base_value + sum(shap_values) == model_output",
            },
            "models": {
                "xgboost_flow": {
                    "model_id": "xgboost_flow",
                    "model_name": "XGBoost Network Flow Classifier",
                    "explainer": "shap.TreeExplainer",
                    "dataset": self._flow_bundle["metrics"].get("dataset_source", "CICIDS2017"),
                    "samples_evaluated": int(len(X_flow_eval)),
                    "base_value": round(flow_base, 5),
                    "metrics": self._flow_bundle["metrics"].get("holdout_metrics", {}),
                    "global_importance": flow_importance,
                },
                "isolation_forest_auth": {
                    "model_id": "isolation_forest_auth",
                    "model_name": "Isolation Forest Auth Anomaly Detector",
                    "explainer": f"shap.{self._auth_explainer_type}",
                    "dataset": self._auth_bundle["metrics"].get("dataset_source", "LANL"),
                    "samples_evaluated": int(len(X_auth_eval)),
                    "base_value": round(auth_base, 5),
                    "metrics": self._auth_bundle["metrics"].get("holdout_metrics", {}),
                    "global_importance": auth_importance,
                },
            },
        }

        self._global_cache = summary
        try:
            _DEFAULT_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
            (_DEFAULT_RESULTS_DIR / "shap_global_summary.json").write_text(
                json.dumps(summary, indent=2), encoding="utf-8"
            )
        except Exception as exc:
            logger.debug("Could not write shap_global_summary.json: %s", exc)

        return summary

    def _build_local_payload(
        self,
        model_id: str,
        model_name: str,
        explainer_name: str,
        feature_names: list[str],
        feature_vector: dict[str, float],
        shap_row: np.ndarray,
        base_value: float,
        predicted_risk: float,
    ) -> dict[str, Any]:
        contributions = []
        for idx, feat in enumerate(feature_names):
            sv = float(shap_row[idx])
            meta = FEATURE_METADATA.get(feat, {"label": feat, "description": ""})
            contributions.append(
                {
                    "feature": feat,
                    "label": meta["label"],
                    "description": meta["description"],
                    "value": round(float(feature_vector[feat]), 4),
                    "shap_value": round(sv, 5),
                    "abs_shap": round(abs(sv), 5),
                    "direction": "increases_risk" if sv >= 0 else "decreases_risk",
                }
            )
        contributions.sort(key=lambda c: c["abs_shap"], reverse=True)

        top_pos = [c for c in contributions if c["shap_value"] > 0][:3]
        top_neg = [c for c in contributions if c["shap_value"] < 0][:2]
        pos_str = ", ".join(f"{c['label']} ({c['value']}, +{c['shap_value']:.3f})" for c in top_pos) or "none"
        neg_str = ", ".join(f"{c['label']} ({c['value']}, {c['shap_value']:.3f})" for c in top_neg) or "none"
        narrative = (
            f"{model_name} assigned a risk score of {predicted_risk * 100:.1f}%. "
            f"Top risk-increasing drivers: {pos_str}. "
            f"Mitigating / risk-reducing factors: {neg_str}."
        )

        return {
            "model_id": model_id,
            "model_name": model_name,
            "explainer": explainer_name,
            "base_value": round(float(base_value), 5),
            "shap_sum": round(float(np.sum(shap_row)), 5),
            "predicted_risk_score": round(float(predicted_risk), 4),
            "contributions": contributions,
            "narrative": narrative,
        }

    def explain_incident(
        self,
        incident: dict[str, Any],
        alerts: list[dict[str, Any]],
        events: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """
        Compute live local SHAP feature attributions for a specific incident across
        both XGBoost (flow) and Isolation Forest (auth), highlighting the primary model.
        """
        self.ensure_models_loaded()
        assert self._flow_bundle is not None and self._auth_bundle is not None

        flow_vec, auth_vec, primary_model = extract_incident_feature_vectors(incident, alerts, events)

        # 1. XGBoost Flow local SHAP
        X_flow = pd.DataFrame([flow_vec], columns=FLOW_FEATURES)
        flow_raw = self._flow_explainer.shap_values(X_flow)
        flow_shap = _normalize_shap_array(flow_raw, len(FLOW_FEATURES))[0]
        flow_base = _scalar_expected_value(self._flow_explainer.expected_value)
        flow_prob = float(self._flow_bundle["model"].predict_proba(X_flow)[0, 1])

        flow_explanation = self._build_local_payload(
            model_id="xgboost_flow",
            model_name="XGBoost Network Flow Classifier",
            explainer_name="shap.TreeExplainer",
            feature_names=FLOW_FEATURES,
            feature_vector=flow_vec,
            shap_row=flow_shap,
            base_value=flow_base,
            predicted_risk=flow_prob,
        )

        # 2. Isolation Forest Auth local SHAP
        X_auth = pd.DataFrame([auth_vec], columns=AUTH_FEATURES)
        auth_shap_arr, auth_base = self._compute_auth_shap(X_auth)
        auth_shap = auth_shap_arr[0]
        raw_df_score = float(self._auth_bundle["model"].decision_function(X_auth)[0])
        auth_risk = float(np.clip(0.5 - raw_df_score * 2.5, 0.0, 1.0))

        auth_explanation = self._build_local_payload(
            model_id="isolation_forest_auth",
            model_name="Isolation Forest Auth Anomaly Detector",
            explainer_name=f"shap.{self._auth_explainer_type}",
            feature_names=AUTH_FEATURES,
            feature_vector=auth_vec,
            shap_row=auth_shap,
            base_value=auth_base,
            predicted_risk=auth_risk,
        )

        primary = flow_explanation if primary_model == "xgboost_flow" else auth_explanation

        return {
            "incident_id": incident.get("incident_id"),
            "severity": incident.get("severity"),
            "risk_score": incident.get("risk_score"),
            "domain": incident.get("domain"),
            "tactics": incident.get("tactics") or [],
            "techniques": incident.get("techniques") or [],
            "primary_model": primary_model,
            "objective_alignment": {
                "objective_id": "O3",
                "title": "Explainable Hybrid Detection",
                "description": "Local Shapley additive attributions decompose why ML scored this incident anomalous.",
            },
            "primary_explanation": primary,
            "models": {
                "xgboost_flow": flow_explanation,
                "isolation_forest_auth": auth_explanation,
            },
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }


# Singleton instance
_engine: ShapExplainabilityEngine | None = None


def get_explainability_engine() -> ShapExplainabilityEngine:
    global _engine
    if _engine is None:
        _engine = ShapExplainabilityEngine()
    return _engine
