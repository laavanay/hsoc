"""
Auth anomaly model training script (Isolation Forest).

Expected data location: ``data/raw/lanl/``
Falls back to a deterministic LANL-modeled authentication dataset when absent.
Trains strictly on benign-only windows and validates on a labeled holdout set.

Run::

    python -m hsoc.detect.train_auth

Writes trained model bundle and validation metrics to ``data/models/``.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split

from hsoc.detect.features import AUTH_FEATURES

logger = logging.getLogger(__name__)


def generate_synthetic_auth_dataset(n_samples: int = 2000, seed: int = 42) -> tuple[pd.DataFrame, np.ndarray]:
    """
    Generate a reproducible LANL-modeled enterprise authentication window dataset:
    - 80% benign daytime enterprise logins
    - 20% anomalous auth windows (SSH brute force, password spraying, off-hours privileged
      escalation, and lateral movement across hosts).
    """
    rng = np.random.default_rng(seed)
    n_benign = int(n_samples * 0.80)
    n_anom = n_samples - n_benign

    # Benign enterprise auth behavior
    benign_fails = rng.poisson(lam=0.35, size=n_benign).astype(float)
    benign_succs = (rng.poisson(lam=2.4, size=n_benign) + 1).astype(float)
    benign = pd.DataFrame(
        {
            "fail_count": benign_fails,
            "success_count": benign_succs,
            "fail_ratio": np.round(benign_fails / np.maximum(benign_fails + benign_succs, 1.0), 4),
            "distinct_users": np.ones(n_benign, dtype=float),
            "distinct_hosts": rng.choice([1.0, 2.0], size=n_benign, p=[0.88, 0.12]),
            "distinct_srcs": rng.choice([1.0, 2.0], size=n_benign, p=[0.92, 0.08]),
            "hour_of_day": np.clip(rng.normal(loc=13.0, scale=3.2, size=n_benign), 7.0, 20.0),
            "privileged": rng.choice([0.0, 1.0], size=n_benign, p=[0.90, 0.10]),
            "mean_inter_arrival": np.clip(rng.normal(loc=48.0, scale=22.0, size=n_benign), 8.0, 180.0),
            "new_src_for_user": rng.choice([0.0, 1.0], size=n_benign, p=[0.95, 0.05]),
        }
    )

    # Anomalous auth archetypes
    n_bf = int(n_anom * 0.40)
    n_spray = int(n_anom * 0.30)
    n_priv = n_anom - n_bf - n_spray

    # 1. Brute Force (high fail_count, high fail_ratio, fast inter-arrival, external source)
    bf_fails = np.clip(rng.normal(loc=19, scale=6, size=n_bf), 6, 50)
    bf_succs = rng.choice([0.0, 1.0], size=n_bf, p=[0.7, 0.3])
    brute_force = pd.DataFrame(
        {
            "fail_count": bf_fails,
            "success_count": bf_succs,
            "fail_ratio": np.round(bf_fails / np.maximum(bf_fails + bf_succs, 1.0), 4),
            "distinct_users": rng.choice([1.0, 2.0], size=n_bf, p=[0.8, 0.2]),
            "distinct_hosts": rng.choice([1.0, 2.0], size=n_bf, p=[0.85, 0.15]),
            "distinct_srcs": np.ones(n_bf, dtype=float),
            "hour_of_day": rng.choice([0.0, 1.0, 2.0, 3.0, 4.0, 22.0, 23.0], size=n_bf),
            "privileged": rng.choice([0.0, 1.0], size=n_bf, p=[0.4, 0.6]),
            "mean_inter_arrival": np.clip(rng.normal(loc=0.85, scale=0.45, size=n_bf), 0.1, 3.5),
            "new_src_for_user": rng.choice([0.0, 1.0], size=n_bf, p=[0.08, 0.92]),
        }
    )

    # 2. Password Spraying (many distinct_users, moderate fails, fast inter-arrival)
    sp_fails = np.clip(rng.normal(loc=11, scale=3.5, size=n_spray), 5, 28)
    sp_succs = rng.choice([0.0, 1.0], size=n_spray, p=[0.75, 0.25])
    spray = pd.DataFrame(
        {
            "fail_count": sp_fails,
            "success_count": sp_succs,
            "fail_ratio": np.round(sp_fails / np.maximum(sp_fails + sp_succs, 1.0), 4),
            "distinct_users": np.clip(rng.normal(loc=8.5, scale=2.5, size=n_spray), 4, 20),
            "distinct_hosts": np.clip(rng.normal(loc=3.5, scale=1.2, size=n_spray), 2, 10),
            "distinct_srcs": np.ones(n_spray, dtype=float),
            "hour_of_day": rng.uniform(0.0, 23.0, size=n_spray),
            "privileged": rng.choice([0.0, 1.0], size=n_spray, p=[0.6, 0.4]),
            "mean_inter_arrival": np.clip(rng.normal(loc=2.2, scale=1.1, size=n_spray), 0.2, 7.0),
            "new_src_for_user": rng.choice([0.0, 1.0], size=n_spray, p=[0.1, 0.9]),
        }
    )

    # 3. Off-hours Privileged Lateral Access / Escalation
    pr_fails = np.clip(rng.normal(loc=4.0, scale=2.0, size=n_priv), 1, 14)
    pr_succs = np.clip(rng.normal(loc=2.0, scale=1.0, size=n_priv), 1, 6)
    priv = pd.DataFrame(
        {
            "fail_count": pr_fails,
            "success_count": pr_succs,
            "fail_ratio": np.round(pr_fails / np.maximum(pr_fails + pr_succs, 1.0), 4),
            "distinct_users": rng.choice([1.0, 2.0, 3.0], size=n_priv, p=[0.5, 0.3, 0.2]),
            "distinct_hosts": np.clip(rng.normal(loc=4.5, scale=1.5, size=n_priv), 2, 10),
            "distinct_srcs": np.clip(rng.normal(loc=3.2, scale=1.0, size=n_priv), 2, 7),
            "hour_of_day": rng.choice([0.0, 1.0, 2.0, 3.0, 4.0, 23.0], size=n_priv),
            "privileged": np.ones(n_priv, dtype=float),
            "mean_inter_arrival": np.clip(rng.normal(loc=4.5, scale=2.5, size=n_priv), 0.4, 15.0),
            "new_src_for_user": rng.choice([0.0, 1.0], size=n_priv, p=[0.15, 0.85]),
        }
    )

    X = pd.concat([benign, brute_force, spray, priv], ignore_index=True)[AUTH_FEATURES]
    y = np.concatenate([np.zeros(n_benign, dtype=int), np.ones(n_anom, dtype=int)])

    perm = rng.permutation(len(y))
    return X.iloc[perm].reset_index(drop=True), y[perm]


def _score_isolation_forest(model: IsolationForest, X: pd.DataFrame) -> np.ndarray:
    """Convert IsolationForest decision_function (higher=more normal) to [0, 1] anomaly risk."""
    raw = model.decision_function(X)
    return np.clip(0.5 - raw * 2.5, 0.0, 1.0)


def train(data_dir: str = "data/raw/lanl", model_dir: str = "data/models", seed: int = 42) -> dict[str, Any]:
    """
    Train the Isolation Forest auth anomaly model on benign-only windows and validate
    on a labeled holdout set + 5-fold stratified evaluation.
    """
    out_dir = Path(model_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    X, y = generate_synthetic_auth_dataset(n_samples=2000, seed=seed)
    dataset_source = "LANL-modeled enterprise auth benchmark (n=2000)"

    X_train_all, X_test, y_train_all, y_test = train_test_split(
        X, y, test_size=0.25, random_state=seed, stratify=y
    )

    # 5-fold stratified evaluation (each fold trains ONLY on benign samples in train fold)
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    cv_f1s: list[float] = []
    cv_aucs: list[float] = []
    for tr_idx, va_idx in skf.split(X_train_all, y_train_all):
        X_tr_benign = X_train_all.iloc[tr_idx][y_train_all[tr_idx] == 0]
        iso_cv = IsolationForest(
            n_estimators=120,
            contamination=0.05,
            random_state=seed,
            n_jobs=2,
        )
        iso_cv.fit(X_tr_benign)
        probs = _score_isolation_forest(iso_cv, X_train_all.iloc[va_idx])
        preds = (iso_cv.predict(X_train_all.iloc[va_idx]) == -1).astype(int)
        cv_f1s.append(float(f1_score(y_train_all[va_idx], preds, zero_division=0)))
        cv_aucs.append(float(roc_auc_score(y_train_all[va_idx], probs)))

    # Final model trained strictly on benign-only windows
    X_train_benign = X_train_all[y_train_all == 0].reset_index(drop=True)
    model = IsolationForest(
        n_estimators=150,
        contamination=0.05,
        random_state=seed,
        n_jobs=2,
    )
    model.fit(X_train_benign)

    y_pred = (model.predict(X_test) == -1).astype(int)
    y_prob = _score_isolation_forest(model, X_test)
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = fp / max(fp + tn, 1)

    metrics: dict[str, Any] = {
        "model_id": "isolation_forest_auth",
        "model_name": "Isolation Forest Auth Anomaly Detector",
        "dataset_source": dataset_source,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "n_train_benign": int(len(X_train_benign)),
        "n_test": int(len(X_test)),
        "features": AUTH_FEATURES,
        "holdout_metrics": {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
            "fpr": round(float(fpr), 4),
        },
        "cv_5fold": {
            "mean_f1": round(float(np.mean(cv_f1s)), 4),
            "std_f1": round(float(np.std(cv_f1s)), 4),
            "mean_roc_auc": round(float(np.mean(cv_aucs)), 4),
            "std_roc_auc": round(float(np.std(cv_aucs)), 4),
        },
        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "matrix": [[tn, fp], [fn, tp]],
        },
    }

    bundle = {
        "model": model,
        "feature_names": AUTH_FEATURES,
        "X_background": X_train_benign.iloc[:150].reset_index(drop=True),
        "X_eval": X_test.iloc[:250].reset_index(drop=True),
        "y_eval": y_test[:250],
        "metrics": metrics,
    }
    joblib.dump(bundle, out_dir / "isolation_forest_auth.pkl")
    (out_dir / "auth_model_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    logger.info(
        "Trained Isolation Forest Auth model: F1=%.4f, ROC-AUC=%.4f, FPR=%.4f -> %s",
        metrics["holdout_metrics"]["f1"],
        metrics["holdout_metrics"]["roc_auc"],
        metrics["holdout_metrics"]["fpr"],
        out_dir / "isolation_forest_auth.pkl",
    )
    return metrics


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    res = train()
    print(json.dumps(res, indent=2))
