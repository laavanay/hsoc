"""
Flow detection model training script (XGBoost classifier).

Expected data location: ``data/raw/cicids2017/``
Falls back to a deterministic CICIDS2017/UNSW-NB15-modeled synthetic benchmark dataset
when raw CSV files are absent so offline macOS/Linux/Windows execution always succeeds.

Run::

    python -m hsoc.detect.train_flow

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
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from xgboost import XGBClassifier

from hsoc.detect.features import FLOW_FEATURES

logger = logging.getLogger(__name__)


def generate_synthetic_flow_dataset(n_samples: int = 2400, seed: int = 42) -> tuple[pd.DataFrame, np.ndarray]:
    """
    Generate a reproducible CICIDS2017 / UNSW-NB15-modeled network flow dataset with
    benign enterprise traffic and 4 attack archetypes (Port Scan, DoS/SYN Flood,
    Web Exploitation/Fuzzing, and Stealthy Lateral C2).
    """
    rng = np.random.default_rng(seed)
    n_benign = int(n_samples * 0.65)
    n_attack = n_samples - n_benign

    # Benign enterprise traffic (HTTPS, DNS, SSH, DB queries)
    benign = pd.DataFrame(
        {
            "flow_duration_ms": np.clip(rng.lognormal(mean=7.2, sigma=1.1, size=n_benign), 50, 60000),
            "tot_fwd_pkts": np.clip(rng.poisson(lam=9, size=n_benign) + 1, 1, 120).astype(float),
            "tot_bwd_pkts": np.clip(rng.poisson(lam=8, size=n_benign) + 1, 1, 120).astype(float),
            "flow_bytes_per_sec": np.clip(rng.lognormal(mean=8.2, sigma=1.1, size=n_benign), 100, 1.2e5),
            "flow_pkts_per_sec": np.clip(rng.lognormal(mean=2.3, sigma=0.8, size=n_benign), 0.5, 90),
            "syn_flag_cnt": np.clip(rng.poisson(lam=1.2, size=n_benign), 0, 8).astype(float),
            "rst_flag_cnt": np.clip(rng.poisson(lam=0.35, size=n_benign), 0, 5).astype(float),
            "dst_port_entropy": np.clip(rng.normal(loc=0.55, scale=0.35, size=n_benign), 0.0, 2.2),
            "avg_pkt_size": np.clip(rng.normal(loc=520, scale=210, size=n_benign), 64, 1480),
            "asset_criticality": rng.choice([1, 2, 3, 4, 5], size=n_benign, p=[0.25, 0.30, 0.25, 0.14, 0.06]).astype(float),
        }
    )

    # Split attack traffic across 4 realistic distributions (with slight overlap for non-trivial ML evaluation)
    n_scan = int(n_attack * 0.35)
    n_web = int(n_attack * 0.25)
    n_dos = int(n_attack * 0.20)
    n_c2 = n_attack - n_scan - n_web - n_dos

    # 1. Vertical/Horizontal Port Scan (high SYN/RST, high port entropy, tiny packets, short duration)
    scan = pd.DataFrame(
        {
            "flow_duration_ms": np.clip(rng.normal(loc=420, scale=280, size=n_scan), 15, 3500),
            "tot_fwd_pkts": np.clip(rng.normal(loc=42, scale=15, size=n_scan), 10, 180),
            "tot_bwd_pkts": np.clip(rng.poisson(lam=2.5, size=n_scan), 0, 15).astype(float),
            "flow_bytes_per_sec": np.clip(rng.normal(loc=8500, scale=3500, size=n_scan), 600, 40000),
            "flow_pkts_per_sec": np.clip(rng.normal(loc=115, scale=45, size=n_scan), 18, 450),
            "syn_flag_cnt": np.clip(rng.normal(loc=34, scale=12, size=n_scan), 6, 140),
            "rst_flag_cnt": np.clip(rng.normal(loc=28, scale=11, size=n_scan), 4, 120),
            "dst_port_entropy": np.clip(rng.normal(loc=4.1, scale=0.75, size=n_scan), 1.8, 5.8),
            "avg_pkt_size": np.clip(rng.normal(loc=62, scale=18, size=n_scan), 40, 180),
            "asset_criticality": rng.choice([2, 3, 4, 5], size=n_scan, p=[0.15, 0.30, 0.35, 0.20]).astype(float),
        }
    )

    # 2. Web Exploit / Admin Fuzzing
    web = pd.DataFrame(
        {
            "flow_duration_ms": np.clip(rng.normal(loc=1800, scale=950, size=n_web), 80, 9000),
            "tot_fwd_pkts": np.clip(rng.normal(loc=36, scale=14, size=n_web), 8, 130),
            "tot_bwd_pkts": np.clip(rng.normal(loc=12, scale=6, size=n_web), 1, 50),
            "flow_bytes_per_sec": np.clip(rng.normal(loc=26000, scale=11000, size=n_web), 1500, 95000),
            "flow_pkts_per_sec": np.clip(rng.normal(loc=72, scale=28, size=n_web), 10, 240),
            "syn_flag_cnt": np.clip(rng.normal(loc=16, scale=7, size=n_web), 2, 60),
            "rst_flag_cnt": np.clip(rng.normal(loc=9, scale=5, size=n_web), 0, 40),
            "dst_port_entropy": np.clip(rng.normal(loc=1.85, scale=0.6, size=n_web), 0.2, 3.6),
            "avg_pkt_size": np.clip(rng.normal(loc=210, scale=85, size=n_web), 64, 650),
            "asset_criticality": rng.choice([3, 4, 5], size=n_web, p=[0.35, 0.40, 0.25]).astype(float),
        }
    )

    # 3. Volumetric SYN Flood / DoS
    dos = pd.DataFrame(
        {
            "flow_duration_ms": np.clip(rng.normal(loc=650, scale=350, size=n_dos), 20, 4500),
            "tot_fwd_pkts": np.clip(rng.normal(loc=95, scale=30, size=n_dos), 25, 300),
            "tot_bwd_pkts": np.clip(rng.poisson(lam=3, size=n_dos), 0, 20).astype(float),
            "flow_bytes_per_sec": np.clip(rng.normal(loc=85000, scale=32000, size=n_dos), 8000, 2.5e5),
            "flow_pkts_per_sec": np.clip(rng.normal(loc=240, scale=85, size=n_dos), 45, 700),
            "syn_flag_cnt": np.clip(rng.normal(loc=68, scale=25, size=n_dos), 15, 220),
            "rst_flag_cnt": np.clip(rng.normal(loc=14, scale=8, size=n_dos), 1, 60),
            "dst_port_entropy": np.clip(rng.normal(loc=0.95, scale=0.45, size=n_dos), 0.1, 2.8),
            "avg_pkt_size": np.clip(rng.normal(loc=110, scale=45, size=n_dos), 48, 360),
            "asset_criticality": rng.choice([3, 4, 5], size=n_dos, p=[0.25, 0.40, 0.35]).astype(float),
        }
    )

    # 4. Stealthy C2 / Exfiltration (harder borderline cases to keep ROC/F1 realistic)
    c2 = pd.DataFrame(
        {
            "flow_duration_ms": np.clip(rng.normal(loc=9500, scale=4200, size=n_c2), 400, 45000),
            "tot_fwd_pkts": np.clip(rng.normal(loc=22, scale=10, size=n_c2), 3, 90),
            "tot_bwd_pkts": np.clip(rng.normal(loc=5, scale=3, size=n_c2), 0, 35),
            "flow_bytes_per_sec": np.clip(rng.normal(loc=48000, scale=22000, size=n_c2), 2000, 1.8e5),
            "flow_pkts_per_sec": np.clip(rng.normal(loc=38, scale=18, size=n_c2), 4, 150),
            "syn_flag_cnt": np.clip(rng.normal(loc=7, scale=4, size=n_c2), 1, 30),
            "rst_flag_cnt": np.clip(rng.normal(loc=5, scale=3, size=n_c2), 0, 25),
            "dst_port_entropy": np.clip(rng.normal(loc=1.45, scale=0.55, size=n_c2), 0.1, 3.2),
            "avg_pkt_size": np.clip(rng.normal(loc=195, scale=95, size=n_c2), 54, 720),
            "asset_criticality": rng.choice([3, 4, 5], size=n_c2, p=[0.20, 0.45, 0.35]).astype(float),
        }
    )

    X = pd.concat([benign, scan, web, dos, c2], ignore_index=True)[FLOW_FEATURES]
    y = np.concatenate([np.zeros(n_benign, dtype=int), np.ones(n_attack, dtype=int)])

    # Add small realistic label-noise / overlap (1.5%) so evaluation metrics reflect realistic SOC conditions
    flip_idx = rng.choice(len(y), size=int(len(y) * 0.015), replace=False)
    y[flip_idx] = 1 - y[flip_idx]

    perm = rng.permutation(len(y))
    return X.iloc[perm].reset_index(drop=True), y[perm]


def _try_load_cicids(data_dir: Path) -> tuple[pd.DataFrame, np.ndarray] | None:
    """Attempt to load real CICIDS2017 CSV files if placed in data/raw/cicids2017/."""
    csv_files = sorted(data_dir.glob("*.csv"))
    if not csv_files:
        return None
    try:
        df = pd.read_csv(csv_files[0], nrows=10000)
        df.columns = [c.strip() for c in df.columns]
        if "Label" not in df.columns:
            return None
        col_map = {
            "Flow Duration": "flow_duration_ms",
            "Total Fwd Packets": "tot_fwd_pkts",
            "Total Backward Packets": "tot_bwd_pkts",
            "Flow Bytes/s": "flow_bytes_per_sec",
            "Flow Packets/s": "flow_pkts_per_sec",
            "SYN Flag Count": "syn_flag_cnt",
            "RST Flag Count": "rst_flag_cnt",
            "Average Packet Size": "avg_pkt_size",
        }
        out = pd.DataFrame()
        for src_col, dst_col in col_map.items():
            out[dst_col] = pd.to_numeric(df.get(src_col, 0.0), errors="coerce").fillna(0.0)
        out["dst_port_entropy"] = np.log1p(pd.to_numeric(df.get("Destination Port", 80), errors="coerce").fillna(80)) / 3.0
        out["asset_criticality"] = 3.0
        out = out.replace([np.inf, -np.inf], 0.0)[FLOW_FEATURES]
        y = (df["Label"].astype(str).str.upper() != "BENIGN").astype(int).to_numpy()
        if len(np.unique(y)) < 2:
            return None
        logger.info("Loaded %d rows from CICIDS2017 CSV: %s", len(out), csv_files[0].name)
        return out, y
    except Exception as exc:
        logger.warning("Could not parse CICIDS2017 CSV (%s); falling back to synthetic fixture.", exc)
        return None


def train(data_dir: str = "data/raw/cicids2017", model_dir: str = "data/models", seed: int = 42) -> dict[str, Any]:
    """
    Train the XGBoost flow detection model, run 5-fold stratified CV + holdout validation,
    and save artifacts to ``data/models/flow_model.pkl`` and ``flow_model_metrics.json``.
    """
    out_dir = Path(model_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    loaded = _try_load_cicids(Path(data_dir))
    if loaded is not None:
        X, y = loaded
        dataset_source = "CICIDS2017 (local CSV)"
    else:
        X, y = generate_synthetic_flow_dataset(n_samples=2400, seed=seed)
        dataset_source = "CICIDS2017/UNSW-NB15-modeled synthetic benchmark (n=2400)"

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=seed, stratify=y
    )

    # 5-fold Stratified Cross-Validation
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    cv_f1s: list[float] = []
    cv_aucs: list[float] = []
    for tr_idx, va_idx in skf.split(X_train, y_train):
        clf_cv = XGBClassifier(
            n_estimators=100,
            max_depth=5,
            learning_rate=0.08,
            subsample=0.85,
            colsample_bytree=0.85,
            random_state=seed,
            eval_metric="logloss",
            n_jobs=2,
        )
        clf_cv.fit(X_train.iloc[tr_idx], y_train[tr_idx])
        preds = clf_cv.predict(X_train.iloc[va_idx])
        probs = clf_cv.predict_proba(X_train.iloc[va_idx])[:, 1]
        cv_f1s.append(float(f1_score(y_train[va_idx], preds)))
        cv_aucs.append(float(roc_auc_score(y_train[va_idx], probs)))

    # Final model trained on X_train
    model = XGBClassifier(
        n_estimators=120,
        max_depth=5,
        learning_rate=0.08,
        subsample=0.85,
        colsample_bytree=0.85,
        random_state=seed,
        eval_metric="logloss",
        n_jobs=2,
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = fp / max(fp + tn, 1)

    metrics: dict[str, Any] = {
        "model_id": "xgboost_flow",
        "model_name": "XGBoost Flow Classifier",
        "dataset_source": dataset_source,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "n_train": int(len(X_train)),
        "n_test": int(len(X_test)),
        "features": FLOW_FEATURES,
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

    # Save bundle (contains model + sample background/eval frames for SHAP)
    bundle = {
        "model": model,
        "feature_names": FLOW_FEATURES,
        "X_background": X_train.iloc[:200].reset_index(drop=True),
        "X_eval": X_test.iloc[:300].reset_index(drop=True),
        "y_eval": y_test[:300],
        "metrics": metrics,
    }
    joblib.dump(bundle, out_dir / "flow_model.pkl")
    (out_dir / "flow_model_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    logger.info(
        "Trained XGBoost Flow model: F1=%.4f, ROC-AUC=%.4f, FPR=%.4f -> %s",
        metrics["holdout_metrics"]["f1"],
        metrics["holdout_metrics"]["roc_auc"],
        metrics["holdout_metrics"]["fpr"],
        out_dir / "flow_model.pkl",
    )
    return metrics


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    res = train()
    print(json.dumps(res, indent=2))
