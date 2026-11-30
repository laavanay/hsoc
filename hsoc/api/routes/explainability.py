"""
SHAP Explainability API Router (Deliverable 1 — Objective 3).

Endpoints:
  GET /api/v1/explainability/global                 Global SHAP summary (XGBoost + Isolation Forest)
  GET /api/v1/explainability/incident/{incident_id} Local per-incident SHAP waterfall attributions
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from hsoc.db import AlertORM, EventORM, IncidentORM, get_db
from hsoc.detect.explainability import get_explainability_engine

router = APIRouter()


@router.get("/global", tags=["explainability"])
def get_global_explainability(
    refresh: bool = Query(default=False, description="Force recompute global SHAP values"),
) -> dict[str, Any]:
    """Return global SHAP feature importance for XGBoost Flow & Isolation Forest Auth models."""
    engine = get_explainability_engine()
    return engine.compute_global_summary(force_recompute=refresh)


@router.get("/incident/{incident_id}", tags=["explainability"])
def get_incident_explainability(
    incident_id: str,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return local SHAP waterfall attributions explaining ML detection for a specific incident."""
    inc = db.query(IncidentORM).filter(IncidentORM.incident_id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")

    alerts_orm = db.query(AlertORM).filter(AlertORM.alert_id.in_(inc.alert_ids or [])).all()
    evidence_ids: set[str] = set()
    alerts_list: list[dict[str, Any]] = []
    for al in alerts_orm:
        ev_ids = al.evidence_event_ids or []
        evidence_ids.update(ev_ids)
        alerts_list.append(
            {
                "alert_id": al.alert_id,
                "ts": al.ts.isoformat() if al.ts else None,
                "conf": al.conf,
                "ml_score": al.ml_score,
                "rule_ids": al.rule_ids or [],
                "technique": al.technique,
                "tactic": al.tactic,
                "domain": al.domain,
                "src_ip": al.src_ip,
                "dst_host": al.dst_host,
                "user": al.user,
            }
        )

    events_orm = (
        db.query(EventORM).filter(EventORM.event_id.in_(list(evidence_ids)[:100])).all()
        if evidence_ids
        else []
    )
    events_list = [
        {
            "event_id": e.event_id,
            "ts": e.ts,
            "source_type": e.source_type,
            "host": e.host,
            "src_ip": e.src_ip,
            "dst_ip": e.dst_ip,
            "dst_port": e.dst_port,
            "user": e.user,
            "action": e.action,
            "outcome": e.outcome,
            "asset_criticality": e.asset_criticality,
            "user_privileged": e.user_privileged,
            "features": e.features or {},
        }
        for e in events_orm
    ]

    incident_dict = {
        "incident_id": inc.incident_id,
        "severity": inc.severity,
        "risk_score": inc.risk_score,
        "domain": inc.domain,
        "tactics": inc.tactics or [],
        "techniques": inc.techniques or [],
        "entity_keys": inc.entity_keys or [],
    }

    engine = get_explainability_engine()
    return engine.explain_incident(incident_dict, alerts_list, events_list)
