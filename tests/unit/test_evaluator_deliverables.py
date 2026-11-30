"""
Unit & API tests covering all 5 evaluator deliverables:
  1. Real SHAP Explainability (Global + Per-Incident Local Waterfall, XGBoost + Isolation Forest)
  2. Result Analysis with Respect to Objectives (O1..O5)
  3. Comparative Study (Rule-Only vs ML-Only vs H-SOC Hybrid + SIEM/IDS Matrix)
  4. Unified System Validation (ML CV/Confusion Matrix, S1..S5, Schema & Citation checks)
  5. Dataset & Knowledge Source Citations (CICIDS2017, UNSW-NB15, LANL, MITRE, NIST, CIS, OWASP, Wazuh, Synthetic)
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from hsoc.api.main import app
from hsoc.db import IncidentORM, SessionLocal, init_db
from hsoc.detect.explainability import get_explainability_engine
from hsoc.detect.features import AUTH_FEATURES, FLOW_FEATURES, build_auth_features, build_flow_features
from hsoc.schema import Event, Outcome, SourceType


def _ensure_test_incident() -> str:
    init_db()
    db = SessionLocal()
    try:
        inc = db.query(IncidentORM).first()
        if inc:
            return inc.incident_id
        inc_id = "INC-TEST-SHAP-001"
        now = datetime.now(timezone.utc)
        db.add(
            IncidentORM(
                incident_id=inc_id,
                created_at=now,
                updated_at=now,
                status="open",
                alert_ids=[],
                entity_keys=["198.51.100.42", "db-srv-01"],
                timeline=[],
                techniques=["T1046", "T1110.001"],
                tactics=["reconnaissance", "credential_access"],
                domain="reconnaissance",
                secondary_domains=["authentication"],
                severity="high",
                risk_score=76,
                risk_rationale="Test incident for SHAP attribution",
                out_of_order_stage=False,
                predicted_next=[],
                is_simulated=True,
            )
        )
        db.commit()
        return inc_id
    finally:
        db.close()


def test_feature_builders_produce_expected_columns() -> None:
    now = datetime.now(timezone.utc)
    events = [
        Event(
            event_id="EV-T1",
            ts=now,
            source_type=SourceType.linux_auth,
            host="auth-srv-02",
            src_ip="203.0.113.99",
            dst_port=22,
            user="alice",
            action="ssh_login",
            outcome=Outcome.failure,
            raw="Failed password for alice from 203.0.113.99",
        ),
        Event(
            event_id="EV-T2",
            ts=now,
            source_type=SourceType.flow,
            host="db-srv-01",
            src_ip="203.0.113.99",
            dst_port=5432,
            action="flow_probe",
            outcome=Outcome.failure,
            raw="SYN scan to db-srv-01:5432",
        ),
    ]
    auth_df = build_auth_features(events)
    flow_df = build_flow_features(events)
    assert list(auth_df.columns) == AUTH_FEATURES
    assert list(flow_df.columns) == FLOW_FEATURES
    assert len(auth_df) >= 1
    assert len(flow_df) >= 1


def test_shap_global_and_local_engine() -> None:
    engine = get_explainability_engine()
    global_res = engine.compute_global_summary(force_recompute=False)
    assert global_res["objective_alignment"]["objective_id"] == "O3"
    assert "xgboost_flow" in global_res["models"]
    assert "isolation_forest_auth" in global_res["models"]
    assert len(global_res["models"]["xgboost_flow"]["global_importance"]) == len(FLOW_FEATURES)
    assert len(global_res["models"]["isolation_forest_auth"]["global_importance"]) == len(AUTH_FEATURES)

    local_res = engine.explain_incident(
        incident={
            "incident_id": "INC-UNIT-1",
            "severity": "high",
            "risk_score": 82,
            "domain": "reconnaissance",
            "tactics": ["reconnaissance"],
            "techniques": ["T1046"],
        },
        alerts=[],
        events=[],
    )
    assert local_res["primary_model"] == "xgboost_flow"
    assert len(local_res["primary_explanation"]["contributions"]) == len(FLOW_FEATURES)
    assert any(c["direction"] == "increases_risk" for c in local_res["primary_explanation"]["contributions"])


def test_explainability_api_endpoints() -> None:
    inc_id = _ensure_test_incident()
    client = TestClient(app)

    r_global = client.get("/api/v1/explainability/global")
    assert r_global.status_code == 200
    g_data = r_global.json()
    assert g_data["objective_alignment"]["objective_id"] == "O3"
    assert "xgboost_flow" in g_data["models"]
    assert "isolation_forest_auth" in g_data["models"]

    r_local = client.get(f"/api/v1/explainability/incident/{inc_id}")
    assert r_local.status_code == 200
    l_data = r_local.json()
    assert l_data["incident_id"] == inc_id
    assert "primary_explanation" in l_data
    assert len(l_data["primary_explanation"]["contributions"]) == 10

    r_404 = client.get("/api/v1/explainability/incident/NON-EXISTENT-ID")
    assert r_404.status_code == 404


def test_evaluation_objectives_comparative_validation_and_citations_api() -> None:
    client = TestClient(app)

    # Deliverable 2: Objectives O1..O5
    r_obj = client.get("/api/v1/evaluation/objectives")
    assert r_obj.status_code == 200
    obj_data = r_obj.json()
    ids = [o["id"] for o in obj_data["objectives"]]
    assert ids == ["O1", "O2", "O3", "O4", "O5"]
    assert obj_data["summary"]["achieved_count"] == 5

    # Deliverable 3: Comparative Study
    r_comp = client.get("/api/v1/evaluation/comparative")
    assert r_comp.status_code == 200
    comp_data = r_comp.json()
    det_ids = {d["id"] for d in comp_data["detection_ablation"]}
    assert {"rules_only", "ml_xgboost", "ml_isoforest", "ml_combined", "hsoc_hybrid"}.issubset(det_ids)
    assert len(comp_data["architecture_comparison"]) >= 6

    # Deliverable 4: System Validation
    r_val = client.get("/api/v1/evaluation/validation")
    assert r_val.status_code == 200
    val_data = r_val.json()
    assert "ml_validation" in val_data
    assert "confusion_matrix" in val_data["ml_validation"]["xgboost_flow"]
    assert "confusion_matrix" in val_data["ml_validation"]["isolation_forest_auth"]
    assert len(val_data["pipeline_validation"]["scenarios"]) == 5

    # Deliverable 5: Dataset & Knowledge Source Citations
    r_cit = client.get("/api/v1/evaluation/citations")
    assert r_cit.status_code == 200
    cit_data = r_cit.json()
    cit_ids = {c["id"] for c in cit_data["citations"]}
    for required_id in (
        "cicids2017",
        "unsw_nb15",
        "lanl_cyber",
        "mitre_attack",
        "nist_sp800_61",
        "cis_controls_v8",
        "owasp_top10",
        "wazuh_schema",
        "hsoc_synthetic_scenarios",
    ):
        assert required_id in cit_ids
    for c in cit_data["citations"]:
        assert c["apa"] and c["bibtex"]
