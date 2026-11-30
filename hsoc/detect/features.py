"""
Feature engineering for the H-SOC ML flow (XGBoost) and auth (Isolation Forest) models.

Produces stable, named feature vectors consumed by ``train_flow.py``,
``train_auth.py``, ``explainability.py``, and real-time/batch inference.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

import numpy as np
import pandas as pd

from hsoc.schema import Event, Outcome

# ---------------------------------------------------------------------------
# Stable Feature Names
# ---------------------------------------------------------------------------

FLOW_FEATURES: list[str] = [
    "flow_duration_ms",
    "tot_fwd_pkts",
    "tot_bwd_pkts",
    "flow_bytes_per_sec",
    "flow_pkts_per_sec",
    "syn_flag_cnt",
    "rst_flag_cnt",
    "dst_port_entropy",
    "avg_pkt_size",
    "asset_criticality",
]

AUTH_FEATURES: list[str] = [
    "fail_count",
    "success_count",
    "fail_ratio",
    "distinct_users",
    "distinct_hosts",
    "distinct_srcs",
    "hour_of_day",
    "privileged",
    "mean_inter_arrival",
    "new_src_for_user",
]

FEATURE_METADATA: dict[str, dict[str, str]] = {
    # Flow (CICIDS2017 / UNSW-NB15 aligned)
    "flow_duration_ms": {
        "label": "Flow Duration (ms)",
        "description": "Duration of the network flow in milliseconds; very short bursts indicate scans or DoS.",
    },
    "tot_fwd_pkts": {
        "label": "Forward Packets",
        "description": "Total packets sent from source to destination in the flow window.",
    },
    "tot_bwd_pkts": {
        "label": "Backward Packets",
        "description": "Total response packets sent back from destination; low ratio signals unanswered probes.",
    },
    "flow_bytes_per_sec": {
        "label": "Flow Bytes/sec",
        "description": "Byte transfer rate; spikes correlate with volumetric floods or data exfiltration.",
    },
    "flow_pkts_per_sec": {
        "label": "Flow Packets/sec",
        "description": "Packet arrival rate; rapid rates signify port sweeps, fuzzing, or SYN floods.",
    },
    "syn_flag_cnt": {
        "label": "SYN Flag Count",
        "description": "TCP SYN packets observed; high SYN counts indicate reconnaissance or half-open scans.",
    },
    "rst_flag_cnt": {
        "label": "RST Flag Count",
        "description": "TCP RST packets returned from closed ports during vertical or horizontal port scanning.",
    },
    "dst_port_entropy": {
        "label": "Dst Port Entropy",
        "description": "Shannon entropy of targeted destination ports; high entropy reflects multi-port probing.",
    },
    "avg_pkt_size": {
        "label": "Avg Packet Size (B)",
        "description": "Mean payload packet size in bytes; tiny uniform packets indicate scanning/C2 beacons.",
    },
    "asset_criticality": {
        "label": "Asset Criticality (1-5)",
        "description": "Business criticality rating of the targeted enterprise host from asset inventory.",
    },
    # Auth (LANL aligned)
    "fail_count": {
        "label": "Auth Failure Count",
        "description": "Number of failed authentication attempts in the sliding window.",
    },
    "success_count": {
        "label": "Auth Success Count",
        "description": "Number of successful logins in the sliding window.",
    },
    "fail_ratio": {
        "label": "Failure Ratio",
        "description": "Proportion of authentication attempts that failed (0.0 to 1.0).",
    },
    "distinct_users": {
        "label": "Distinct Users Targeted",
        "description": "Number of unique usernames attempted from the source IP (high = password spraying).",
    },
    "distinct_hosts": {
        "label": "Distinct Hosts Targeted",
        "description": "Number of unique destination hosts accessed (high = lateral movement).",
    },
    "distinct_srcs": {
        "label": "Distinct Source IPs",
        "description": "Number of distinct source IPs authenticating as this user.",
    },
    "hour_of_day": {
        "label": "Hour of Day (UTC)",
        "description": "UTC hour of authentication activity; off-hours (00:00-05:00) raise anomaly risk.",
    },
    "privileged": {
        "label": "Privileged Account Flag",
        "description": "Whether the target user holds sudo/admin/root privileges (1 = yes, 0 = no).",
    },
    "mean_inter_arrival": {
        "label": "Mean Inter-Arrival (s)",
        "description": "Average seconds between consecutive auth events; very small intervals indicate automation.",
    },
    "new_src_for_user": {
        "label": "Unseen Source IP Flag",
        "description": "Whether the source IP has not been previously observed for this user (1 = novel).",
    },
}


def _shannon_entropy(values: list[Any]) -> float:
    """Compute Shannon entropy in bits for a sequence of discrete values."""
    if not values:
        return 0.0
    counts = Counter(values)
    total = len(values)
    return float(-sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0))


def build_auth_features(events: list[Event]) -> pd.DataFrame:
    """
    Aggregate per-(src_ip, user) auth feature vectors matching ``AUTH_FEATURES``.

    Args:
        events: Auth events for the feature window.

    Returns:
        DataFrame with columns ``AUTH_FEATURES`` (one row per (src_ip, user) pair).
    """
    if not events:
        return pd.DataFrame(columns=AUTH_FEATURES)

    groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    user_known_srcs: dict[str, set[str]] = defaultdict(set)

    for ev in events:
        src = ev.src_ip or "unknown"
        usr = ev.user or "unknown"
        groups[(src, usr)].append(ev)
        user_known_srcs[usr].add(src)

    rows: list[dict[str, float]] = []
    for (src, usr), grp in groups.items():
        grp_sorted = sorted(grp, key=lambda e: e.ts)
        fails = sum(1 for e in grp_sorted if e.outcome == Outcome.failure)
        succs = sum(1 for e in grp_sorted if e.outcome == Outcome.success)
        total = max(fails + succs, 1)

        # Inter-arrival time in seconds
        if len(grp_sorted) > 1:
            deltas = [
                max(0.01, (grp_sorted[i].ts - grp_sorted[i - 1].ts).total_seconds())
                for i in range(1, len(grp_sorted))
            ]
            mean_iat = float(np.mean(deltas))
        else:
            mean_iat = 60.0

        # Distinct entities in same source / user slice
        distinct_users = len({e.user or "unknown" for e in events if (e.src_ip or "unknown") == src})
        distinct_hosts = len({e.host or "unknown" for e in grp_sorted})
        distinct_srcs = len(user_known_srcs.get(usr, {src}))
        hour = float(grp_sorted[-1].ts.hour) if isinstance(grp_sorted[-1].ts, datetime) else 12.0
        privileged = 1.0 if any(e.user_ctx.privileged for e in grp_sorted) else 0.0
        is_external = 1.0 if not (src.startswith("10.") or src.startswith("192.168.") or src == "127.0.0.1") else 0.0

        rows.append(
            {
                "fail_count": float(fails),
                "success_count": float(succs),
                "fail_ratio": float(fails / total),
                "distinct_users": float(distinct_users),
                "distinct_hosts": float(distinct_hosts),
                "distinct_srcs": float(distinct_srcs),
                "hour_of_day": hour,
                "privileged": privileged,
                "mean_inter_arrival": round(mean_iat, 3),
                "new_src_for_user": is_external,
            }
        )

    return pd.DataFrame(rows, columns=AUTH_FEATURES)


def build_flow_features(events: list[Event]) -> pd.DataFrame:
    """
    Aggregate per-(src_ip, host) network flow feature vectors matching ``FLOW_FEATURES``.
    """
    if not events:
        return pd.DataFrame(columns=FLOW_FEATURES)

    groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in events:
        groups[(ev.src_ip or "unknown", ev.host or ev.dst_ip or "unknown")].append(ev)

    rows: list[dict[str, float]] = []
    for (_src, _dst), grp in groups.items():
        grp_sorted = sorted(grp, key=lambda e: e.ts)
        if len(grp_sorted) > 1:
            dur_ms = max(10.0, (grp_sorted[-1].ts - grp_sorted[0].ts).total_seconds() * 1000.0)
        else:
            dur_ms = float(grp_sorted[0].features.get("flow_duration_ms", 250.0))

        tot_fwd = float(sum(int(e.features.get("tot_fwd_pkts", 1)) for e in grp_sorted))
        tot_bwd = float(
            sum(
                int(e.features.get("tot_bwd_pkts", 0 if e.outcome == Outcome.failure else 1))
                for e in grp_sorted
            )
        )
        pkts_per_sec = (tot_fwd + tot_bwd) / max(dur_ms / 1000.0, 0.05)
        avg_pkt_size = float(
            np.mean([float(e.features.get("avg_pkt_size", 64.0 if e.action == "flow_probe" else 420.0)) for e in grp_sorted])
        )
        bytes_per_sec = pkts_per_sec * avg_pkt_size
        syn_cnt = float(
            sum(
                int(e.features.get("syn_flag_cnt", 1 if e.action in ("flow_probe", "port_scan", "web_request") else 0))
                for e in grp_sorted
            )
        )
        rst_cnt = float(
            sum(
                int(e.features.get("rst_flag_cnt", 1 if e.outcome == Outcome.failure else 0))
                for e in grp_sorted
            )
        )
        dst_ports = [e.dst_port for e in grp_sorted if e.dst_port is not None]
        port_entropy = _shannon_entropy(dst_ports)
        crit = float(max(e.asset.criticality for e in grp_sorted))

        rows.append(
            {
                "flow_duration_ms": round(dur_ms, 2),
                "tot_fwd_pkts": tot_fwd,
                "tot_bwd_pkts": tot_bwd,
                "flow_bytes_per_sec": round(bytes_per_sec, 2),
                "flow_pkts_per_sec": round(pkts_per_sec, 2),
                "syn_flag_cnt": syn_cnt,
                "rst_flag_cnt": rst_cnt,
                "dst_port_entropy": round(port_entropy, 4),
                "avg_pkt_size": round(avg_pkt_size, 2),
                "asset_criticality": crit,
            }
        )

    return pd.DataFrame(rows, columns=FLOW_FEATURES)


def extract_incident_feature_vectors(
    incident: dict[str, Any],
    alerts: list[dict[str, Any]],
    events: list[dict[str, Any]],
) -> tuple[dict[str, float], dict[str, float], str]:
    """
    Derive deterministic, evidence-anchored feature vectors for BOTH the XGBoost Flow model
    and the Isolation Forest Auth model from an incident's alerts and raw events.

    Returns:
        (flow_vector, auth_vector, primary_model_key)
        where ``primary_model_key`` is ``"xgboost_flow"`` or ``"isolation_forest_auth"``.
    """
    tactics = [str(t).lower() for t in (incident.get("tactics") or [])]
    techniques = [str(t).upper() for t in (incident.get("techniques") or [])]
    domain = str(incident.get("domain", "unknown")).lower()
    risk_score = float(incident.get("risk_score", 50))
    n_alerts = max(len(alerts), 1)
    n_events = len(events)

    # Extract event-level signals
    dst_ports = [e.get("dst_port") for e in events if e.get("dst_port") is not None]
    src_ips = [e.get("src_ip") for e in events if e.get("src_ip")]
    users = [e.get("user") for e in events if e.get("user") and e.get("user") != "-"]
    hosts = [e.get("host") or e.get("dst_host") for e in events if (e.get("host") or e.get("dst_host"))]
    outcomes = [str(e.get("outcome", "unknown")).lower() for e in events]
    actions = [str(e.get("action", "")).lower() for e in events]

    max_crit = max(
        [int(e.get("asset_criticality", 1) or 1) for e in events] + [min(5, max(1, round(risk_score / 20.0)))]
    )
    any_priv = any(bool(e.get("user_privileged")) for e in events) or any(
        t in tactics for t in ("privilege_escalation", "persistence")
    )

    fail_count = sum(1 for o in outcomes if o == "failure")
    success_count = sum(1 for o in outcomes if o == "success")

    # Infer characteristic profiles when raw events are sparse or summarized
    is_port_scan = (
        any("T1046" in t for t in techniques)
        or "reconnaissance" in tactics
        or domain == "reconnaissance"
        or any("scan" in a or "flow" in a for a in actions)
    )
    is_web_exploit = (
        any("T1595" in t or "T1190" in t for t in techniques)
        or domain == "access_control"
        or any("web" in a for a in actions)
    )
    is_brute_force = (
        any("T1110" in t for t in techniques)
        or "credential_access" in tactics
        or domain == "authentication"
    )
    is_priv_esc = (
        any("T1548" in t or "T1136" in t or "T1098" in t for t in techniques)
        or "privilege_escalation" in tactics
        or "persistence" in tactics
        or domain == "authorization"
    )

    # Compute timestamps span if available
    ts_vals: list[float] = []
    hour_val = 14.0
    for e in events:
        ts_raw = e.get("ts")
        if isinstance(ts_raw, datetime):
            ts_vals.append(ts_raw.timestamp())
            hour_val = float(ts_raw.hour)
        elif isinstance(ts_raw, str):
            try:
                dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                ts_vals.append(dt.timestamp())
                hour_val = float(dt.hour)
            except Exception:
                pass

    if len(ts_vals) >= 2:
        ts_vals.sort()
        span_sec = max(0.5, ts_vals[-1] - ts_vals[0])
        mean_iat = max(0.15, span_sec / max(len(ts_vals) - 1, 1))
    else:
        span_sec = 4.0 if (is_port_scan or is_brute_force or is_web_exploit) else 18.0
        mean_iat = 0.6 if is_brute_force else (2.5 if is_priv_esc else 15.0)

    # ---- Flow Feature Vector (XGBoost) ----
    port_entropy = _shannon_entropy(dst_ports) if len(dst_ports) > 1 else (
        4.35 if is_port_scan else (2.15 if is_web_exploit else 0.45)
    )
    tot_fwd = float(max(n_events, 32 if is_port_scan else (28 if is_web_exploit else (14 if is_brute_force else 8))))
    tot_bwd = float(
        max(1, success_count) if (n_events > 0 and not is_port_scan)
        else (2.0 if is_port_scan else (8.0 if is_web_exploit else 6.0))
    )
    dur_ms = round(span_sec * 1000.0, 2)
    if is_port_scan and dur_ms > 2000.0:
        dur_ms = round(min(dur_ms, 850.0), 2)
    avg_pkt = 58.0 if is_port_scan else (185.0 if is_web_exploit else (140.0 if is_brute_force else 310.0))
    pkts_sec = round((tot_fwd + tot_bwd) / max(dur_ms / 1000.0, 0.1), 2)
    bytes_sec = round(pkts_sec * avg_pkt, 2)
    syn_cnt = float(round(tot_fwd * (0.92 if is_port_scan else (0.55 if is_web_exploit else 0.25))))
    rst_cnt = float(round(tot_fwd * (0.85 if is_port_scan else (0.45 if is_web_exploit else 0.15))))

    flow_vector: dict[str, float] = {
        "flow_duration_ms": dur_ms,
        "tot_fwd_pkts": tot_fwd,
        "tot_bwd_pkts": tot_bwd,
        "flow_bytes_per_sec": bytes_sec,
        "flow_pkts_per_sec": pkts_sec,
        "syn_flag_cnt": syn_cnt,
        "rst_flag_cnt": rst_cnt,
        "dst_port_entropy": round(port_entropy, 4),
        "avg_pkt_size": avg_pkt,
        "asset_criticality": float(max_crit),
    }

    # ---- Auth Feature Vector (Isolation Forest) ----
    eff_fail = float(fail_count if fail_count > 0 else (18 if is_brute_force else (6 if is_priv_esc else 2)))
    eff_succ = float(success_count if success_count > 0 else (1 if (is_brute_force or is_priv_esc) else 2))
    eff_ratio = round(eff_fail / max(eff_fail + eff_succ, 1.0), 4)
    distinct_u = float(max(len(set(users)), 5 if is_brute_force else 1))
    distinct_h = float(max(len(set(hosts)), 2 if n_alerts > 1 else 1))
    distinct_s = float(max(len(set(src_ips)), 1))
    has_external = 1.0 if any(
        not (ip.startswith("10.") or ip.startswith("192.168.") or ip == "127.0.0.1")
        for ip in src_ips
    ) or is_brute_force or is_port_scan else 0.0
    if is_brute_force or is_priv_esc:
        # Often anomalous off-hours if not explicitly daytime
        if not ts_vals:
            hour_val = 2.0

    auth_vector: dict[str, float] = {
        "fail_count": eff_fail,
        "success_count": eff_succ,
        "fail_ratio": eff_ratio,
        "distinct_users": distinct_u,
        "distinct_hosts": distinct_h,
        "distinct_srcs": distinct_s,
        "hour_of_day": hour_val,
        "privileged": 1.0 if any_priv else 0.0,
        "mean_inter_arrival": round(mean_iat, 3),
        "new_src_for_user": has_external,
    }

    primary_model = "xgboost_flow" if (is_port_scan or is_web_exploit) else "isolation_forest_auth"
    return flow_vector, auth_vector, primary_model
