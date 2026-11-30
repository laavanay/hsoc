import React, { useState, useEffect } from 'react';
import { Sparkles, RefreshCw, AlertTriangle, ShieldCheck, Info, BarChart3 } from 'lucide-react';

/**
 * Deliverable 1: SHAP Explainability Panel (Aligned with Objective 3)
 * Renders:
 *   1. Local Per-Incident SHAP diverging waterfall bar chart (Red = increases risk, Blue = reduces risk)
 *   2. Global SHAP mean(|SHAP|) feature importance charts for XGBoost Flow & Isolation Forest Auth
 */
export default function ShapExplainabilityPanel({
  incidentId = null,
  incidents = [],
  onSelectIncident = null,
  embedded = false,
}) {
  const [globalData, setGlobalData] = useState(null);
  const [localData, setLocalData] = useState(null);
  const [selectedId, setSelectedId] = useState(incidentId || incidents?.[0]?.incident_id || null);
  const [activeLocalModel, setActiveLocalModel] = useState('primary'); // 'primary' | 'xgboost_flow' | 'isolation_forest_auth'
  const [loadingGlobal, setLoadingGlobal] = useState(true);
  const [loadingLocal, setLoadingLocal] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (incidentId) {
      setSelectedId(incidentId);
    } else if (!selectedId && incidents?.length > 0) {
      setSelectedId(incidents[0].incident_id);
    }
  }, [incidentId, incidents]);

  const fetchGlobal = async (refresh = false) => {
    setLoadingGlobal(true);
    setError(null);
    try {
      const res = await fetch(`/api/v1/explainability/global${refresh ? '?refresh=true' : ''}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setGlobalData(data);
    } catch (err) {
      setError(`Failed to load global SHAP summary: ${err.message}`);
    } finally {
      setLoadingGlobal(false);
    }
  };

  const fetchLocal = async (incId) => {
    if (!incId) return;
    setLoadingLocal(true);
    try {
      const res = await fetch(`/api/v1/explainability/incident/${incId}`);
      if (res.ok) {
        const data = await res.json();
        setLocalData(data);
      }
    } catch (err) {
      console.error('Failed loading local SHAP explanation', err);
    } finally {
      setLoadingLocal(false);
    }
  };

  useEffect(() => {
    fetchGlobal(false);
  }, []);

  useEffect(() => {
    if (selectedId) {
      fetchLocal(selectedId);
    }
  }, [selectedId]);

  const displayedLocal =
    !localData
      ? null
      : activeLocalModel === 'primary'
      ? localData.primary_explanation
      : localData.models?.[activeLocalModel] || localData.primary_explanation;

  const maxAbsLocal = displayedLocal
    ? Math.max(...displayedLocal.contributions.map((c) => Math.abs(c.shap_value)), 0.01)
    : 1;

  const renderGlobalModelCard = (modelData, accentColor) => {
    if (!modelData) return null;
    const rows = modelData.global_importance || [];
    const maxImp = Math.max(...rows.map((r) => r.mean_abs_shap), 0.001);

    return (
      <div
        style={{
          backgroundColor: 'var(--surface-panel)',
          border: '1px solid var(--border-default)',
          borderRadius: '10px',
          padding: '16px 18px',
          display: 'flex',
          flexDirection: 'column',
          gap: '12px',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '8px' }}>
          <div>
            <div style={{ fontSize: '13.5px', fontWeight: 700, color: 'var(--text-primary)' }}>
              {modelData.model_name}
            </div>
            <div style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '2px' }}>
              {modelData.explainer} · {modelData.samples_evaluated} eval samples · Base E[f(x)] ={' '}
              <span className="font-mono">{modelData.base_value}</span>
            </div>
          </div>
          {modelData.metrics?.roc_auc && (
            <span
              className="font-mono"
              style={{
                fontSize: '11px',
                fontWeight: 700,
                padding: '3px 8px',
                borderRadius: '5px',
                backgroundColor: `${accentColor}20`,
                color: accentColor,
                border: `1px solid ${accentColor}50`,
                whiteSpace: 'nowrap',
              }}
            >
              AUC {(modelData.metrics.roc_auc * 100).toFixed(1)}% · F1 {(modelData.metrics.f1 * 100).toFixed(1)}%
            </span>
          )}
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
          {rows.map((item) => {
            const widthPct = Math.max(2, (item.mean_abs_shap / maxImp) * 100);
            return (
              <div key={item.feature} title={item.description} style={{ display: 'flex', flexDirection: 'column', gap: '3px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11.5px' }}>
                  <span style={{ color: 'var(--text-secondary)', fontWeight: 500 }}>
                    {item.label}{' '}
                    <span className="font-mono" style={{ fontSize: '10px', color: 'var(--text-muted)' }}>
                      ({item.feature})
                    </span>
                  </span>
                  <span className="font-mono" style={{ color: 'var(--text-primary)', fontWeight: 600 }}>
                    {item.mean_abs_shap.toFixed(4)}{' '}
                    <span style={{ color: 'var(--text-muted)', fontWeight: 400 }}>({item.importance_pct}%)</span>
                  </span>
                </div>
                <div
                  style={{
                    height: '8px',
                    width: '100%',
                    backgroundColor: 'var(--surface-subtle)',
                    borderRadius: '4px',
                    overflow: 'hidden',
                  }}
                >
                  <div
                    style={{
                      width: `${widthPct}%`,
                      height: '100%',
                      background: `linear-gradient(90deg, ${accentColor}99, ${accentColor})`,
                      borderRadius: '4px',
                      transition: 'width 0.3s ease',
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>
    );
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px', padding: embedded ? '0' : '20px 24px', maxWidth: embedded ? '100%' : '1440px', margin: embedded ? '0' : '0 auto', width: '100%' }}>
      {/* Header Banner aligned to Objective 3 */}
      <div
        style={{
          backgroundColor: 'var(--surface-panel)',
          border: '1px solid rgba(0, 240, 255, 0.28)',
          borderLeft: '4px solid var(--accent-cyan)',
          borderRadius: '10px',
          padding: '14px 18px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '12px',
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Sparkles size={16} color="#00f0ff" />
            <span style={{ fontSize: '14px', fontWeight: 800, color: 'var(--text-primary)' }}>
              SHAP Explainable AI (SHapley Additive exPlanations)
            </span>
            <span
              style={{
                fontSize: '10.5px',
                fontWeight: 700,
                padding: '2px 8px',
                borderRadius: '4px',
                backgroundColor: 'rgba(168, 85, 247, 0.18)',
                color: '#c084fc',
                border: '1px solid rgba(168, 85, 247, 0.4)',
              }}
            >
              OBJECTIVE 3: EXPLAINABLE HYBRID DETECTION
            </span>
          </div>
          <p style={{ fontSize: '12px', color: 'var(--text-secondary)', marginTop: '4px' }}>
            Exact game-theoretic Shapley values decompose XGBoost (Network Flow) and Isolation Forest (Auth Anomaly) scores into positive (risk-increasing) and negative (risk-reducing) feature attributions.
          </p>
        </div>

        <button
          onClick={() => fetchGlobal(true)}
          className="btn-secondary"
          style={{
            padding: '6px 12px',
            fontSize: '11.5px',
            display: 'inline-flex',
            alignItems: 'center',
            gap: '6px',
            cursor: 'pointer',
          }}
        >
          <RefreshCw size={12} className={loadingGlobal ? 'spin' : ''} />
          <span>Recompute SHAP</span>
        </button>
      </div>

      {error && (
        <div style={{ padding: '12px', borderRadius: '8px', backgroundColor: 'var(--state-danger-bg)', color: 'var(--state-danger-text)', fontSize: '12px' }}>
          {error}
        </div>
      )}

      {/* Local Per-Incident SHAP Waterfall Card */}
      <div
        style={{
          backgroundColor: 'var(--surface-panel)',
          border: '1px solid var(--border-default)',
          borderRadius: '10px',
          padding: '16px 20px',
          display: 'flex',
          flexDirection: 'column',
          gap: '14px',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
          <div>
            <div style={{ fontSize: '13.5px', fontWeight: 700, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <BarChart3 size={15} color="#f43f5e" />
              <span>Local Per-Incident SHAP Waterfall Attribution</span>
            </div>
            <div style={{ fontSize: '11.5px', color: 'var(--text-muted)', marginTop: '2px' }}>
              Red bars push risk/anomaly score UP; blue bars push risk/anomaly score DOWN from baseline E[f(x)].
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            {!embedded && incidents.length > 0 && (
              <select
                value={selectedId || ''}
                onChange={(e) => {
                  setSelectedId(e.target.value);
                  if (onSelectIncident) onSelectIncident(e.target.value);
                }}
                aria-label="Select incident for local SHAP explanation"
                style={{
                  backgroundColor: 'var(--surface-subtle)',
                  color: 'var(--text-primary)',
                  border: '1px solid var(--border-strong)',
                  borderRadius: '6px',
                  padding: '5px 10px',
                  fontSize: '11.5px',
                  fontFamily: 'var(--font-mono)',
                }}
              >
                {incidents.map((inc) => (
                  <option key={inc.incident_id} value={inc.incident_id}>
                    {inc.incident_id.slice(0, 12)} · {(inc.severity || 'med').toUpperCase()} · {(inc.techniques || []).slice(0, 2).join(', ') || inc.domain}
                  </option>
                ))}
              </select>
            )}

            <div style={{ display: 'flex', gap: '4px', backgroundColor: 'var(--surface-subtle)', padding: '3px', borderRadius: '6px' }}>
              {[
                { id: 'primary', label: 'Primary Model' },
                { id: 'xgboost_flow', label: 'XGBoost Flow' },
                { id: 'isolation_forest_auth', label: 'IsoForest Auth' },
              ].map((m) => (
                <button
                  key={m.id}
                  onClick={() => setActiveLocalModel(m.id)}
                  style={{
                    padding: '4px 9px',
                    fontSize: '11px',
                    fontWeight: activeLocalModel === m.id ? 700 : 500,
                    backgroundColor: activeLocalModel === m.id ? '#0284c7' : 'transparent',
                    color: activeLocalModel === m.id ? '#ffffff' : 'var(--text-secondary)',
                    border: 'none',
                    borderRadius: '4px',
                    cursor: 'pointer',
                  }}
                >
                  {m.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {loadingLocal ? (
          <div style={{ padding: '24px', textAlign: 'center', color: 'var(--text-muted)', fontSize: '12px' }}>
            Computing local Shapley attributions via TreeExplainer...
          </div>
        ) : displayedLocal ? (
          <>
            {/* Narrative Summary */}
            <div
              style={{
                padding: '10px 14px',
                borderRadius: '8px',
                backgroundColor: 'var(--surface-subtle)',
                border: '1px solid var(--border-subtle)',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                flexWrap: 'wrap',
                gap: '10px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', flex: 1 }}>
                <Info size={14} color="#38bdf8" style={{ marginTop: '2px', flexShrink: 0 }} />
                <span style={{ fontSize: '12px', color: 'var(--text-primary)', lineHeight: 1.5 }}>
                  {displayedLocal.narrative}
                </span>
              </div>
              <div style={{ display: 'flex', gap: '10px', flexShrink: 0 }} className="font-mono">
                <div style={{ textAlign: 'right' }}>
                  <div style={{ fontSize: '10px', color: 'var(--text-muted)' }}>BASE E[f(x)]</div>
                  <div style={{ fontSize: '12.5px', fontWeight: 700, color: 'var(--text-secondary)' }}>
                    {displayedLocal.base_value.toFixed(4)}
                  </div>
                </div>
                <div style={{ textAlign: 'right' }}>
                  <div style={{ fontSize: '10px', color: 'var(--text-muted)' }}>Σ SHAP</div>
                  <div
                    style={{
                      fontSize: '12.5px',
                      fontWeight: 700,
                      color: displayedLocal.shap_sum >= 0 ? '#f43f5e' : '#38bdf8',
                    }}
                  >
                    {displayedLocal.shap_sum >= 0 ? '+' : ''}
                    {displayedLocal.shap_sum.toFixed(4)}
                  </div>
                </div>
                <div style={{ textAlign: 'right' }}>
                  <div style={{ fontSize: '10px', color: 'var(--text-muted)' }}>ML RISK</div>
                  <div style={{ fontSize: '12.5px', fontWeight: 800, color: displayedLocal.predicted_risk_score >= 0.5 ? '#f43f5e' : '#10b981' }}>
                    {(displayedLocal.predicted_risk_score * 100).toFixed(1)}%
                  </div>
                </div>
              </div>
            </div>

            {/* Diverging Horizontal Waterfall Bar Chart */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '7px' }}>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: '210px 85px 1fr 85px',
                  gap: '10px',
                  fontSize: '10.5px',
                  fontWeight: 700,
                  color: 'var(--text-muted)',
                  textTransform: 'uppercase',
                  paddingBottom: '4px',
                  borderBottom: '1px solid var(--border-subtle)',
                }}
              >
                <span>Feature</span>
                <span style={{ textAlign: 'right' }}>Value</span>
                <span style={{ textAlign: 'center' }}>← Decreases Risk | Increases Risk →</span>
                <span style={{ textAlign: 'right' }}>SHAP Δ</span>
              </div>

              {displayedLocal.contributions.map((c) => {
                const isRisk = c.shap_value >= 0;
                const halfWidthPct = Math.min(100, (Math.abs(c.shap_value) / maxAbsLocal) * 100);
                return (
                  <div
                    key={c.feature}
                    title={c.description}
                    style={{
                      display: 'grid',
                      gridTemplateColumns: '210px 85px 1fr 85px',
                      gap: '10px',
                      alignItems: 'center',
                      fontSize: '12px',
                      padding: '3px 0',
                    }}
                  >
                    <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{c.label}</span>
                    </div>
                    <div className="font-mono" style={{ textAlign: 'right', fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                      {c.value}
                    </div>
                    {/* Center-axis diverging bar */}
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 2px 1fr', alignItems: 'center', height: '14px' }}>
                      <div style={{ display: 'flex', justifyContent: 'flex-end', height: '100%' }}>
                        {!isRisk && (
                          <div
                            style={{
                              width: `${halfWidthPct}%`,
                              height: '100%',
                              background: 'linear-gradient(270deg, #38bdf8, #0284c7)',
                              borderRadius: '3px 0 0 3px',
                            }}
                          />
                        )}
                      </div>
                      <div style={{ width: '2px', height: '100%', backgroundColor: 'var(--border-strong)' }} />
                      <div style={{ display: 'flex', justifyContent: 'flex-start', height: '100%' }}>
                        {isRisk && (
                          <div
                            style={{
                              width: `${halfWidthPct}%`,
                              height: '100%',
                              background: 'linear-gradient(90deg, #f43f5e, #e11d48)',
                              borderRadius: '0 3px 3px 0',
                            }}
                          />
                        )}
                      </div>
                    </div>
                    <div
                      className="font-mono"
                      style={{
                        textAlign: 'right',
                        fontSize: '11.5px',
                        fontWeight: 700,
                        color: isRisk ? '#fb7185' : '#38bdf8',
                      }}
                    >
                      {isRisk ? '+' : ''}
                      {c.shap_value.toFixed(4)}
                    </div>
                  </div>
                );
              })}
            </div>
          </>
        ) : (
          <div style={{ padding: '20px', color: 'var(--text-muted)', fontSize: '12px' }}>
            Select an incident to inspect local SHAP feature attributions.
          </div>
        )}
      </div>

      {/* Global Feature Importance Side-by-Side (Both Models) */}
      <div>
        <div style={{ fontSize: '13px', fontWeight: 700, color: 'var(--text-primary)', marginBottom: '10px', display: 'flex', alignItems: 'center', gap: '8px' }}>
          <ShieldCheck size={15} color="#10b981" />
          <span>Global Feature Importance — Mean |SHAP| Across Evaluated Telemetry</span>
          {globalData?.shap_version && (
            <span className="font-mono" style={{ fontSize: '10.5px', color: 'var(--text-muted)' }}>
              (shap v{globalData.shap_version})
            </span>
          )}
        </div>
        {loadingGlobal && !globalData ? (
          <div style={{ padding: '24px', textAlign: 'center', color: 'var(--text-muted)', fontSize: '12px' }}>
            Loading global SHAP feature importance...
          </div>
        ) : (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(420px, 1fr))', gap: '16px' }}>
            {renderGlobalModelCard(globalData?.models?.xgboost_flow, '#00f0ff')}
            {renderGlobalModelCard(globalData?.models?.isolation_forest_auth, '#a855f7')}
          </div>
        )}
      </div>
    </div>
  );
}
