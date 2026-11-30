import React, { useState, useEffect } from 'react';
import { GitCompare, Award, Layers, Zap } from 'lucide-react';

/**
 * Deliverable 3: Comparative Study Panel
 *  - Grouped bar chart comparing Rule-Only, ML-Only (XGBoost / IsoForest / Ensemble), and H-SOC Hybrid
 *  - Architecture & Feature Comparison Matrix (Traditional SIEM vs Standalone ML IDS vs H-SOC)
 */
export default function ComparativeStudyPanel() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    const fetchComp = async () => {
      try {
        const res = await fetch('/api/v1/evaluation/comparative');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        setData(await res.json());
      } catch (err) {
        setError(`Failed to load comparative study: ${err.message}`);
      } finally {
        setLoading(false);
      }
    };
    fetchComp();
  }, []);

  if (loading && !data) {
    return (
      <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-muted)', fontSize: '13px' }}>
        Loading Comparative Study (Rule-Only vs. ML-Only vs. H-SOC Hybrid)...
      </div>
    );
  }
  if (error) {
    return <div style={{ padding: '24px', color: 'var(--state-danger-text)', fontSize: '13px' }}>{error}</div>;
  }

  const ablation = data?.detection_ablation || [];
  const archMatrix = data?.architecture_comparison || [];
  const findings = data?.key_findings || {};
  const bench = data?.benchmark_summary || {};

  const metricsMeta = [
    { key: 'precision', label: 'Precision', color: '#38bdf8' },
    { key: 'recall', label: 'Recall', color: '#a855f7' },
    { key: 'f1', label: 'F1-Score', color: '#10b981' },
    { key: 'fpr', label: 'FPR (lower better)', color: '#f43f5e' },
  ];

  return (
    <div style={{ padding: '20px 24px', maxWidth: '1440px', margin: '0 auto', width: '100%', display: 'flex', flexDirection: 'column', gap: '18px' }}>
      {/* Header */}
      <div
        style={{
          backgroundColor: 'var(--surface-panel)',
          border: '1px solid var(--border-default)',
          borderLeft: '4px solid #a855f7',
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
            <GitCompare size={16} color="#a855f7" />
            <span style={{ fontSize: '15px', fontWeight: 800, color: 'var(--text-primary)' }}>
              Comparative Study — Detection Ablation & Architecture Benchmark
            </span>
          </div>
          <p style={{ fontSize: '12px', color: 'var(--text-secondary)', marginTop: '4px' }}>
            Evaluated on {bench.total_windows_evaluated ?? 600} paired multi-modal telemetry windows ({bench.benign_windows ?? 400} benign including {bench.noisy_admin_confounders ?? 24} noisy admin bursts + {bench.attack_windows ?? 200} network &amp; auth attacks).
          </p>
        </div>

        <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
          <div style={{ padding: '6px 12px', borderRadius: '8px', backgroundColor: 'rgba(16, 185, 129, 0.14)', border: '1px solid rgba(16, 185, 129, 0.35)' }}>
            <div style={{ fontSize: '10px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>F1 Gain vs Rules</div>
            <div className="font-mono" style={{ fontSize: '14px', fontWeight: 800, color: '#10b981' }}>
              +{((findings.f1_gain_over_rules ?? 0) * 100).toFixed(2)}%
            </div>
          </div>
          <div style={{ padding: '6px 12px', borderRadius: '8px', backgroundColor: 'rgba(0, 240, 255, 0.14)', border: '1px solid rgba(0, 240, 255, 0.35)' }}>
            <div style={{ fontSize: '10px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>F1 Gain vs ML-Only</div>
            <div className="font-mono" style={{ fontSize: '14px', fontWeight: 800, color: '#00f0ff' }}>
              +{((findings.f1_gain_over_ml_ensemble ?? 0) * 100).toFixed(2)}%
            </div>
          </div>
          <div style={{ padding: '6px 12px', borderRadius: '8px', backgroundColor: 'rgba(244, 63, 94, 0.14)', border: '1px solid rgba(244, 63, 94, 0.35)' }}>
            <div style={{ fontSize: '10px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>FPR Reduction vs Rules</div>
            <div className="font-mono" style={{ fontSize: '14px', fontWeight: 800, color: '#fb7185' }}>
              -{Number(findings.fpr_reduction_vs_rules_pct ?? 0).toFixed(2)}%
            </div>
          </div>
        </div>
      </div>

      {/* Grouped Bar Chart: Detection Ablation */}
      <div style={{ backgroundColor: 'var(--surface-panel)', border: '1px solid var(--border-default)', borderRadius: '10px', padding: '18px 20px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px', flexWrap: 'wrap', gap: '10px' }}>
          <div style={{ fontSize: '13.5px', fontWeight: 700, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Award size={15} color="#10b981" />
            <span>Grouped Detection Metrics: Rule-Only vs. ML-Only vs. H-SOC Hybrid</span>
          </div>
          <div style={{ display: 'flex', gap: '14px', flexWrap: 'wrap', fontSize: '11.5px' }}>
            {metricsMeta.map((m) => (
              <span key={m.key} style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', color: 'var(--text-secondary)' }}>
                <span style={{ width: '10px', height: '10px', borderRadius: '2px', backgroundColor: m.color }} />
                {m.label}
              </span>
            ))}
          </div>
        </div>

        {/* Grouped Bars */}
        <div style={{ display: 'grid', gridTemplateColumns: `repeat(${Math.max(ablation.length, 1)}, 1fr)`, gap: '14px', alignItems: 'end', paddingTop: '14px' }}>
          {ablation.map((row) => {
            const isProposed = row.id === 'hsoc_hybrid';
            return (
              <div
                key={row.id}
                style={{
                  backgroundColor: isProposed ? 'rgba(16, 185, 129, 0.08)' : 'var(--surface-subtle)',
                  border: isProposed ? '1px solid rgba(16, 185, 129, 0.45)' : '1px solid var(--border-subtle)',
                  borderRadius: '8px',
                  padding: '12px 10px 10px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '10px',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'flex-end', justifyContent: 'space-between', height: '160px', gap: '5px', padding: '0 4px', borderBottom: '1px solid var(--border-default)' }}>
                  {metricsMeta.map((m) => {
                    const val = Number(row[m.key] ?? 0);
                    const pct = Math.max(4, val * 100);
                    return (
                      <div key={m.key} title={`${row.name} — ${m.label}: ${(val * 100).toFixed(2)}%`} style={{ flex: 1, height: '100%', display: 'flex', flexDirection: 'column', justifyContent: 'flex-end', alignItems: 'center', gap: '4px' }}>
                        <span className="font-mono" style={{ fontSize: '9.5px', color: m.color, fontWeight: 700 }}>
                          {(val * 100).toFixed(0)}%
                        </span>
                        <div
                          style={{
                            width: '100%',
                            height: `${pct}%`,
                            backgroundColor: m.color,
                            borderRadius: '4px 4px 0 0',
                            opacity: isProposed ? 1 : 0.82,
                          }}
                        />
                      </div>
                    );
                  })}
                </div>
                <div style={{ textAlign: 'center' }}>
                  <div style={{ fontSize: '11.5px', fontWeight: 700, color: isProposed ? '#34d399' : 'var(--text-primary)' }}>
                    {row.name}
                  </div>
                  <div className="font-mono" style={{ fontSize: '10px', color: 'var(--text-muted)', marginTop: '2px' }}>
                    Latency: {row.latency_ms} ms/win
                  </div>
                </div>
              </div>
            );
          })}
        </div>

        {/* Numeric Summary Table */}
        <div style={{ overflowX: 'auto', marginTop: '16px' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
            <thead>
              <tr style={{ backgroundColor: 'var(--surface-subtle)', color: 'var(--text-muted)', textAlign: 'left', fontSize: '11px', textTransform: 'uppercase' }}>
                <th style={{ padding: '9px 12px' }}>Detector</th>
                <th style={{ padding: '9px 12px' }}>Precision</th>
                <th style={{ padding: '9px 12px' }}>Recall</th>
                <th style={{ padding: '9px 12px' }}>F1-Score</th>
                <th style={{ padding: '9px 12px' }}>FPR</th>
                <th style={{ padding: '9px 12px' }}>Accuracy</th>
                <th style={{ padding: '9px 12px' }}>Latency</th>
                <th style={{ padding: '9px 12px' }}>Key Characteristic</th>
              </tr>
            </thead>
            <tbody>
              {ablation.map((row) => {
                const isProposed = row.id === 'hsoc_hybrid';
                return (
                  <tr
                    key={row.id}
                    style={{
                      borderTop: '1px solid var(--border-subtle)',
                      backgroundColor: isProposed ? 'rgba(16, 185, 129, 0.08)' : 'transparent',
                    }}
                  >
                    <td style={{ padding: '10px 12px', fontWeight: 700, color: isProposed ? '#34d399' : 'var(--text-primary)' }}>
                      {row.name}
                    </td>
                    <td className="font-mono" style={{ padding: '10px 12px' }}>{(row.precision * 100).toFixed(2)}%</td>
                    <td className="font-mono" style={{ padding: '10px 12px' }}>{(row.recall * 100).toFixed(2)}%</td>
                    <td className="font-mono" style={{ padding: '10px 12px', fontWeight: 800, color: isProposed ? '#10b981' : 'var(--text-primary)' }}>
                      {(row.f1 * 100).toFixed(2)}%
                    </td>
                    <td className="font-mono" style={{ padding: '10px 12px', color: row.fpr <= 0.04 ? '#34d399' : '#fb7185' }}>
                      {(row.fpr * 100).toFixed(2)}%
                    </td>
                    <td className="font-mono" style={{ padding: '10px 12px' }}>{(row.accuracy * 100).toFixed(2)}%</td>
                    <td className="font-mono" style={{ padding: '10px 12px', color: 'var(--text-secondary)' }}>{row.latency_ms} ms</td>
                    <td style={{ padding: '10px 12px', color: 'var(--text-secondary)' }}>{row.notes}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Architecture & Capability Comparison Matrix */}
      <div style={{ backgroundColor: 'var(--surface-panel)', border: '1px solid var(--border-default)', borderRadius: '10px', overflow: 'hidden' }}>
        <div style={{ padding: '14px 18px', borderBottom: '1px solid var(--border-default)', fontSize: '13.5px', fontWeight: 700, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '8px' }}>
          <Layers size={15} color="#00f0ff" />
          <span>System Architecture Comparison: Traditional SIEM vs. Standalone ML IDS vs. H-SOC</span>
        </div>
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
            <thead>
              <tr style={{ backgroundColor: 'var(--surface-subtle)', color: 'var(--text-muted)', textAlign: 'left', fontSize: '11px', textTransform: 'uppercase' }}>
                <th style={{ padding: '10px 14px', width: '180px' }}>Capability</th>
                <th style={{ padding: '10px 14px' }}>Traditional SIEM</th>
                <th style={{ padding: '10px 14px' }}>Standalone ML IDS</th>
                <th style={{ padding: '10px 14px', color: '#00f0ff' }}>H-SOC Hybrid Platform</th>
                <th style={{ padding: '10px 14px' }}>Measured Advantage</th>
              </tr>
            </thead>
            <tbody>
              {archMatrix.map((row) => (
                <tr key={row.capability} style={{ borderTop: '1px solid var(--border-subtle)', verticalAlign: 'top' }}>
                  <td style={{ padding: '11px 14px', fontWeight: 700, color: 'var(--text-primary)' }}>{row.capability}</td>
                  <td style={{ padding: '11px 14px', color: 'var(--text-muted)' }}>{row.traditional_siem}</td>
                  <td style={{ padding: '11px 14px', color: 'var(--text-muted)' }}>{row.standalone_ml_ids}</td>
                  <td style={{ padding: '11px 14px', color: 'var(--text-primary)', fontWeight: 600, backgroundColor: 'rgba(0, 240, 255, 0.05)' }}>
                    {row.hsoc}
                  </td>
                  <td style={{ padding: '11px 14px', color: '#34d399', fontWeight: 600 }}>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}>
                      <Zap size={12} />
                      {row.hsoc_advantage}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
