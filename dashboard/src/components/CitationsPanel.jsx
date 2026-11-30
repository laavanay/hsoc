import React, { useState, useEffect } from 'react';
import { BookOpen, ExternalLink, Copy, Check, Filter } from 'lucide-react';

/**
 * Deliverable 5: Datasets & Knowledge Source Citations Panel
 * Renders official citations with clickable URLs/DOIs and one-click APA / BibTeX copy.
 */
export default function CitationsPanel() {
  const [data, setData] = useState(null);
  const [filterCat, setFilterCat] = useState('All');
  const [copiedKey, setCopiedKey] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const load = async () => {
      try {
        const res = await fetch('/api/v1/evaluation/citations');
        if (res.ok) setData(await res.json());
      } catch (err) {
        console.error('Failed loading citations', err);
      } finally {
        setLoading(false);
      }
    };
    load();
  }, []);

  const handleCopy = (key, text) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  if (loading && !data) {
    return (
      <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-muted)', fontSize: '13px' }}>
        Loading Datasets &amp; Knowledge Source Citations...
      </div>
    );
  }

  const allCitations = data?.citations || [];
  const categories = ['All', ...Object.keys(data?.categories || {})];
  const filtered = filterCat === 'All' ? allCitations : allCitations.filter((c) => c.category === filterCat);

  const badgeColors = {
    Dataset: { bg: 'rgba(0, 240, 255, 0.15)', fg: '#00f0ff', border: 'rgba(0, 240, 255, 0.35)' },
    'Knowledge Source': { bg: 'rgba(168, 85, 247, 0.15)', fg: '#c084fc', border: 'rgba(168, 85, 247, 0.35)' },
    'Telemetry Standard': { bg: 'rgba(16, 185, 129, 0.15)', fg: '#34d399', border: 'rgba(16, 185, 129, 0.35)' },
    'Synthetic Dataset': { bg: 'rgba(245, 158, 11, 0.15)', fg: '#fbbf24', border: 'rgba(245, 158, 11, 0.35)' },
  };

  return (
    <div style={{ padding: '20px 24px', maxWidth: '1440px', margin: '0 auto', width: '100%', display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Header */}
      <div
        style={{
          backgroundColor: 'var(--surface-panel)',
          border: '1px solid var(--border-default)',
          borderLeft: '4px solid #38bdf8',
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
            <BookOpen size={16} color="#38bdf8" />
            <span style={{ fontSize: '15px', fontWeight: 800, color: 'var(--text-primary)' }}>
              Datasets, Standards &amp; Academic References ({allCitations.length} Sources)
            </span>
          </div>
          <p style={{ fontSize: '12px', color: 'var(--text-secondary)', marginTop: '4px' }}>
            Complete academic and official citations for all intrusion datasets, threat taxonomies, security standards, telemetry schemas, and clearly labeled synthetic evaluation scenarios.
          </p>
        </div>

        {/* Category Filter */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
          <Filter size={13} color="var(--text-muted)" />
          {categories.map((cat) => (
            <button
              key={cat}
              onClick={() => setFilterCat(cat)}
              style={{
                padding: '5px 10px',
                fontSize: '11.5px',
                fontWeight: filterCat === cat ? 700 : 500,
                backgroundColor: filterCat === cat ? '#0284c7' : 'var(--surface-subtle)',
                color: filterCat === cat ? '#ffffff' : 'var(--text-secondary)',
                border: '1px solid var(--border-default)',
                borderRadius: '6px',
                cursor: 'pointer',
              }}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      {/* Citations Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(460px, 1fr))', gap: '14px' }}>
        {filtered.map((item) => {
          const bc = badgeColors[item.category] || badgeColors.Dataset;
          return (
            <div
              key={item.id}
              style={{
                backgroundColor: 'var(--surface-panel)',
                border: '1px solid var(--border-default)',
                borderRadius: '10px',
                padding: '16px 18px',
                display: 'flex',
                flexDirection: 'column',
                gap: '10px',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '10px' }}>
                <div>
                  <span
                    style={{
                      fontSize: '10px',
                      fontWeight: 700,
                      padding: '2px 7px',
                      borderRadius: '4px',
                      backgroundColor: bc.bg,
                      color: bc.fg,
                      border: `1px solid ${bc.border}`,
                      textTransform: 'uppercase',
                    }}
                  >
                    {item.category}
                  </span>
                  <h3 style={{ fontSize: '14px', fontWeight: 700, color: 'var(--text-primary)', marginTop: '6px' }}>
                    {item.title}
                  </h3>
                  <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                    {item.authors} ({item.year}) · {item.organization}
                  </div>
                </div>

                {item.url && (
                  <a
                    href={item.url}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '4px',
                      fontSize: '11px',
                      color: '#38bdf8',
                      textDecoration: 'none',
                      padding: '4px 8px',
                      borderRadius: '5px',
                      backgroundColor: 'rgba(56, 189, 248, 0.12)',
                      border: '1px solid rgba(56, 189, 248, 0.3)',
                      flexShrink: 0,
                    }}
                  >
                    <span>Source</span>
                    <ExternalLink size={11} />
                  </a>
                )}
              </div>

              <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)', lineHeight: 1.5, backgroundColor: 'var(--surface-subtle)', padding: '9px 11px', borderRadius: '6px' }}>
                <strong style={{ color: 'var(--text-primary)' }}>Usage in H-SOC: </strong>
                {item.hsoc_usage}
              </div>

              <div style={{ fontSize: '11px', color: 'var(--text-muted)', lineHeight: 1.5, fontStyle: 'italic' }}>
                {item.apa}
              </div>

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingTop: '6px', borderTop: '1px solid var(--border-subtle)', gap: '8px', flexWrap: 'wrap' }}>
                <span className="font-mono" style={{ fontSize: '10.5px', color: 'var(--text-muted)' }}>
                  {item.doi ? `DOI: ${item.doi}` : item.venue}
                </span>

                <div style={{ display: 'flex', gap: '6px' }}>
                  <button
                    onClick={() => handleCopy(`${item.id}-apa`, item.apa)}
                    className="btn-secondary"
                    style={{ padding: '4px 9px', fontSize: '11px', display: 'inline-flex', alignItems: 'center', gap: '4px', cursor: 'pointer' }}
                  >
                    {copiedKey === `${item.id}-apa` ? <Check size={11} color="#10b981" /> : <Copy size={11} />}
                    <span>{copiedKey === `${item.id}-apa` ? 'Copied APA' : 'Copy APA'}</span>
                  </button>
                  <button
                    onClick={() => handleCopy(`${item.id}-bib`, item.bibtex)}
                    className="btn-secondary"
                    style={{ padding: '4px 9px', fontSize: '11px', display: 'inline-flex', alignItems: 'center', gap: '4px', cursor: 'pointer' }}
                  >
                    {copiedKey === `${item.id}-bib` ? <Check size={11} color="#10b981" /> : <Copy size={11} />}
                    <span>{copiedKey === `${item.id}-bib` ? 'Copied BibTeX' : 'Copy BibTeX'}</span>
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
