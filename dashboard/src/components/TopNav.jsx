import React, { useState } from 'react';
import {
  ShieldAlert,
  Bot,
  Sun,
  Moon,
  Keyboard,
  Play,
  Pause,
  Zap,
  Laptop,
  Server,
  Radio,
  Wifi,
  RefreshCw,
  Activity,
  X,
  CheckCircle,
  AlertCircle,
  Clock,
  Cpu,
} from 'lucide-react';

export default function TopNav({
  streamStatus = {},
  onToggleStream,
  onSetSpeed,
  onInjectAttack,
  telemetryHealth = {},
  collectingWindows,
  onCollectWindows,
  density,
  onToggleDensity,
  theme,
  onToggleTheme,
  onOpenShortcuts,
  isCopilotOpen,
  onToggleCopilot,
  wsStatus = 'ws_live',
}) {
  const [showDiagnostics, setShowDiagnostics] = useState(false);

  // Extract collector health data
  const wazuh = telemetryHealth.wazuh || {};
  const windows = telemetryHealth.windows || {};
  const network = telemetryHealth.network || {};
  const eventBus = telemetryHealth.event_bus || {};
  const aiProvider = telemetryHealth.ai_provider || {};

  // Wazuh status interpretation: do not display fake LIVE
  const isWazuhActive = Boolean(wazuh.connected || (wazuh.total_webhook_events && wazuh.total_webhook_events > 0));
  const wazuhBadgeText = isWazuhActive
    ? `WAZUH: ACTIVE (${wazuh.total_webhook_events || 0})`
    : `WAZUH: STANDBY (0 webhooks)`;
  const wazuhBadgeColor = isWazuhActive ? '#10b981' : '#f59e0b';

  // Network status interpretation
  const isNetCapturing = network.status === 'CAPTURING' || network.capturing;
  const netBadgeColor = isNetCapturing ? '#10b981' : '#94a3b8';

  // Windows status interpretation
  const isWinRunning = windows.status === 'RUNNING' || windows.collector_enabled;
  const winBadgeColor = isWinRunning ? '#00f0ff' : '#94a3b8';

  return (
    <>
      <header
        role="banner"
        style={{
          height: '52px',
          backgroundColor: '#0a0f1d',
          borderBottom: '1px solid rgba(56, 189, 248, 0.15)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '0 18px',
          flexShrink: 0,
          boxShadow: '0 2px 10px rgba(0, 0, 0, 0.35)',
          zIndex: 40,
        }}
      >
        {/* ── Left: H-SOC Logo & Real-Time Connection Indicator ── */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              width: '32px',
              height: '32px',
              background: 'linear-gradient(135deg, rgba(0, 240, 255, 0.2) 0%, rgba(139, 92, 246, 0.25) 100%)',
              border: '1px solid rgba(0, 240, 255, 0.4)',
              borderRadius: '8px',
              boxShadow: '0 0 12px rgba(0, 240, 255, 0.25)',
            }}
          >
            <ShieldAlert size={18} style={{ color: '#00f0ff' }} />
          </div>
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span
                style={{
                  fontWeight: 800,
                  fontSize: '15px',
                  letterSpacing: '1px',
                  background: 'linear-gradient(90deg, #ffffff 0%, #00f0ff 100%)',
                  WebkitBackgroundClip: 'text',
                  WebkitTextFillColor: 'transparent',
                }}
              >
                H-SOC
              </span>

              {/* Genuine Connection Status Badge */}
              {wsStatus === 'ws_live' ? (
                <span
                  style={{
                    fontSize: '9.5px',
                    fontWeight: 700,
                    padding: '2px 7px',
                    borderRadius: '4px',
                    background: 'rgba(16, 185, 129, 0.15)',
                    color: '#10b981',
                    border: '1px solid rgba(16, 185, 129, 0.35)',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                  }}
                  title="WebSocket live stream active"
                >
                  <span
                    style={{
                      width: '6px',
                      height: '6px',
                      borderRadius: '50%',
                      backgroundColor: '#10b981',
                      boxShadow: '0 0 6px #10b981',
                    }}
                  />
                  WS LIVE
                </span>
              ) : wsStatus === 'sse_live' ? (
                <span
                  style={{
                    fontSize: '9.5px',
                    fontWeight: 700,
                    padding: '2px 7px',
                    borderRadius: '4px',
                    background: 'rgba(56, 189, 248, 0.15)',
                    color: '#38bdf8',
                    border: '1px solid rgba(56, 189, 248, 0.35)',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                  }}
                  title="Server-Sent Events fallback active"
                >
                  <span
                    style={{
                      width: '6px',
                      height: '6px',
                      borderRadius: '50%',
                      backgroundColor: '#38bdf8',
                    }}
                  />
                  SSE LIVE
                </span>
              ) : wsStatus === 'disconnected' ? (
                <span
                  style={{
                    fontSize: '9.5px',
                    fontWeight: 700,
                    padding: '2px 7px',
                    borderRadius: '4px',
                    background: 'rgba(239, 68, 68, 0.2)',
                    color: '#ef4444',
                    border: '1px solid rgba(239, 68, 68, 0.4)',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                  }}
                  title="WebSocket live stream disconnected"
                >
                  <AlertCircle size={10} />
                  OFFLINE
                </span>
              ) : (
                <span
                  style={{
                    fontSize: '9.5px',
                    fontWeight: 700,
                    padding: '2px 7px',
                    borderRadius: '4px',
                    background: 'rgba(245, 158, 11, 0.15)',
                    color: '#f59e0b',
                    border: '1px solid rgba(245, 158, 11, 0.35)',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                  }}
                  title="Connecting / Reconnecting to telemetry stream"
                >
                  <RefreshCw size={10} className="spin" />
                  RECONNECTING
                </span>
              )}
            </div>
            <span style={{ fontSize: '11px', color: '#64748b', letterSpacing: '0.2px' }}>
              Hybrid Security Operations Center
            </span>
          </div>
        </div>

        {/* ── Center: Stream Controls & Scenario Engine ── */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            padding: '4px 12px',
            backgroundColor: 'rgba(15, 23, 42, 0.8)',
            borderRadius: '8px',
            border: '1px solid rgba(56, 189, 248, 0.2)',
            boxShadow: 'inset 0 1px 3px rgba(0, 0, 0, 0.3)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '11.5px' }}>
            <span
              style={{
                width: '8px',
                height: '8px',
                borderRadius: '50%',
                backgroundColor: streamStatus.running ? '#10b981' : '#f59e0b',
                boxShadow: streamStatus.running ? '0 0 8px #10b981' : 'none',
              }}
            />
            <span style={{ fontWeight: 600, color: '#f1f5f9' }}>
              {streamStatus.running ? 'Feed' : 'Paused'}:
            </span>
            <span style={{ color: '#38bdf8', fontFamily: 'var(--font-mono)' }}>
              {streamStatus.current_scenario_name || 'Active Pipeline'}
            </span>
          </div>

          <button
            onClick={onToggleStream}
            title={streamStatus.running ? 'Pause stream feed' : 'Resume stream feed'}
            className="btn-secondary"
            style={{
              padding: '3px 8px',
              fontSize: '11px',
              backgroundColor: streamStatus.running ? 'rgba(244, 63, 94, 0.15)' : 'rgba(16, 185, 129, 0.15)',
              borderColor: streamStatus.running ? 'rgba(244, 63, 94, 0.4)' : 'rgba(16, 185, 129, 0.4)',
              color: streamStatus.running ? '#ff8899' : '#34d399',
            }}
          >
            {streamStatus.running ? <Pause size={11} /> : <Play size={11} />}
            <span>{streamStatus.running ? 'Pause' : 'Play'}</span>
          </button>

          <div style={{ display: 'flex', gap: '2px', backgroundColor: 'rgba(30, 41, 59, 0.6)', padding: '2px', borderRadius: '4px' }}>
            {[1, 5, 10].map((s) => (
              <button
                key={s}
                onClick={() => onSetSpeed(s)}
                style={{
                  padding: '2px 7px',
                  fontSize: '10.5px',
                  fontWeight: streamStatus.speed === s ? 700 : 400,
                  backgroundColor: streamStatus.speed === s ? '#0284c7' : 'transparent',
                  color: streamStatus.speed === s ? '#ffffff' : '#94a3b8',
                  border: 'none',
                  borderRadius: '3px',
                  cursor: 'pointer',
                }}
              >
                {s}x
              </button>
            ))}
          </div>

          <button
            onClick={onInjectAttack}
            title="Inject an immediate attack scenario step"
            className="btn-secondary"
            style={{
              padding: '3px 9px',
              fontSize: '11px',
              backgroundColor: 'rgba(249, 115, 22, 0.15)',
              borderColor: 'rgba(249, 115, 22, 0.4)',
              color: '#fb923c',
              display: 'flex',
              alignItems: 'center',
              gap: '4px',
            }}
          >
            <Zap size={11} />
            <span>Inject Step</span>
          </button>
        </div>

        {/* ── Right: Real Telemetry Indicators & Health Modal ── */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          {/* Windows Collector Status Indicator */}
          <div
            onClick={() => setShowDiagnostics(true)}
            title={`Windows Host Collector: ${windows.status || 'Active'}\nEvents Collected: ${windows.events_collected ?? 0}\nClick for full diagnostics`}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '5px',
              fontSize: '11px',
              color: winBadgeColor,
              padding: '3px 8px',
              backgroundColor: 'rgba(30, 41, 59, 0.5)',
              borderRadius: '6px',
              border: `1px solid ${winBadgeColor}40`,
              cursor: 'pointer',
            }}
          >
            <Laptop size={12} color={winBadgeColor} />
            <span style={{ fontWeight: 600 }}>HOST:</span>
            <span style={{ fontFamily: 'var(--font-mono)' }}>{windows.events_collected ?? 0} evts</span>
          </div>

          {/* Network Collector Status Indicator */}
          <div
            onClick={() => setShowDiagnostics(true)}
            title={`Network Sniffer: ${network.status || 'Active'}\nInterface: ${network.active_interface || 'Auto'}\nPackets: ${network.packets_captured ?? 0}\nScan Alerts: ${network.total_scan_alerts ?? 0}\nClick for diagnostics`}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '5px',
              fontSize: '11px',
              color: netBadgeColor,
              padding: '3px 8px',
              backgroundColor: 'rgba(30, 41, 59, 0.5)',
              borderRadius: '6px',
              border: `1px solid ${netBadgeColor}40`,
              cursor: 'pointer',
            }}
          >
            <Wifi size={12} color={netBadgeColor} />
            <span style={{ fontWeight: 600 }}>NET:</span>
            <span style={{ fontFamily: 'var(--font-mono)' }}>{network.packets_captured ?? 0} pkts</span>
          </div>

          {/* Wazuh Indicator (Genuine status: no fake CONNECTED) */}
          <div
            onClick={() => setShowDiagnostics(true)}
            title={`Wazuh: ${wazuh.status || 'STANDBY'}\nWebhooks: ${wazuh.total_webhook_events ?? 0}\nLast Event: ${wazuh.last_event_received || 'None'}\nClick for diagnostics`}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '5px',
              fontSize: '11px',
              color: wazuhBadgeColor,
              padding: '3px 8px',
              backgroundColor: 'rgba(30, 41, 59, 0.5)',
              borderRadius: '6px',
              border: `1px solid ${wazuhBadgeColor}40`,
              cursor: 'pointer',
            }}
          >
            <Server size={12} color={wazuhBadgeColor} />
            <span style={{ fontWeight: 600 }}>WAZUH:</span>
            <span>{isWazuhActive ? `${wazuh.total_webhook_events} EVTS` : 'STANDBY'}</span>
          </div>

          {/* Scan Host Button */}
          <button
            onClick={onCollectWindows}
            disabled={collectingWindows}
            title="Scan host for process list & active network connections immediately"
            className="btn-secondary"
            style={{
              padding: '4px 8px',
              fontSize: '11px',
              backgroundColor: 'rgba(56, 189, 248, 0.12)',
              borderColor: 'rgba(56, 189, 248, 0.3)',
              color: '#38bdf8',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '4px',
            }}
          >
            <RefreshCw size={11} className={collectingWindows ? 'spin' : ''} />
            <span>{collectingWindows ? 'Scanning...' : 'Scan Host'}</span>
          </button>

          <span style={{ color: 'rgba(51, 65, 85, 0.8)' }}>|</span>

          {/* Theme Toggle */}
          <button
            onClick={onToggleTheme}
            title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode (Shortcut: t)`}
            className="btn-secondary"
            style={{ padding: '4px 8px', fontSize: '11.5px', color: '#94a3b8' }}
          >
            {theme === 'dark' ? <Sun size={13} color="#f59e0b" /> : <Moon size={13} />}
          </button>

          {/* Keyboard Shortcuts */}
          <button
            onClick={onOpenShortcuts}
            title="Keyboard shortcuts (Shortcut: ?)"
            className="btn-secondary"
            style={{ padding: '4px 8px', fontSize: '11.5px', color: '#94a3b8' }}
          >
            <Keyboard size={13} />
          </button>

          {/* Assistant Sidebar Toggle */}
          <button
            onClick={onToggleCopilot}
            title="Toggle Copilot drawer (Shortcut: c)"
            className="btn-secondary"
            style={{
              padding: '4px 10px',
              fontSize: '11.5px',
              backgroundColor: isCopilotOpen ? 'rgba(168, 85, 247, 0.2)' : 'transparent',
              borderColor: isCopilotOpen ? 'rgba(168, 85, 247, 0.5)' : 'var(--border-default)',
              color: isCopilotOpen ? '#c084fc' : '#94a3b8',
              display: 'flex',
              alignItems: 'center',
              gap: '5px',
              boxShadow: isCopilotOpen ? '0 0 10px rgba(168, 85, 247, 0.25)' : 'none',
            }}
          >
            <Bot size={13} />
            <span>{isCopilotOpen ? 'AI Assistant' : 'Open AI'}</span>
          </button>
        </div>
      </header>

      {/* ── Telemetry Health Diagnostics Modal ── */}
      {showDiagnostics && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            backgroundColor: 'rgba(0, 0, 0, 0.75)',
            backdropFilter: 'blur(4px)',
            zIndex: 100,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}
          onClick={() => setShowDiagnostics(false)}
        >
          <div
            style={{
              backgroundColor: '#0f172a',
              border: '1px solid rgba(56, 189, 248, 0.3)',
              borderRadius: '12px',
              width: '90%',
              maxWidth: '680px',
              maxHeight: '85vh',
              overflowY: 'auto',
              padding: '20px',
              boxShadow: '0 20px 40px rgba(0,0,0,0.6)',
              color: '#f8fafc',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px', borderBottom: '1px solid rgba(51, 65, 85, 0.6)', paddingBottom: '10px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Activity size={20} color="#00f0ff" />
                <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 700 }}>Telemetry Collectors & Ingestion Diagnostics</h3>
              </div>
              <button
                onClick={() => setShowDiagnostics(false)}
                style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}
              >
                <X size={18} />
              </button>
            </div>

            {/* Diagnostics Cards */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              {/* Windows Host Monitor */}
              <div style={{ backgroundColor: 'rgba(15, 23, 42, 0.6)', padding: '14px', borderRadius: '8px', border: '1px solid rgba(56, 189, 248, 0.2)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, color: '#38bdf8' }}>
                    <Laptop size={16} />
                    <span>Windows Host Collector</span>
                  </div>
                  <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', backgroundColor: winBadgeColor + '20', color: winBadgeColor }}>
                    {windows.status || 'RUNNING'}
                  </span>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '6px', fontSize: '12px', color: '#cbd5e1' }}>
                  <div>Events Collected: <strong style={{ color: '#00f0ff', fontFamily: 'var(--font-mono)' }}>{windows.events_collected ?? 0}</strong></div>
                  <div>Polling Interval: <strong>{windows.polling_interval_sec || 3.0}s</strong></div>
                  <div>Processes Tracked: <strong>{windows.tracked_processes_count ?? 'Active'}</strong></div>
                  <div>Suspicious Activity Rules: <strong style={{ color: '#10b981' }}>Enabled</strong></div>
                  <div style={{ gridColumn: 'span 2', fontSize: '11px', color: '#64748b' }}>
                    Last Run: {windows.last_collection_time || 'Continuous polling'}
                  </div>
                </div>
              </div>

              {/* Real-Time Network Sniffer */}
              <div style={{ backgroundColor: 'rgba(15, 23, 42, 0.6)', padding: '14px', borderRadius: '8px', border: '1px solid rgba(16, 185, 129, 0.2)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, color: '#34d399' }}>
                    <Wifi size={16} />
                    <span>Network Telemetry Sniffer</span>
                  </div>
                  <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', backgroundColor: netBadgeColor + '20', color: netBadgeColor }}>
                    {network.status || 'CAPTURING'}
                  </span>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '6px', fontSize: '12px', color: '#cbd5e1' }}>
                  <div>Active Interface: <strong style={{ color: '#38bdf8' }}>{network.active_interface || 'Auto-selected'}</strong></div>
                  <div>Packets Captured: <strong style={{ color: '#00f0ff', fontFamily: 'var(--font-mono)' }}>{network.packets_captured ?? 0}</strong></div>
                  <div>Bytes Captured: <strong style={{ fontFamily: 'var(--font-mono)' }}>{network.bytes_captured ? (network.bytes_captured / 1024).toFixed(1) + ' KB' : '0 KB'}</strong></div>
                  <div>Port Scan Detections: <strong style={{ color: network.total_scan_alerts > 0 ? '#f43f5e' : '#10b981' }}>{network.total_scan_alerts ?? 0}</strong></div>
                  <div>Suspicious Port Alerts: <strong style={{ color: network.total_suspicious_alerts > 0 ? '#f97316' : '#10b981' }}>{network.total_suspicious_alerts ?? 0}</strong></div>
                  <div style={{ gridColumn: 'span 2', fontSize: '11px', color: '#64748b' }}>
                    Traffic Rates: {network.current_pps ?? 0} pps · {network.current_bps ? (network.current_bps / 8).toFixed(0) + ' B/s' : '0 B/s'}
                  </div>
                </div>
              </div>

              {/* Wazuh Webhook & API Integration */}
              <div style={{ backgroundColor: 'rgba(15, 23, 42, 0.6)', padding: '14px', borderRadius: '8px', border: '1px solid rgba(245, 158, 11, 0.2)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, color: '#fbbf24' }}>
                    <Server size={16} />
                    <span>Wazuh Security Integration</span>
                  </div>
                  <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', backgroundColor: wazuhBadgeColor + '20', color: wazuhBadgeColor }}>
                    {wazuh.status || 'STANDBY (No Webhook Events Received)'}
                  </span>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '6px', fontSize: '12px', color: '#cbd5e1' }}>
                  <div>Webhook URL: <code style={{ fontSize: '11px', color: '#38bdf8' }}>/api/v1/telemetry/wazuh/webhook</code></div>
                  <div>Webhook Events Received: <strong style={{ color: '#00f0ff', fontFamily: 'var(--font-mono)' }}>{wazuh.total_webhook_events ?? 0}</strong></div>
                  <div>Last Event Received: <strong>{wazuh.last_event_received || 'None yet'}</strong></div>
                  <div>Last Successful Connection: <strong>{wazuh.last_successful_connection || 'Awaiting webhook'}</strong></div>
                  <div style={{ gridColumn: 'span 2', fontSize: '11.5px', color: '#94a3b8', marginTop: '4px' }}>
                    {wazuh.message || 'Webhook endpoint ready. Post alerts with headers to feed the detection pipeline.'}
                  </div>
                </div>
              </div>

              {/* Real-time Streaming Bus */}
              <div style={{ backgroundColor: 'rgba(15, 23, 42, 0.6)', padding: '12px 14px', borderRadius: '8px', border: '1px solid rgba(168, 85, 247, 0.2)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, color: '#c084fc' }}>
                    <Radio size={16} />
                    <span>Real-Time Async Event Bus</span>
                  </div>
                  <span style={{ fontSize: '11px', fontWeight: 700, color: '#a855f7' }}>
                    {eventBus.type || 'AsyncioEventBus'}
                  </span>
                </div>
                <div style={{ fontSize: '12px', color: '#cbd5e1' }}>
                  Subscribers: {eventBus.total_subscribers ?? 1} · Topics: <code>{Object.keys(eventBus.topics || {}).join(', ') || 'telemetry, alerts, incidents'}</code>
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '16px' }}>
              <button
                className="btn-primary"
                onClick={() => setShowDiagnostics(false)}
                style={{ padding: '6px 16px', fontSize: '12px' }}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
