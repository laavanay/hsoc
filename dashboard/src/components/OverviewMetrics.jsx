import React from 'react';
import { ShieldAlert, AlertTriangle, AlertCircle, ShieldCheck, Server, Radio, Bot, Activity, Wifi, Laptop } from 'lucide-react';

export default function OverviewMetrics({ incidents = [], streamStatus = {}, telemetryHealth = {} }) {
  const total = incidents.length;
  const critical = incidents.filter((i) => i.severity === 'critical').length;
  const high = incidents.filter((i) => i.severity === 'high').length;
  const medium = incidents.filter((i) => i.severity === 'medium').length;
  const low = incidents.filter((i) => i.severity === 'low').length;

  // Extract unique hosts & IPs
  const allEntities = new Set();
  incidents.forEach((i) => {
    (i.entity_keys || []).forEach((e) => allEntities.add(e));
  });
  const assetCount = Math.max(allEntities.size, 1);

  const windows = telemetryHealth.windows || {};
  const network = telemetryHealth.network || {};
  const wazuh = telemetryHealth.wazuh || {};
  const aiProvider = telemetryHealth.ai_provider || telemetryHealth.components?.ai_copilot || {};

  const metrics = [
    {
      id: 'total',
      label: 'TOTAL INCIDENTS',
      value: total,
      sub: `${critical} Critical · ${high} High · ${medium} Med`,
      icon: <Activity size={18} color="#38bdf8" />,
      accentColor: '#38bdf8',
      bgGradient: 'linear-gradient(135deg, rgba(56, 189, 248, 0.12) 0%, rgba(15, 23, 42, 0.6) 100%)',
      borderColor: 'rgba(56, 189, 248, 0.3)',
    },
    {
      id: 'critical',
      label: 'CRITICAL THREATS',
      value: critical,
      sub: `${high} high · ${medium + low} medium/low`,
      icon: <ShieldAlert size={18} color="#f43f5e" />,
      accentColor: '#f43f5e',
      bgGradient: 'linear-gradient(135deg, rgba(244, 63, 94, 0.14) 0%, rgba(15, 23, 42, 0.6) 100%)',
      borderColor: 'rgba(244, 63, 94, 0.35)',
      isDanger: critical > 0,
    },
    {
      id: 'host_telemetry',
      label: 'WINDOWS HOST MONITOR',
      value: `${windows.events_collected ?? windows.total_collected ?? 0}`,
      sub: `${windows.status || 'Active'} · ${windows.cpu_percent !== undefined ? windows.cpu_percent.toFixed(1) + '% CPU' : 'Host Polling'}`,
      icon: <Laptop size={18} color="#00f0ff" />,
      accentColor: '#00f0ff',
      bgGradient: 'linear-gradient(135deg, rgba(0, 240, 255, 0.12) 0%, rgba(15, 23, 42, 0.6) 100%)',
      borderColor: 'rgba(0, 240, 255, 0.3)',
      isText: false,
    },
    {
      id: 'network_telemetry',
      label: 'NETWORK SNIFFER',
      value: `${network.packets_captured ?? network.total_packets_captured ?? 0} pkts`,
      sub: `${network.current_pps ? network.current_pps + ' pps' : (network.active_interface || 'Auto')} · ${network.current_bps ? (network.current_bps / 8).toFixed(0) + ' B/s' : 'Live Capture'}`,
      icon: <Wifi size={18} color="#10b981" />,
      accentColor: '#10b981',
      bgGradient: 'linear-gradient(135deg, rgba(16, 185, 129, 0.12) 0%, rgba(15, 23, 42, 0.6) 100%)',
      borderColor: 'rgba(16, 185, 129, 0.3)',
      isText: true,
    },
    {
      id: 'wazuh_integration',
      label: 'WAZUH SIEM INTEGRATION',
      value: `${wazuh.number_of_events_received ?? wazuh.total_webhook_events ?? 0} evts`,
      sub: `${wazuh.status || 'STANDBY'}`,
      icon: <Server size={18} color="#fbbf24" />,
      accentColor: '#fbbf24',
      bgGradient: 'linear-gradient(135deg, rgba(251, 191, 36, 0.12) 0%, rgba(15, 23, 42, 0.6) 100%)',
      borderColor: 'rgba(251, 191, 36, 0.3)',
      isText: true,
    },
    {
      id: 'ai_copilot',
      label: 'AI COPILOT RAG',
      value: aiProvider.status || 'READY',
      sub: `${aiProvider.provider?.toUpperCase() || 'HYBRID RAG'} · Markov Chain`,
      icon: <Bot size={18} color="#a855f7" />,
      accentColor: '#a855f7',
      bgGradient: 'linear-gradient(135deg, rgba(168, 85, 247, 0.12) 0%, rgba(15, 23, 42, 0.6) 100%)',
      borderColor: 'rgba(168, 85, 247, 0.3)',
      isText: true,
    },
  ];

  return (
    <div
      style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
        gap: '12px',
        padding: '12px 16px',
        backgroundColor: 'rgba(10, 15, 26, 0.7)',
        borderBottom: '1px solid var(--border-default)',
        flexShrink: 0,
      }}
    >
      {metrics.map((m) => (
        <div
          key={m.id}
          style={{
            background: m.bgGradient,
            border: `1px solid ${m.borderColor}`,
            borderRadius: '10px',
            padding: '10px 14px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '10px',
            boxShadow: '0 4px 12px rgba(0, 0, 0, 0.25)',
            transition: 'transform 0.15s ease, border-color 0.15s ease',
          }}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: '3px', minWidth: 0 }}>
            <span
              style={{
                fontSize: '10px',
                fontWeight: 600,
                letterSpacing: '0.6px',
                color: 'var(--text-muted)',
              }}
            >
              {m.label}
            </span>
            <div style={{ display: 'flex', alignItems: 'baseline', gap: '6px' }}>
              <span
                style={{
                  fontSize: m.isText ? '14px' : '20px',
                  fontWeight: 700,
                  fontFamily: 'var(--font-mono)',
                  color: m.accentColor,
                  letterSpacing: '-0.3px',
                }}
              >
                {m.value}
              </span>
              {m.isDanger && (
                <span
                  style={{
                    fontSize: '9px',
                    fontWeight: 700,
                    padding: '1px 5px',
                    borderRadius: '4px',
                    backgroundColor: 'rgba(244, 63, 94, 0.25)',
                    color: '#ff8899',
                    border: '1px solid rgba(244, 63, 94, 0.4)',
                  }}
                >
                  ACTIVE
                </span>
              )}
            </div>
            <span
              style={{
                fontSize: '11px',
                color: 'var(--text-secondary)',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
              title={m.sub}
            >
              {m.sub}
            </span>
          </div>
          <div
            style={{
              padding: '8px',
              borderRadius: '8px',
              backgroundColor: 'rgba(15, 23, 42, 0.5)',
              border: `1px solid ${m.borderColor}`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0,
            }}
          >
            {m.icon}
          </div>
        </div>
      ))}
    </div>
  );
}
