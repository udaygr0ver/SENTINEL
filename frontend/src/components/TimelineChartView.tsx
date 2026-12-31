import React, { useMemo, useState } from 'react';
import type { ForensicArtifact } from '../types';

export const TimelineChartView: React.FC<{ artifacts: ForensicArtifact[] }> = ({ artifacts }) => {
  const [hovered, setHovered] = useState<ForensicArtifact | null>(null);

  const parsed = useMemo(() => {
    const items = artifacts
      .map((a) => {
        const ms = Date.parse(a.timestamp);
        return Number.isNaN(ms) ? null : { artifact: a, ms };
      })
      .filter((x): x is { artifact: ForensicArtifact; ms: number } => x !== null)
      .sort((a, b) => a.ms - b.ms);

    const sources = Array.from(new Set(items.map((x) => x.artifact.source_type)));
    const minMs = items.length ? items[0].ms : 0;
    const maxMs = items.length ? items[items.length - 1].ms : 1;
    const spanMs = Math.max(maxMs - minMs, 1000);
    return { items, sources, minMs, maxMs, spanMs };
  }, [artifacts]);

  if (parsed.items.length === 0) {
    return (
      <div className="panel-card" style={{ color: 'var(--text-secondary)' }}>
        No valid ISO-8601 timestamped events available for swimlane timeline rendering.
      </div>
    );
  }

  const width = 940;
  const leftPad = 175;
  const rightPad = 36;
  const topPad = 28;
  const rowH = 34;
  const height = Math.max(240, parsed.sources.length * rowH + topPad + 44);
  const plotW = width - leftPad - rightPad;

  const formatUtcShort = (ms: number) => {
    const d = new Date(ms);
    return d.toISOString().slice(11, 19) + 'Z';
  };

  return (
    <div className="panel-card" style={{ padding: '14px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '10px', flexWrap: 'wrap', gap: '8px' }}>
        <div style={{ fontSize: '0.84rem', fontWeight: 700, color: '#e2e8f0' }}>
          Chronological Multi-Domain Swimlane ({parsed.items.length} timestamped events)
        </div>
        <div style={{ display: 'flex', gap: '14px', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
          <span><strong style={{ color: '#f43f5e' }}>◆</strong> IOC / Detection Hit</span>
          <span><strong style={{ color: '#06b6d4' }}>●</strong> Telemetry Event</span>
        </div>
      </div>

      <div style={{ overflowX: 'auto', borderRadius: '9px', background: '#070b14', border: '1px solid var(--border-subtle)' }}>
        <svg width="100%" viewBox={`0 0 ${width} ${height}`} style={{ minWidth: '680px', display: 'block' }}>
          {parsed.sources.map((src, idx) => {
            const y = topPad + idx * rowH + rowH / 2;
            return (
              <g key={src}>
                <line x1={leftPad} y1={y} x2={width - rightPad} y2={y} stroke="rgba(148,163,184,0.14)" strokeDasharray="3 3" />
                <text x={leftPad - 10} y={y + 3.5} textAnchor="end" fill="#94a3b8" fontSize="10.5" fontFamily="monospace">
                  {src.length > 22 ? `${src.slice(0, 21)}…` : src}
                </text>
              </g>
            );
          })}

          {/* Time axis ticks */}
          {[0, 0.25, 0.5, 0.75, 1].map((t) => {
            const x = leftPad + t * plotW;
            const ms = parsed.minMs + t * parsed.spanMs;
            return (
              <g key={t}>
                <line x1={x} y1={topPad - 6} x2={x} y2={height - 26} stroke="rgba(148,163,184,0.08)" />
                <text x={x} y={height - 10} textAnchor="middle" fill="#64748b" fontSize="9.5" fontFamily="monospace">
                  {formatUtcShort(ms)}
                </text>
              </g>
            );
          })}

          {parsed.items.map(({ artifact, ms }, idx) => {
            const lane = parsed.sources.indexOf(artifact.source_type);
            const x = leftPad + ((ms - parsed.minMs) / parsed.spanMs) * plotW;
            const y = topPad + lane * rowH + rowH / 2;
            const isIoc = Boolean(artifact.ioc_detected);
            const isSel = hovered === artifact;
            return (
              <g
                key={`${artifact.timestamp}-${idx}`}
                onMouseEnter={() => setHovered(artifact)}
                onClick={() => setHovered(artifact)}
                style={{ cursor: 'pointer' }}
              >
                {isIoc ? (
                  <rect
                    x={x - 6}
                    y={y - 6}
                    width={12}
                    height={12}
                    transform={`rotate(45 ${x} ${y})`}
                    fill="#f43f5e"
                    stroke={isSel ? '#ffffff' : '#881337'}
                    strokeWidth={isSel ? 2 : 1}
                  />
                ) : (
                  <circle
                    cx={x}
                    cy={y}
                    r={isSel ? 7 : 5}
                    fill="#06b6d4"
                    stroke={isSel ? '#ffffff' : '#083344'}
                    strokeWidth={isSel ? 2 : 1}
                  />
                )}
              </g>
            );
          })}
        </svg>
      </div>

      {hovered && (
        <div style={{ marginTop: '10px', padding: '10px 12px', borderRadius: '8px', background: '#070b14', border: '1px solid var(--border-strong)' }}>
          <div className="mono" style={{ fontSize: '0.75rem', color: '#38bdf8' }}>
            {hovered.timestamp} • {hovered.source_type} • Host: {hovered.host || '—'} • User: {hovered.user || '—'}
            {hovered.ioc_detected ? <span style={{ color: '#fda4af', marginLeft: '8px' }}>[IOC: {hovered.ioc_detected}]</span> : null}
          </div>
          <div style={{ fontSize: '0.82rem', color: '#f1f5f9', marginTop: '4px', wordBreak: 'break-word' }}>
            {hovered.details}
          </div>
        </div>
      )}
    </div>
  );
};
