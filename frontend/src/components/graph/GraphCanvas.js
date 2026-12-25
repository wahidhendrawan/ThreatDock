import React, { useMemo } from 'react';
import {
  computeGraphLayout,
  neighborIdsFor,
  nodeColor,
  nodeRadius,
  truncateLabel,
  LABEL_TYPES
} from '../../lib/graphApi';

const DELETED_EDGE_TYPES = new Set(['evidence_related']);

/**
 * Dependency-free SVG renderer for the Security Graph.
 *
 * Nodes are coloured by severity (findings) or entity type; evidence is shown
 * as small grey nodes. Selecting a node highlights its direct neighbours, and
 * focusing a cluster outlines the member findings.
 */
export default function GraphCanvas({ nodes = [], edges = [], selectedId = null, activeClusterId = null, onSelect }) {
  const layout = useMemo(
    () => computeGraphLayout(nodes, edges, { width: 960, height: 640 }),
    [nodes, edges]
  );
  const neighbors = useMemo(() => neighborIdsFor(selectedId, edges), [selectedId, edges]);

  const handleActivate = (event, id) => {
    if (event.type === 'keydown') {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
    }
    if (onSelect) onSelect(id);
  };

  return (
    <svg
      data-testid="security-graph-canvas"
      role="img"
      aria-label={`Security graph with ${nodes.length} nodes and ${edges.length} edges`}
      viewBox={`0 0 ${layout.width} ${layout.height}`}
      preserveAspectRatio="xMidYMid meet"
      style={{
        width: '100%',
        height: 'auto',
        minHeight: '360px',
        display: 'block',
        background: 'radial-gradient(circle at 50% 45%, rgba(59,130,246,0.08), transparent 65%)',
        borderRadius: 'var(--radius-sm)'
      }}
    >
      <g aria-hidden="true">
        {edges.map(edge => {
          const source = layout.positions.get(edge.source);
          const target = layout.positions.get(edge.target);
          if (!source || !target) return null;
          const highlighted = selectedId && (edge.source === selectedId || edge.target === selectedId);
          const clusterEdge = activeClusterId && edge.type.startsWith('finding_');
          const dimmed = neighbors && !(neighbors.has(edge.source) && neighbors.has(edge.target));
          return (
            <line
              key={edge.id}
              x1={source.x}
              y1={source.y}
              x2={target.x}
              y2={target.y}
              stroke={highlighted ? '#93c5fd' : (clusterEdge ? 'rgba(167,139,250,0.55)' : '#475569')}
              strokeWidth={highlighted ? 2 : (DELETED_EDGE_TYPES.has(edge.type) ? 1 : 1.1)}
              strokeDasharray={DELETED_EDGE_TYPES.has(edge.type) ? '4 3' : undefined}
              strokeOpacity={dimmed ? 0.08 : (highlighted ? 0.9 : 0.38)}
              pointerEvents="none"
            />
          );
        })}
      </g>

      <g>
        {nodes.map(node => {
          const point = layout.positions.get(node.id);
          if (!point) return null;
          const radius = nodeRadius(node);
          const color = nodeColor(node);
          const selected = node.id === selectedId;
          const inCluster = Boolean(activeClusterId) && node.cluster_id === activeClusterId;
          const clusterMuted = Boolean(activeClusterId) && node.type === 'finding' && !inCluster;
          const dimmed = (neighbors && !neighbors.has(node.id)) || clusterMuted;
          const showLabel = LABEL_TYPES.has(node.type) && (selected || !dimmed);
          return (
            <g
              key={node.id}
              data-testid={`graph-node-${node.id}`}
              data-node-type={node.type}
              transform={`translate(${point.x}, ${point.y})`}
              onClick={event => handleActivate(event, node.id)}
              onKeyDown={event => handleActivate(event, node.id)}
              role="button"
              tabIndex={0}
              aria-label={`${node.type}: ${node.label}`}
              aria-pressed={selected}
              style={{ cursor: 'pointer', opacity: dimmed ? 0.22 : 1, outline: 'none' }}
            >
              <title>{`${node.type} · ${node.label} · risk ${Math.round(Number(node.risk_score) || 0)}`}</title>
              {(selected || inCluster) && (
                <circle
                  r={radius + 4.5}
                  fill="none"
                  stroke={inCluster && !selected ? '#a78bfa' : '#f8fafc'}
                  strokeWidth={selected ? 2.4 : 1.8}
                  strokeDasharray={inCluster && !selected ? '4 3' : undefined}
                />
              )}
              <circle r={radius} fill={color} stroke="rgba(15,18,25,0.92)" strokeWidth={1.4} />
              {node.type === 'finding' && <circle r={Math.max(2, radius * 0.3)} fill="rgba(15,18,25,0.65)" />}
              {showLabel && (
                <text
                  y={radius + 11}
                  textAnchor="middle"
                  style={{
                    fill: 'var(--text-muted)',
                    fontSize: node.type === 'finding' ? '10px' : '9px',
                    fontFamily: 'var(--font-sans)',
                    pointerEvents: 'none',
                    userSelect: 'none'
                  }}
                >
                  {truncateLabel(node.label, node.type === 'finding' ? 24 : 18)}
                </text>
              )}
            </g>
          );
        })}
      </g>
    </svg>
  );
}
