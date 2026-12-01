import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from 'react';
import { Badge, Button, Card, Checkbox, EmptyState, MessageStrip, SearchField } from '@enterprise-ui/react';
import { intelApi, type Graph, type GraphNode } from '../lib/api';
import { edgePath, layoutGraph, matchNodes, NODE_H, NODE_W, type Layout, type PlacedNode } from '../lib/graphLayout';
import { plural, type OpenArtifact } from '../lib/navigation';
import { useAnalysisContext } from '../analysis/useAnalysis';
import { SeverityBadge } from './ArtifactIntel';

const EDGE_LABELS: Record<string, string> = {
  CONTAINS: 'Contains',
  DERIVED_FROM: 'Derived from',
  REFERENCES: 'References (links)',
  DEPENDS_ON: 'Depends on',
  MATCHES: 'Matches YARA rule',
  CONTAINS_FUNCTION: 'Contains function',
  CALLS: 'Calls',
};
const MIN_ZOOM = 0.15;
const MAX_ZOOM = 3;

interface View {
  x: number;
  y: number;
  k: number;
}

/**
 * The artifact graph (spec section 24): zoom (wheel, buttons), pan (drag), node selection with a relationship
 * inspector, filters by relationship kind, search, navigation to artifacts and to code (cross-references through
 * CALLS edges). Double-click (or Enter on a focused node) centres the graph on that artifact.
 */
export function GraphView({ projectId, onOpen }: { projectId: string; onOpen: OpenArtifact }) {
  const { version } = useAnalysisContext();
  const [focus, setFocus] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const [graph, setGraph] = useState<Graph | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const [search, setSearch] = useState('');
  const [view, setView] = useState<View>({ x: 20, y: 20, k: 1 });
  const svgRef = useRef<SVGSVGElement | null>(null);
  const drag = useRef<{ x: number; y: number; vx: number; vy: number } | null>(null);

  useEffect(() => {
    let live = true;
    setLoading(true);
    intelApi
      .graph(projectId, focus)
      .then((g) => {
        if (!live) return;
        setGraph(g);
        setError(null);
        setSelected(g.focus);
      })
      .catch((e: Error) => live && setError(e.message))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [projectId, focus, version]);

  const visible = useMemo(() => {
    if (!graph) return null;
    const nodes = graph.nodes.filter(
      (n) => !(n.kind === 'function' && hidden.has('CONTAINS_FUNCTION')) && !(n.kind === 'rule' && hidden.has('MATCHES')),
    );
    const ids = new Set(nodes.map((n) => n.id));
    const edges = graph.edges.filter((e) => !hidden.has(e.kind) && ids.has(e.source) && ids.has(e.target));
    return { nodes, edges };
  }, [graph, hidden]);

  const layout: Layout | null = useMemo(() => (visible ? layoutGraph(visible.nodes, visible.edges) : null), [visible]);
  const matches = useMemo(() => new Set(visible ? matchNodes(visible.nodes, search) : []), [visible, search]);

  const fit = useCallback(() => {
    const svg = svgRef.current;
    if (!svg || !layout) return;
    const { width, height } = svg.getBoundingClientRect();
    if (!width || !height) return;
    const k = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, Math.min((width - 40) / layout.width, (height - 40) / layout.height, 1.2)));
    setView({ k, x: (width - layout.width * k) / 2, y: (height - layout.height * k) / 2 });
  }, [layout]);

  const centre = useCallback(
    (node: PlacedNode) => {
      const svg = svgRef.current;
      if (!svg) return;
      const { width, height } = svg.getBoundingClientRect();
      setView((v) => ({ ...v, x: width / 2 - (node.x + NODE_W / 2) * v.k, y: height / 2 - (node.y + NODE_H / 2) * v.k }));
    },
    [],
  );

  // Fit whenever a new graph arrives, and when the drawing area changes size (window resize, phone rotation).
  useEffect(() => {
    fit();
    const svg = svgRef.current;
    if (!svg || typeof ResizeObserver === 'undefined') return;
    let last = svg.getBoundingClientRect().width;
    const observer = new ResizeObserver(() => {
      const width = svg.getBoundingClientRect().width;
      if (Math.abs(width - last) > 40) {
        last = width;
        fit();
      }
    });
    observer.observe(svg);
    return () => observer.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph, layout]);

  const refocus = (id: string | null) => {
    if (id === focus) return;
    setHistory((h) => [...h, focus].slice(-50));
    setFocus(id);
  };
  const back = () => {
    setHistory((h) => {
      const previous = h[h.length - 1];
      setFocus(previous ?? null);
      return h.slice(0, -1);
    });
  };

  const zoomBy = (factor: number, cx?: number, cy?: number) => {
    const svg = svgRef.current;
    const rect = svg?.getBoundingClientRect();
    const px = cx ?? (rect ? rect.width / 2 : 0);
    const py = cy ?? (rect ? rect.height / 2 : 0);
    setView((v) => {
      const k = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, v.k * factor));
      return { k, x: px - ((px - v.x) * k) / v.k, y: py - ((py - v.y) * k) / v.k };
    });
  };

  // Wheel zoom needs a non-passive listener so the page does not scroll at the same time.
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const onWheel = (e: globalThis.WheelEvent) => {
      e.preventDefault();
      const rect = svg.getBoundingClientRect();
      const px = e.clientX - rect.left;
      const py = e.clientY - rect.top;
      const factor = e.deltaY < 0 ? 1.15 : 1 / 1.15;
      setView((v) => {
        const k = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, v.k * factor));
        return { k, x: px - ((px - v.x) * k) / v.k, y: py - ((py - v.y) * k) / v.k };
      });
    };
    svg.addEventListener('wheel', onWheel, { passive: false });
    return () => svg.removeEventListener('wheel', onWheel);
  }, [graph]);
  const onPointerDown = (e: PointerEvent<SVGSVGElement>) => {
    if ((e.target as Element).closest('[data-node]')) return;
    drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y };
    e.currentTarget.setPointerCapture(e.pointerId);
  };
  const onPointerMove = (e: PointerEvent<SVGSVGElement>) => {
    const d = drag.current;
    if (d) setView((v) => ({ ...v, x: d.vx + e.clientX - d.x, y: d.vy + e.clientY - d.y }));
  };
  const onPointerUp = () => {
    drag.current = null;
  };

  const find = async () => {
    if (!layout || !search.trim()) return;
    const first = layout.nodes.find((n) => matches.has(n.id));
    if (first) {
      setSelected(first.id);
      centre(first);
      return;
    }
    // Not on screen: find the artifact in the project and centre the graph on it.
    try {
      const result = await intelApi.search(projectId, search.trim(), ['artifact', 'path'], 1);
      const hit = result.groups[0]?.hits[0];
      if (hit) refocus(hit.artifact.id);
      else setError(`No artifact matches “${search.trim()}”.`);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const openNode = (n: GraphNode) => {
    if (n.kind === 'function' && n.artifact_id) onOpen(n.artifact_id, { view: 'code', address: n.address });
    else if (n.kind === 'rule' && graph?.focus) onOpen(graph.focus, { view: 'yara' });
    else if (n.artifact_id) onOpen(n.artifact_id, null);
  };
  const activate = (n: GraphNode) => {
    if (n.kind === 'artifact') refocus(n.id);
    else openNode(n);
  };
  const onNodeKey = (e: KeyboardEvent<SVGGElement>, n: PlacedNode) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      if (selected === n.id) activate(n);
      else setSelected(n.id);
    } else if (e.key === ' ') {
      e.preventDefault();
      setSelected(n.id);
    }
  };

  const toggle = (kind: string, on: boolean) =>
    setHidden((h) => {
      const next = new Set(h);
      if (on) next.delete(kind);
      else next.add(kind);
      return next;
    });

  if (error && !graph) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!graph || !layout || !visible) return <p>Loading the artifact graph…</p>;
  if (graph.nodes.length === 0)
    return <EmptyState title="Nothing to draw yet" description="The graph fills in as discovery and analysis finish." headingLevel={3} size="sm" />;

  const sel = selected ? layout.byId.get(selected) ?? null : null;
  const focusNode = graph.focus ? graph.nodes.find((n) => n.id === graph.focus) : null;

  return (
    <div className="fp-stack">
      <div className="fp-form-row fp-graph-toolbar">
        <Button size="sm" variant="secondary" onClick={back} disabled={!history.length}>
          ← Back
        </Button>
        <Button size="sm" variant="secondary" onClick={() => refocus(null)} disabled={focus == null}>
          Overview
        </Button>
        <Button size="sm" variant="secondary" onClick={() => zoomBy(1.25)} aria-label="Zoom in">
          +
        </Button>
        <Button size="sm" variant="secondary" onClick={() => zoomBy(0.8)} aria-label="Zoom out">
          −
        </Button>
        <Button size="sm" variant="secondary" onClick={fit}>
          Fit
        </Button>
        <form
          className="fp-form-row"
          onSubmit={(e) => {
            e.preventDefault();
            void find();
          }}
        >
          <SearchField label="Find in graph" size="sm" value={search} onChange={setSearch} onSearch={() => void find()} onClear={() => setSearch('')} />
        </form>
        <span className="fp-hint">
          {focusNode ? (
            <>
              Centred on <span className="fp-mono">{focusNode.path ?? focusNode.label}</span>
            </>
          ) : (
            'Overview: containers, executables, libraries, web roots and files with findings'
          )}
          {graph.truncated ? ' · some nodes are left out; centre on a node to see its neighbourhood' : ''}
          {loading ? ' · loading…' : ''}
        </span>
      </div>
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      <fieldset className="fp-graph-filters">
        <legend>Relationships</legend>
        {graph.kinds.map((k) => (
          <Checkbox key={k} label={<span className={`fp-edge-key fp-edge-${k.toLowerCase()}`}>{EDGE_LABELS[k] ?? k}</span>} checked={!hidden.has(k)} onChange={(c) => toggle(k, c)} />
        ))}
      </fieldset>
      <div className="fp-graph-layout">
        <svg
          ref={svgRef}
          className="fp-graph"
          role="application"
          aria-label="Artifact graph. Drag to pan, scroll to zoom, Enter on a selected node to open it."
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerCancel={onPointerUp}
        >
          <defs>
            <marker id="fp-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M0,0 L10,5 L0,10 z" className="fp-graph-arrow" />
            </marker>
          </defs>
          <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
            {visible.edges.map((e, i) => {
              const a = layout.byId.get(e.source);
              const b = layout.byId.get(e.target);
              if (!a || !b) return null;
              const active = selected != null && (e.source === selected || e.target === selected);
              return (
                <path
                  key={`${e.source}-${e.target}-${e.kind}-${i}`}
                  d={edgePath(a, b)}
                  className={`fp-graph-edge fp-edge-${e.kind.toLowerCase()}${active ? ' fp-graph-edge-active' : ''}`}
                  markerEnd="url(#fp-arrow)"
                >
                  <title>
                    {EDGE_LABELS[e.kind] ?? e.kind}
                    {e.label ? `: ${e.label}` : ''}
                  </title>
                </path>
              );
            })}
            {layout.nodes.map((n) => (
              <g
                key={n.id}
                data-node={n.id}
                transform={`translate(${n.x},${n.y})`}
                className={[
                  'fp-graph-node',
                  `fp-node-${n.kind}`,
                  n.id === graph.focus ? 'fp-node-focus' : '',
                  n.id === selected ? 'fp-node-selected' : '',
                  matches.has(n.id) ? 'fp-node-match' : '',
                  n.severity ? `fp-node-sev-${n.severity.toLowerCase()}` : '',
                ].join(' ')}
                tabIndex={0}
                role="button"
                aria-label={`${n.kind === 'function' ? 'Function' : n.kind === 'rule' ? 'YARA rule' : n.file_type ?? n.artifact_kind ?? 'Artifact'} ${n.label}${n.findings ? `, ${plural(n.findings, 'finding')}` : ''}`}
                aria-pressed={n.id === selected}
                onClick={() => setSelected(n.id)}
                onDoubleClick={() => activate(n)}
                onKeyDown={(e) => onNodeKey(e, n)}
              >
                <rect width={NODE_W} height={NODE_H} rx={n.kind === 'function' ? 18 : 6} />
                <text x={10} y={15} className="fp-node-label">
                  {clip(n.label, 22)}
                </text>
                <text x={10} y={29} className="fp-node-sub">
                  {clip(subtitle(n), 26)}
                </text>
                <title>{n.path ?? n.label}</title>
              </g>
            ))}
          </g>
        </svg>
        <aside className="fp-graph-inspector" aria-label="Selected node">
          {sel ? <Inspector node={sel} graph={graph} layout={layout} onSelect={(id) => (setSelected(id), layout.byId.get(id) && centre(layout.byId.get(id) as PlacedNode))} onFocus={refocus} onOpen={openNode} /> : <p className="fp-hint">Select a node to inspect its relationships.</p>}
        </aside>
      </div>
    </div>
  );
}

function subtitle(n: GraphNode): string {
  if (n.kind === 'function') return n.address != null ? `0x${n.address.toString(16)}` : 'function';
  if (n.kind === 'rule') return 'YARA rule';
  const parts = [n.file_type ?? n.artifact_kind ?? ''];
  if (n.findings) parts.push(plural(n.findings, 'finding'));
  if (n.collapsed) parts.push(`+${n.collapsed} more`);
  return parts.filter(Boolean).join(' · ');
}

function clip(text: string, n: number): string {
  return text.length > n ? `${text.slice(0, n - 1)}…` : text;
}

function Inspector({
  node,
  graph,
  layout,
  onSelect,
  onFocus,
  onOpen,
}: {
  node: PlacedNode;
  graph: Graph;
  layout: Layout;
  onSelect: (id: string) => void;
  onFocus: (id: string) => void;
  onOpen: (n: GraphNode) => void;
}) {
  const related = graph.edges
    .filter((e) => e.source === node.id || e.target === node.id)
    .map((e) => {
      const other = e.source === node.id ? e.target : e.source;
      return { edge: e, other: layout.byId.get(other) ?? graph.nodes.find((n) => n.id === other), outgoing: e.source === node.id };
    })
    .filter((r) => r.other);
  return (
    <Card title={node.label} subtitle={node.kind === 'artifact' ? node.file_type ?? node.artifact_kind ?? 'Artifact' : node.kind === 'function' ? 'Function' : 'YARA rule'}>
      <div className="fp-stack">
        {node.path && <span className="fp-mono fp-string">{node.path}</span>}
        {node.address != null && <span className="fp-mono">0x{node.address.toString(16)}</span>}
        {node.findings > 0 && (
          <span>
            <SeverityBadge severity={node.severity} /> {plural(node.findings, 'finding')}
          </span>
        )}
        {node.collapsed > 0 && <span className="fp-hint">{node.collapsed} more artifacts inside are not drawn. Centre on it to see them.</span>}
        <div className="fp-form-row">
          <Button size="sm" variant="primary" onClick={() => onOpen(node)}>
            {node.kind === 'function' ? 'Open in code' : node.kind === 'rule' ? 'Show matches' : 'Open artifact'}
          </Button>
          {node.kind === 'artifact' && node.id !== graph.focus && (
            <Button size="sm" variant="secondary" onClick={() => onFocus(node.id)}>
              Centre graph here
            </Button>
          )}
        </div>
        <h4 className="fp-inspector-heading">Relationships ({related.length})</h4>
        <ul className="fp-relationships">
          {related.slice(0, 200).map(({ edge, other, outgoing }, i) => (
            <li key={`${edge.kind}-${other?.id}-${i}`}>
              <Badge>{outgoing ? EDGE_LABELS[edge.kind] ?? edge.kind : `${EDGE_LABELS[edge.kind] ?? edge.kind} (from)`}</Badge>{' '}
              <button type="button" className="fp-link" onClick={() => other && onSelect(other.id)}>
                {other?.label}
              </button>
              {edge.label && <span className="fp-hint fp-mono"> {edge.label}</span>}
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}
