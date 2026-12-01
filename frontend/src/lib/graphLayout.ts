import type { GraphEdge, GraphNode } from './api';

export const NODE_W = 172;
export const NODE_H = 36;
const GAP_X = 72;
const GAP_Y = 14;

/** Edges that form the layered backbone. Other kinds (DEPENDS_ON, REFERENCES, MATCHES, CALLS...) are drawn across it. */
const TREE_KINDS = new Set(['CONTAINS', 'CONTAINS_FUNCTION', 'DERIVED_FROM']);

export interface PlacedNode extends GraphNode {
  x: number;
  y: number;
  layer: number;
}

export interface Layout {
  nodes: PlacedNode[];
  byId: Map<string, PlacedNode>;
  width: number;
  height: number;
}

/**
 * Left-to-right layered layout. Containment decides the layer (firmware, then filesystems, then files, then functions);
 * functions are layered further by the calls between them, so `main → login → authenticate` reads left to right.
 * Within a layer, nodes follow the order of their parents to keep edges short. Pure and deterministic, for tests.
 */
export function layoutGraph(nodes: GraphNode[], edges: GraphEdge[]): Layout {
  const ids = new Set(nodes.map((n) => n.id));
  const parents = new Map<string, string[]>();
  const children = new Map<string, string[]>();
  for (const e of edges) {
    if (!ids.has(e.source) || !ids.has(e.target) || e.source === e.target) continue;
    if (TREE_KINDS.has(e.kind)) {
      parents.set(e.target, [...(parents.get(e.target) ?? []), e.source]);
      children.set(e.source, [...(children.get(e.source) ?? []), e.target]);
    }
  }

  const layer = new Map<string, number>();
  const queue: string[] = [];
  const touched = new Set(edges.flatMap((e) => [e.source, e.target]));
  for (const n of nodes) {
    // Roots start containment chains. A node tied in only by DEPENDS_ON or MATCHES is placed next to its neighbour instead.
    if (!parents.has(n.id) && n.kind === 'artifact' && (children.has(n.id) || !touched.has(n.id))) {
      layer.set(n.id, 0);
      queue.push(n.id);
    }
  }
  while (queue.length) {
    const id = queue.shift() as string;
    for (const c of children.get(id) ?? []) {
      if (!layer.has(c)) {
        layer.set(c, (layer.get(id) ?? 0) + 1);
        queue.push(c);
      }
    }
  }

  // Calls push callees right of their callers: breadth-first from functions nobody here calls (or the first one when
  // every function is in a cycle), so `main → login → authenticate` reads left to right and cycles stop.
  const calls = edges.filter((e) => e.kind === 'CALLS' && ids.has(e.source) && ids.has(e.target) && e.source !== e.target);
  if (calls.length) {
    const callees = new Map<string, string[]>();
    const called = new Set<string>();
    for (const e of calls) {
      callees.set(e.source, [...(callees.get(e.source) ?? []), e.target]);
      called.add(e.target);
    }
    const fns = nodes.filter((n) => n.kind === 'function' && (callees.has(n.id) || called.has(n.id))).map((n) => n.id);
    const depth = new Map<string, number>();
    const starts = fns.filter((id) => !called.has(id));
    const pending = starts.length ? starts : fns.slice(0, 1);
    for (const id of pending) depth.set(id, 0);
    const walk = [...pending];
    while (walk.length) {
      const id = walk.shift() as string;
      for (const c of callees.get(id) ?? []) {
        if (!depth.has(c)) {
          depth.set(c, (depth.get(id) ?? 0) + 1);
          walk.push(c);
        }
      }
    }
    for (const [id, d] of depth) {
      const base = layer.get(id);
      if (base != null) layer.set(id, base + d);
    }
  }

  // Anything still unplaced (rules, dependencies outside the tree): one layer right of a neighbour.
  for (let pass = 0; pass < 3; pass++) {
    for (const e of edges) {
      if (!ids.has(e.source) || !ids.has(e.target)) continue;
      if (!layer.has(e.target) && layer.has(e.source)) layer.set(e.target, (layer.get(e.source) ?? 0) + 1);
      else if (!layer.has(e.source) && layer.has(e.target)) layer.set(e.source, Math.max(0, (layer.get(e.target) ?? 0) - 1));
    }
  }
  for (const n of nodes) if (!layer.has(n.id)) layer.set(n.id, 0);

  const layers = new Map<number, GraphNode[]>();
  for (const n of nodes) {
    const l = layer.get(n.id) ?? 0;
    layers.set(l, [...(layers.get(l) ?? []), n]);
  }
  const order = new Map<string, number>();
  const sortedLayers = [...layers.keys()].sort((a, b) => a - b);
  for (const l of sortedLayers) {
    const list = layers.get(l) ?? [];
    const key = (n: GraphNode) => {
      const ps = (parents.get(n.id) ?? []).map((p) => order.get(p)).filter((v): v is number => v != null);
      return ps.length ? ps.reduce((a, b) => a + b, 0) / ps.length : Number.MAX_SAFE_INTEGER;
    };
    list.sort((a, b) => key(a) - key(b) || kindRank(a) - kindRank(b) || a.label.localeCompare(b.label));
    list.forEach((n, i) => order.set(n.id, i));
  }

  const tallest = Math.max(1, ...[...layers.values()].map((l) => l.length));
  const rowH = NODE_H + GAP_Y;
  const placed: PlacedNode[] = [];
  for (const l of sortedLayers) {
    const list = layers.get(l) ?? [];
    const offset = ((tallest - list.length) * rowH) / 2;
    list.forEach((n, i) => placed.push({ ...n, layer: l, x: l * (NODE_W + GAP_X), y: offset + i * rowH }));
  }
  const byId = new Map(placed.map((n) => [n.id, n]));
  const width = (Math.max(0, ...sortedLayers) + 1) * (NODE_W + GAP_X) - GAP_X;
  return { nodes: placed, byId, width: Math.max(width, NODE_W), height: tallest * rowH - GAP_Y };
}

function kindRank(n: GraphNode): number {
  return n.kind === 'artifact' ? (n.artifact_kind === 'directory' ? 1 : 0) : n.kind === 'function' ? 2 : 3;
}

/** Path of an edge from the right side of the source to the left side of the target. */
export function edgePath(a: PlacedNode, b: PlacedNode): string {
  const x1 = a.x + NODE_W;
  const y1 = a.y + NODE_H / 2;
  const x2 = b.x;
  const y2 = b.y + NODE_H / 2;
  if (b.layer > a.layer) {
    const dx = Math.max(30, (x2 - x1) / 2);
    return `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`;
  }
  // Same layer or backwards: loop out to the right and come back in from the left.
  const out = 40;
  return `M${x1},${y1} C${x1 + out},${y1} ${x1 + out},${(y1 + y2) / 2} ${(x1 + x2 + NODE_W) / 2},${(y1 + y2) / 2} S${x2 - out},${y2} ${x2},${y2}`;
}

/** Nodes whose label, path or type contains the text (case-insensitive). */
export function matchNodes(nodes: GraphNode[], text: string): string[] {
  const q = text.trim().toLowerCase();
  if (!q) return [];
  return nodes.filter((n) => [n.label, n.path, n.file_type].some((v) => v && v.toLowerCase().includes(q))).map((n) => n.id);
}
