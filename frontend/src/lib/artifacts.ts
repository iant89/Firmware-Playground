import type { TreeNode } from '@enterprise-ui/react';
import type { Artifact } from './api';
import type { Tone } from '@enterprise-ui/react';

/** Section 13 types that preview as text. */
const TEXT_TYPES = new Set(['TEXT', 'CONFIGURATION', 'SCRIPT', 'CERTIFICATE', 'KEY']);

export function isTextual(fileType: string | null | undefined): boolean {
  return fileType != null && TEXT_TYPES.has(fileType);
}

/** Classic hex dump: offset, 16 bytes in hex, printable ASCII. */
export function hexDump(bytes: Uint8Array, baseOffset = 0): string[] {
  const lines: string[] = [];
  for (let start = 0; start < bytes.length; start += 16) {
    const row = bytes.subarray(start, start + 16);
    const hex = Array.from(row, (b) => b.toString(16).padStart(2, '0'));
    const left = hex.slice(0, 8).join(' ');
    const right = hex.slice(8).join(' ');
    const ascii = Array.from(row, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.')).join('');
    const offset = (baseOffset + start).toString(16).padStart(8, '0');
    lines.push(`${offset}  ${left.padEnd(23)}  ${right.padEnd(23)}  |${ascii}|`);
  }
  return lines;
}

/** Decodes bytes for display. Replaces invalid sequences; never interprets markup. */
export function decodeText(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

/** `drwxr-xr-x` style permissions from a mode and artifact kind. */
export function modeString(mode: number | undefined, kind: string): string {
  if (mode == null) return '—';
  const type = kind === 'directory' ? 'd' : kind === 'symlink' ? 'l' : kind === 'device' ? 'c' : kind === 'fifo' ? 'p' : '-';
  const bits = ['r', 'w', 'x'];
  let out = type;
  for (let shift = 6; shift >= 0; shift -= 3) {
    for (let i = 0; i < 3; i += 1) out += mode & (1 << (shift + 2 - i)) ? bits[i] : '-';
  }
  if (mode & 0o4000) out = out.slice(0, 3) + (out[3] === 'x' ? 's' : 'S') + out.slice(4);
  if (mode & 0o2000) out = out.slice(0, 6) + (out[6] === 'x' ? 's' : 'S') + out.slice(7);
  if (mode & 0o1000) out = out.slice(0, 9) + (out[9] === 'x' ? 't' : 'T');
  return out;
}

export function extractionTone(status: string): Tone {
  if (status === 'complete') return 'success';
  if (status === 'partial') return 'warning';
  if (status === 'failed') return 'error';
  return 'neutral';
}

export const LOADING_SUFFIX = '::loading';

/**
 * Builds Tree nodes from lazily loaded children. A node whose children are not
 * loaded yet gets one disabled placeholder, so the tree still shows it as expandable.
 */
export function buildTree(
  roots: Artifact[],
  children: ReadonlyMap<string, Artifact[]>,
  trailing?: (artifact: Artifact) => TreeNode['trailing'],
  depth = 0,
): TreeNode[] {
  return roots.map((artifact) => {
    const node: TreeNode = { id: artifact.id, label: nodeLabel(artifact), trailing: trailing?.(artifact) };
    const loaded = children.get(artifact.id);
    if (loaded && depth < 64) {
      node.children = buildTree(loaded, children, trailing, depth + 1);
    } else if ((artifact.child_count ?? 0) > 0) {
      node.children = [{ id: `${artifact.id}${LOADING_SUFFIX}`, label: 'Loading…', disabled: true }];
    }
    return node;
  });
}

export function nodeLabel(artifact: Artifact): string {
  if (artifact.kind === 'symlink' && artifact.details.link_target) return `${artifact.name} → ${artifact.details.link_target}`;
  if (artifact.kind === 'directory') return `${artifact.name}/`;
  return artifact.name;
}

/** Ids that became expanded between two expanded-id lists, minus placeholders. */
export function newlyExpanded(previous: string[], next: string[]): string[] {
  const before = new Set(previous);
  return next.filter((id) => !before.has(id) && !id.endsWith(LOADING_SUFFIX));
}
