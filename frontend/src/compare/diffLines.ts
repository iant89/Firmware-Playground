// Side-by-side line diff for two instruction listings (or any two lists of lines).

export type DiffOp = 'equal' | 'delete' | 'insert' | 'replace';

export interface DiffRow {
  op: DiffOp;
  /** Index into the left list, or null when the row only exists on the right. */
  a: number | null;
  b: number | null;
}

/** Above this many cells the LCS table is skipped and the lists are paired line by line. */
const MAX_CELLS = 4_000_000;

/**
 * Longest-common-subsequence diff of `a` and `b` (compared by `key`), as aligned rows for two columns.
 * Neighbouring deletions and insertions are paired into `replace` rows so changed lines sit side by side.
 */
export function diffRows<T>(a: readonly T[], b: readonly T[], key: (item: T) => string): DiffRow[] {
  const ka = a.map(key);
  const kb = b.map(key);
  // Trim the common head and tail first: most functions change in one place.
  let head = 0;
  while (head < ka.length && head < kb.length && ka[head] === kb[head]) head++;
  let tail = 0;
  while (tail < ka.length - head && tail < kb.length - head && ka[ka.length - 1 - tail] === kb[kb.length - 1 - tail]) tail++;
  const rows: DiffRow[] = [];
  for (let i = 0; i < head; i++) rows.push({ op: 'equal', a: i, b: i });
  const ma = ka.slice(head, ka.length - tail);
  const mb = kb.slice(head, kb.length - tail);
  rows.push(...middle(ma, mb, head));
  for (let i = 0; i < tail; i++) rows.push({ op: 'equal', a: ka.length - tail + i, b: kb.length - tail + i });
  return pairChanges(rows);
}

function middle(a: string[], b: string[], offset: number): DiffRow[] {
  const n = a.length;
  const m = b.length;
  if (n === 0) return b.map((_, j) => ({ op: 'insert' as const, a: null, b: offset + j }));
  if (m === 0) return a.map((_, i) => ({ op: 'delete' as const, a: offset + i, b: null }));
  if ((n + 1) * (m + 1) > MAX_CELLS) {
    const out: DiffRow[] = [];
    for (let i = 0; i < Math.max(n, m); i++) {
      const ai = i < n ? offset + i : null;
      const bi = i < m ? offset + i : null;
      out.push({ op: ai != null && bi != null ? (a[i] === b[i] ? 'equal' : 'replace') : ai != null ? 'delete' : 'insert', a: ai, b: bi });
    }
    return out;
  }
  // lengths[i][j] = LCS of a[i:] and b[j:], in one flat array.
  const width = m + 1;
  const lengths = new Uint32Array((n + 1) * width);
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      lengths[i * width + j] = a[i] === b[j] ? lengths[(i + 1) * width + j + 1] + 1 : Math.max(lengths[(i + 1) * width + j], lengths[i * width + j + 1]);
    }
  }
  const out: DiffRow[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      out.push({ op: 'equal', a: offset + i++, b: offset + j++ });
    } else if (lengths[(i + 1) * width + j] >= lengths[i * width + j + 1]) {
      out.push({ op: 'delete', a: offset + i++, b: null });
    } else {
      out.push({ op: 'insert', a: null, b: offset + j++ });
    }
  }
  while (i < n) out.push({ op: 'delete', a: offset + i++, b: null });
  while (j < m) out.push({ op: 'insert', a: null, b: offset + j++ });
  return out;
}

/** Turns runs of deletions followed by insertions into side-by-side replace rows. */
function pairChanges(rows: DiffRow[]): DiffRow[] {
  const out: DiffRow[] = [];
  let k = 0;
  while (k < rows.length) {
    if (rows[k].op !== 'delete' && rows[k].op !== 'insert') {
      out.push(rows[k++]);
      continue;
    }
    const deletes: number[] = [];
    const inserts: number[] = [];
    while (k < rows.length && (rows[k].op === 'delete' || rows[k].op === 'insert')) {
      if (rows[k].op === 'delete') deletes.push(rows[k].a as number);
      else inserts.push(rows[k].b as number);
      k++;
    }
    const n = Math.max(deletes.length, inserts.length);
    for (let i = 0; i < n; i++) {
      const a = i < deletes.length ? deletes[i] : null;
      const b = i < inserts.length ? inserts[i] : null;
      out.push({ op: a != null && b != null ? 'replace' : a != null ? 'delete' : 'insert', a, b });
    }
  }
  return out;
}

/** Instruction text with addresses masked, so code that only moved compares equal (mirrors the backend fingerprint). */
export function normalizeInstruction(mnemonic: string, operands: string): string {
  const ops = operands
    .replace(/\[\s*(rip|eip|pc)\b[^\]]*\]/gi, '[$1+N]')
    .replace(/-?(0x[0-9a-f]+|\d+)\(\$gp\)/gi, 'N($gp)')
    .replace(/(^|[^\w$])(-?)0x([0-9a-f]{3,})\b/gi, '$1$2N');
  return `${mnemonic} ${ops}`.trim();
}
