// Pure helpers for the hex viewer and the analysis views. No React, so they are easy to test.

export const BYTES_PER_ROW = 16;
export const PAGE_SIZE = 64 * 1024;

/** Parses "0x1A00", "1A00h", "6656" or "+0x10" (relative to `current`). Returns null for anything else. */
export function parseOffset(input: string, current = 0): number | null {
  let text = input.trim().replace(/[_\s]/g, '');
  if (!text) return null;
  let sign = 0;
  if (text.startsWith('+') || text.startsWith('-')) {
    sign = text.startsWith('+') ? 1 : -1;
    text = text.slice(1);
  }
  let value: number;
  if (/^0x[0-9a-f]+$/i.test(text)) value = parseInt(text.slice(2), 16);
  else if (/^[0-9a-f]+h$/i.test(text)) value = parseInt(text.slice(0, -1), 16);
  else if (/^\d+$/.test(text)) value = parseInt(text, 10);
  else if (/^[0-9a-f]+$/i.test(text)) value = parseInt(text, 16);
  else return null;
  if (!Number.isSafeInteger(value)) return null;
  return sign === 0 ? value : current + sign * value;
}

export function hex2(byte: number): string {
  return byte.toString(16).toUpperCase().padStart(2, '0');
}

export function addressLabel(offset: number, total: number): string {
  const width = Math.max(8, total.toString(16).length);
  return offset.toString(16).toUpperCase().padStart(width, '0');
}

export function asciiChar(byte: number): string {
  return byte >= 0x20 && byte < 0x7f ? String.fromCharCode(byte) : '.';
}

export interface Interpretation {
  label: string;
  value: string;
}

/** Data inspector rows for the bytes at the cursor. Missing bytes (end of file) show as "—". */
export function interpret(bytes: Uint8Array, littleEndian: boolean): Interpretation[] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const have = (n: number) => bytes.length >= n;
  const out: Interpretation[] = [];
  const add = (label: string, n: number, read: () => string) => out.push({ label, value: have(n) ? read() : '—' });
  add('Binary', 1, () => bytes[0].toString(2).padStart(8, '0'));
  add('uint8', 1, () => String(view.getUint8(0)));
  add('int8', 1, () => String(view.getInt8(0)));
  add('uint16', 2, () => String(view.getUint16(0, littleEndian)));
  add('int16', 2, () => String(view.getInt16(0, littleEndian)));
  add('uint32', 4, () => String(view.getUint32(0, littleEndian)));
  add('int32', 4, () => String(view.getInt32(0, littleEndian)));
  add('uint64', 8, () => view.getBigUint64(0, littleEndian).toString());
  add('int64', 8, () => view.getBigInt64(0, littleEndian).toString());
  add('float32', 4, () => formatFloat(view.getFloat32(0, littleEndian)));
  add('float64', 8, () => formatFloat(view.getFloat64(0, littleEndian)));
  add('Hex (32-bit)', 4, () => `0x${view.getUint32(0, littleEndian).toString(16).toUpperCase().padStart(8, '0')}`);
  add('UTF-8', 1, () => utf8At(bytes));
  return out;
}

function formatFloat(value: number): string {
  if (Number.isNaN(value)) return 'NaN';
  if (!Number.isFinite(value)) return value > 0 ? '+Infinity' : '-Infinity';
  return Math.abs(value) >= 1e-4 && Math.abs(value) < 1e9 ? String(Number(value.toPrecision(9))) : value.toExponential(6);
}

function utf8At(bytes: Uint8Array): string {
  const first = bytes[0];
  const length = first < 0x80 ? 1 : first >= 0xf0 ? 4 : first >= 0xe0 ? 3 : first >= 0xc2 ? 2 : 0;
  if (length === 0 || bytes.length < length) return '—';
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, length));
  if (text.includes('�')) return '—';
  const code = text.codePointAt(0) ?? 0;
  if (code < 0x20 || code === 0x7f) return `U+${code.toString(16).toUpperCase().padStart(4, '0')}`;
  return `${text} (U+${code.toString(16).toUpperCase().padStart(4, '0')})`;
}

export interface Range {
  offset: number;
  size: number;
}

/** Index of the innermost (smallest) range containing `offset`, or -1. Ranges may nest. */
export function rangeAt<T extends Range>(ranges: T[], offset: number): number {
  let best = -1;
  for (let i = 0; i < ranges.length; i += 1) {
    const r = ranges[i];
    if (offset >= r.offset && offset < r.offset + Math.max(r.size, 1) && (best < 0 || r.size < ranges[best].size)) best = i;
  }
  return best;
}

/** Selection [start, end] (inclusive) from an anchor and a cursor, in either order. */
export function selectionRange(anchor: number | null, cursor: number): { start: number; end: number } {
  if (anchor == null) return { start: cursor, end: cursor };
  return { start: Math.min(anchor, cursor), end: Math.max(anchor, cursor) };
}

/** Sequential tone of an entropy class, from quiet to loud. Used for the region strip. */
export const ENTROPY_CLASS_ORDER = ['empty', 'low', 'code', 'high', 'random'];

export const ENTROPY_CLASS_LABELS: Record<string, string> = {
  empty: 'Empty (padding)',
  low: 'Low (text, tables)',
  code: 'Code or structured data',
  high: 'High (compressed)',
  random: 'Very high (encrypted or compressed)',
};

/** Downsamples a series to at most `width` buckets by maximum, so peaks survive. */
export function downsampleMax(points: number[], width: number): { value: number; start: number; end: number }[] {
  if (points.length <= width) return points.map((value, i) => ({ value, start: i, end: i + 1 }));
  const out = [];
  const step = points.length / width;
  for (let i = 0; i < width; i += 1) {
    const start = Math.floor(i * step);
    const end = Math.max(start + 1, Math.floor((i + 1) * step));
    let value = 0;
    for (let j = start; j < end; j += 1) value = Math.max(value, points[j]);
    out.push({ value, start, end });
  }
  return out;
}

/** Parses JSON for the viewer. Returns the error message instead of throwing. */
export function parseJson(text: string): { ok: true; value: unknown } | { ok: false; error: string } {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

/** Image MIME types the image viewer renders, from leading bytes. Content decides, never the file name. */
export function imageMime(head: Uint8Array): string | null {
  const starts = (...sig: number[]) => sig.every((b, i) => head[i] === b);
  if (starts(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return 'image/png';
  if (starts(0xff, 0xd8, 0xff)) return 'image/jpeg';
  if (starts(0x47, 0x49, 0x46, 0x38)) return 'image/gif';
  if (starts(0x42, 0x4d)) return 'image/bmp';
  if (starts(0x00, 0x00, 0x01, 0x00)) return 'image/x-icon';
  if (starts(0x52, 0x49, 0x46, 0x46) && head[8] === 0x57 && head[9] === 0x45 && head[10] === 0x42 && head[11] === 0x50) return 'image/webp';
  return null;
}

export type ViewerKind = 'json' | 'image' | 'sqlite' | 'text' | null;

/** Which dedicated viewer fits an artifact. */
export function viewerFor(fileType: string | null, name: string): ViewerKind {
  const lower = name.toLowerCase();
  if (fileType === 'DATABASE') return 'sqlite';
  if (fileType === 'IMAGE' && !lower.endsWith('.svg')) return 'image';
  if (lower.endsWith('.json') || lower.endsWith('.geojson')) return 'json';
  if (fileType && ['TEXT', 'CONFIGURATION', 'SCRIPT', 'CERTIFICATE', 'KEY'].includes(fileType)) return 'text';
  if (lower.endsWith('.svg')) return 'text';
  return null;
}
