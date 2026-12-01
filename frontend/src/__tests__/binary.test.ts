import { describe, expect, it } from 'vitest';
import { addressLabel, downsampleMax, imageMime, interpret, parseJson, parseOffset, rangeAt, selectionRange, viewerFor } from '../lib/binary';

describe('parseOffset', () => {
  it('reads hex, decimal and relative offsets', () => {
    expect(parseOffset('0x1A00')).toBe(0x1a00);
    expect(parseOffset('1A00h')).toBe(0x1a00);
    expect(parseOffset('6656')).toBe(6656);
    expect(parseOffset('ff')).toBe(255);
    expect(parseOffset('+0x10', 0x100)).toBe(0x110);
    expect(parseOffset('-16', 0x100)).toBe(0xf0);
    expect(parseOffset('0x_10 00')).toBe(0x1000);
  });
  it('rejects junk', () => {
    expect(parseOffset('')).toBeNull();
    expect(parseOffset('zz')).toBeNull();
    expect(parseOffset('0x')).toBeNull();
    expect(parseOffset('12g4')).toBeNull();
    expect(parseOffset('0x' + 'f'.repeat(20))).toBeNull();
  });
});

describe('interpret', () => {
  const bytes = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x01, 0x01, 0x01, 0x00]);
  const get = (le: boolean, label: string) => interpret(bytes, le).find((r) => r.label === label)?.value;
  it('decodes integers in both byte orders', () => {
    expect(get(true, 'uint8')).toBe('127');
    expect(get(true, 'uint16')).toBe(String(0x457f));
    expect(get(false, 'uint16')).toBe(String(0x7f45));
    expect(get(false, 'Hex (32-bit)')).toBe('0x7F454C46');
    expect(get(true, 'uint64')).toBe('282579962709375');
    expect(get(true, 'Binary')).toBe('01111111');
  });
  it('shows a dash where the file ends', () => {
    const short = interpret(new Uint8Array([0xff, 0xff]), true);
    expect(short.find((r) => r.label === 'int16')?.value).toBe('-1');
    expect(short.find((r) => r.label === 'uint32')?.value).toBe('—');
    expect(interpret(new Uint8Array([]), true).every((r) => r.value === '—')).toBe(true);
  });
  it('formats floats and UTF-8', () => {
    const one = new Uint8Array([0x00, 0x00, 0x80, 0x3f]);
    expect(interpret(one, true).find((r) => r.label === 'float32')?.value).toBe('1');
    const euro = new Uint8Array([0xe2, 0x82, 0xac]);
    expect(interpret(euro, true).find((r) => r.label === 'UTF-8')?.value).toBe('€ (U+20AC)');
  });
});

describe('ranges and selection', () => {
  it('finds the innermost range', () => {
    const ranges = [
      { offset: 0, size: 100 },
      { offset: 10, size: 10 },
    ];
    expect(rangeAt(ranges, 15)).toBe(1);
    expect(rangeAt(ranges, 50)).toBe(0);
    expect(rangeAt(ranges, 100)).toBe(-1);
  });
  it('orders a selection either way', () => {
    expect(selectionRange(10, 4)).toEqual({ start: 4, end: 10 });
    expect(selectionRange(null, 4)).toEqual({ start: 4, end: 4 });
  });
  it('pads addresses to the file size', () => {
    expect(addressLabel(0x10, 0x100)).toBe('00000010');
    expect(addressLabel(0x10, 0x1_0000_0000)).toBe('000000010');
  });
});

describe('downsampleMax', () => {
  it('keeps peaks when shrinking a series', () => {
    const points = [0, 0, 1, 0, 0, 0, 0.5, 0];
    expect(downsampleMax(points, 4).map((b) => b.value)).toEqual([0, 1, 0, 0.5]);
    expect(downsampleMax([0.2], 10)).toEqual([{ value: 0.2, start: 0, end: 1 }]);
  });
});

describe('viewers', () => {
  it('picks an image type from the bytes, not the name', () => {
    expect(imageMime(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))).toBe('image/png');
    expect(imageMime(new TextEncoder().encode('<svg onload=alert(1)>'))).toBeNull();
  });
  it('chooses a viewer per artifact', () => {
    expect(viewerFor('DATABASE', 'config.db')).toBe('sqlite');
    expect(viewerFor('CONFIGURATION', 'app.json')).toBe('json');
    expect(viewerFor('IMAGE', 'logo.png')).toBe('image');
    expect(viewerFor('IMAGE', 'logo.svg')).toBe('text');
    expect(viewerFor('ELF', 'httpd')).toBeNull();
  });
  it('reports JSON errors instead of throwing', () => {
    expect(parseJson('{"a":1}')).toEqual({ ok: true, value: { a: 1 } });
    expect(parseJson('{').ok).toBe(false);
  });
});
