import { describe, expect, it } from 'vitest';
import { formatBytes, formatOffset } from '../lib/format';

describe('formatBytes', () => {
  it('shows bytes below 1 KiB without a decimal', () => {
    expect(formatBytes(512)).toBe('512 B');
  });

  it('scales through KiB, MiB and GiB', () => {
    expect(formatBytes(12288)).toBe('12.0 KiB');
    expect(formatBytes(16 * 1024 * 1024)).toBe('16.0 MiB');
    expect(formatBytes(3 * 1024 ** 3)).toBe('3.0 GiB');
  });

  it('renders a dash when the size is unknown', () => {
    expect(formatBytes(null)).toBe('—');
    expect(formatBytes(undefined)).toBe('—');
  });
});

describe('formatOffset', () => {
  it('pads to eight uppercase hex digits', () => {
    expect(formatOffset(0x2a4000)).toBe('0x002A4000');
    expect(formatOffset(0)).toBe('0x00000000');
  });

  it('renders a dash for a missing offset', () => {
    expect(formatOffset(null)).toBe('—');
  });
});
