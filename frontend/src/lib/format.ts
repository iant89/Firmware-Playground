export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return unit === 0 ? `${value} B` : `${value.toFixed(1)} ${units[unit]}`;
}

export function formatOffset(offset: number | null): string {
  return offset == null ? '—' : `0x${offset.toString(16).toUpperCase().padStart(8, '0')}`;
}

export function formatTime(ms: number): string {
  return new Date(ms).toLocaleString();
}
