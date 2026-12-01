import { describe, expect, it } from 'vitest';
import type { Artifact } from '../lib/api';
import { buildTree, hexDump, isTextual, LOADING_SUFFIX, modeString, newlyExpanded } from '../lib/artifacts';

function artifact(id: string, extra: Partial<Artifact> = {}): Artifact {
  return {
    id,
    project_id: 'proj_1',
    parent_id: null,
    kind: 'file',
    file_type: 'BINARY',
    name: id,
    path: `/${id}`,
    offset: null,
    source_size: null,
    size: 1,
    depth: 1,
    has_content: true,
    extraction_id: null,
    mime: null,
    entropy: null,
    hashes: null,
    architecture: null,
    detection: null,
    details: {},
    created_at: 0,
    analysis_status: 'complete',
    child_count: 0,
    ...extra,
  };
}

describe('hexDump', () => {
  it('formats offset, hex and printable ASCII', () => {
    const bytes = new TextEncoder().encode('hsqs\u0000ABCDEFGHIJKLMNOP');
    const lines = hexDump(bytes, 0x10000);
    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe('00010000  68 73 71 73 00 41 42 43  44 45 46 47 48 49 4a 4b  |hsqs.ABCDEFGHIJK|');
    expect(lines[1].startsWith('00010010  4c 4d 4e 4f 50')).toBe(true);
    expect(lines[1].endsWith('|LMNOP|')).toBe(true);
  });

  it('handles empty input', () => {
    expect(hexDump(new Uint8Array())).toEqual([]);
  });
});

describe('modeString', () => {
  it('renders permissions with special bits', () => {
    expect(modeString(0o755, 'directory')).toBe('drwxr-xr-x');
    expect(modeString(0o644, 'file')).toBe('-rw-r--r--');
    expect(modeString(0o4755, 'file')).toBe('-rwsr-xr-x');
    expect(modeString(0o777, 'symlink')).toBe('lrwxrwxrwx');
    expect(modeString(undefined, 'file')).toBe('—');
  });
});

describe('buildTree', () => {
  it('adds a placeholder for unloaded children and nests loaded ones', () => {
    const root = artifact('fw', { kind: 'firmware', child_count: 2 });
    const dir = artifact('etc', { kind: 'directory', child_count: 3 });
    const link = artifact('sh', { kind: 'symlink', details: { link_target: 'busybox' } });

    const unloaded = buildTree([root], new Map());
    expect(unloaded[0].children).toEqual([{ id: `fw${LOADING_SUFFIX}`, label: 'Loading…', disabled: true }]);

    const loaded = buildTree([root], new Map([['fw', [dir, link]]]));
    expect(loaded[0].children?.map((n) => n.label)).toEqual(['etc/', 'sh → busybox']);
    expect(loaded[0].children?.[0].children?.[0].id).toBe(`etc${LOADING_SUFFIX}`);
    expect(loaded[0].children?.[1].children).toBeUndefined();
  });
});

describe('newlyExpanded', () => {
  it('returns only new, real ids', () => {
    expect(newlyExpanded(['a'], ['a', 'b', `c${LOADING_SUFFIX}`])).toEqual(['b']);
  });
});

describe('isTextual', () => {
  it('knows which types preview as text', () => {
    expect(isTextual('CONFIGURATION')).toBe(true);
    expect(isTextual('ELF')).toBe(false);
    expect(isTextual(null)).toBe(false);
  });
});
