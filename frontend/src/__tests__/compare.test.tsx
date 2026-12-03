import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { ThemeProvider } from '@enterprise-ui/react';
import type { ReactNode } from 'react';
import { parseRoute } from '../App';
import { diffRows, normalizeInstruction } from '../compare/diffLines';
import { FilesView, FindingsChanges } from '../compare/CompareViews';
import { ComparisonsPage } from '../compare/ComparisonsPage';
import { RegionMap } from '../compare/PairPanel';
import type { Comparison, FileEntry, Overview } from '../compare/compareApi';

const fetchMock = vi.fn();

function json(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));
}

function wrap(children: ReactNode) {
  return render(<ThemeProvider theme="dark">{children}</ThemeProvider>);
}

const comparison: Comparison = {
  id: 'cmp_1',
  name: 'v1 → v2',
  base: { project_id: 'p1', project: 'v1', firmware_id: 'f1', firmware: 'v1.bin', firmware_sha256: 'aa' },
  target: { project_id: 'p2', project: 'v2', firmware_id: 'f2', firmware: 'v2.bin', firmware_sha256: 'bb' },
  status: 'complete',
  job_id: 'job_1',
  engine_version: '1.0.0',
  config: {},
  inputs_digest: 'd',
  cached: false,
  summary: { files_added: 1, files_removed: 1, files_modified: 1, similarity: 0.9 },
  error: null,
  created_at: 0,
  started_at: 0,
  ended_at: 1,
  stale: false,
};

function entry(status: FileEntry['status'], path: string, extra: Partial<FileEntry> = {}): FileEntry {
  return {
    status, path, container: 'gzip › tar', kind: 'file', type_a: 'TEXT', type_b: 'TEXT', size_a: 10, size_b: 12, sha256_a: 'a', sha256_b: 'b',
    a_id: status === 'added' ? null : `a${path}`, b_id: status === 'removed' ? null : `b${path}`, changes: ['content'], container_entry: false, ...extra,
  }; // prettier-ignore
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
  // jsdom has no CSS.escape; the Select popup uses it to find options.
  if (!globalThis.CSS?.escape) vi.stubGlobal('CSS', { escape: (s: string) => s.replace(/[^\w-]/g, (c) => `\\${c}`) });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('routes', () => {
  it('parses comparison routes', () => {
    expect(parseRoute('#/compare')).toEqual({ name: 'compare', base: null });
    expect(parseRoute('#/compare?base=proj_1')).toEqual({ name: 'compare', base: 'proj_1' });
    expect(parseRoute('#/compare/cmp_9')).toEqual({ name: 'comparison', id: 'cmp_9' });
    expect(parseRoute('#/projects/proj_2')).toEqual({ name: 'project', id: 'proj_2' });
    expect(parseRoute('#/nonsense')).toEqual({ name: 'projects' });
  });
});

describe('line diff', () => {
  const keyed = (lines: string[]) => lines;
  it('aligns equal lines and pairs changes side by side', () => {
    const rows = diffRows(keyed(['push', 'mov a', 'call x', 'ret']), keyed(['push', 'mov b', 'call x', 'call y', 'ret']), (s) => s);
    expect(rows.map((r) => r.op)).toEqual(['equal', 'replace', 'equal', 'insert', 'equal']);
    expect(rows[1]).toEqual({ op: 'replace', a: 1, b: 1 });
    expect(rows[3]).toEqual({ op: 'insert', a: null, b: 3 });
  });

  it('handles empty sides', () => {
    expect(diffRows([], ['a'], (s) => s)).toEqual([{ op: 'insert', a: null, b: 0 }]);
    expect(diffRows(['a'], [], (s) => s)).toEqual([{ op: 'delete', a: 0, b: null }]);
    expect(diffRows([], [], (s) => s)).toEqual([]);
  });

  it('masks addresses so moved code compares equal', () => {
    expect(normalizeInstruction('call', '0x10b0')).toBe(normalizeInstruction('call', '0x10e0'));
    expect(normalizeInstruction('lea', 'rdi, [rip + 0xe8d]')).toBe(normalizeInstruction('lea', 'rdi, [rip + 0xf12]'));
    expect(normalizeInstruction('cmp', 'eax, 5')).not.toBe(normalizeInstruction('cmp', 'eax, 6'));
  });
});

describe('comparison views', () => {
  it('lists changed files with + − ~ markers and filters by status', async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url.includes('/files'))
        return json({
          total: 3,
          offset: 0,
          counts: { added: 1, removed: 1, modified: 1, moved: 0, metadata: 0, unchanged: 5 },
          items: [entry('added', '/usr/bin/new_service'), entry('removed', '/usr/bin/old_service'), entry('modified', '/etc/version')],
        });
      return json({}, 404);
    });
    wrap(<FilesView comparison={comparison} version={0} onFunctions={() => undefined} />);
    expect(await screen.findByText('/usr/bin/new_service')).toBeTruthy();
    const table = screen.getByRole('table', { name: 'Changed files' });
    expect(within(table).getAllByText('Added').length).toBe(1);
    expect(within(table).getByText('Removed')).toBeTruthy();
    const first = fetchMock.mock.calls[0][0] as string;
    expect(first).toContain('status=added%2Cremoved%2Cmodified%2Cmoved');
    fireEvent.click(screen.getByRole('button', { name: /Unchanged/ }));
    await waitFor(() => expect((fetchMock.mock.calls.at(-1)?.[0] as string) ?? '').toContain('unchanged'));
  });

  it('shows new and resolved findings', async () => {
    fetchMock.mockImplementation((url: string) =>
      json({
        total: 1,
        offset: 0,
        counts: {},
        items: [
          {
            artifact_id: 'x', source: 'config-analyzer', severity: 'CRITICAL', category: 'config:telnet', title: url.includes('resolved') ? 'Telnet service' : 'Account without a password',
            value: 'guest', location: {}, path: '/etc/passwd', container: 'tar', side: 'b',
          },
        ],
      }),
    ); // prettier-ignore
    const overview = {
      findings: {
        total_a: 3, total_b: 3, new_count: 1, resolved_count: 1, persisting: 2,
        by_severity_a: {}, by_severity_b: {}, new_by_severity: { CRITICAL: 1 }, resolved_by_severity: { CRITICAL: 1 },
      },
    } as unknown as Overview; // prettier-ignore
    wrap(<FindingsChanges comparison={comparison} overview={overview} />);
    expect(await screen.findByText('Account without a password')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /Gone from the target/ }));
    expect(await screen.findByText('Telnet service')).toBeTruthy();
  });

  it('starts a comparison from two projects', async () => {
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (url === '/api/projects')
        return json([
          { id: 'p1', name: 'v1', description: '', created_at: 0, firmware_artifact_id: 'f1' },
          { id: 'p2', name: 'v2', description: '', created_at: 0, firmware_artifact_id: 'f2' },
        ]);
      if (url.startsWith('/api/comparisons') && init?.method === 'POST') return json({ comparison: { ...comparison, id: 'cmp_new' }, job: null }, 202);
      if (url.startsWith('/api/comparisons')) return json([comparison]);
      return json({}, 404);
    });
    wrap(<ComparisonsPage initialBase="p1" />);
    expect(await screen.findByText('v1 → v2')).toBeTruthy();
    const target = screen.getByLabelText('Target (newer)');
    fireEvent.click(target);
    fireEvent.click(await screen.findByRole('option', { name: 'v2' }));
    fireEvent.click(screen.getByRole('button', { name: 'Compare' }));
    await waitFor(() => expect(window.location.hash).toBe('#/compare/cmp_new'));
    const post = fetchMock.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === 'POST');
    expect(JSON.parse((post?.[1] as RequestInit).body as string)).toEqual({ base_project_id: 'p1', target_project_id: 'p2' });
  });

  it('draws changed regions on both bars', () => {
    const { container } = wrap(
      <RegionMap
        sizeA={1000}
        sizeB={1100}
        regions={[
          { op: 'equal', a_offset: 0, a_size: 100, b_offset: 0, b_size: 100 },
          { op: 'insert', a_offset: 100, a_size: 0, b_offset: 100, b_size: 100 },
          { op: 'replace', a_offset: 500, a_size: 4, b_offset: 600, b_size: 4 },
        ]}
      />,
    );
    expect(container.querySelectorAll('.fp-regionmap-add').length).toBeGreaterThanOrEqual(1);
    expect(container.querySelectorAll('rect.fp-regionmap-rep').length).toBe(2);
    expect(screen.getByRole('img', { name: /2 changed regions/ })).toBeTruthy();
  });
});
