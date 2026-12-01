import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { ThemeProvider } from '@enterprise-ui/react';
import type { ReactNode } from 'react';
import { AnalysisProvider } from '../analysis/useAnalysis';
import { ArtifactAnalysis } from '../analysis/ArtifactAnalysis';
import { FindingsView, SearchView } from '../intel/ProjectIntel';
import { GraphView } from '../intel/GraphView';
import { intelApi, type Artifact, type GraphEdge, type GraphNode, type ProjectFinding } from '../lib/api';
import { edgePath, layoutGraph, matchNodes } from '../lib/graphLayout';
import { hexAddress, tabFor } from '../lib/navigation';

const fetchMock = vi.fn();

function json(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));
}

function wrap(children: ReactNode) {
  return render(
    <ThemeProvider theme="dark">
      <AnalysisProvider jobs={[]} version={0}>
        {children}
      </AnalysisProvider>
    </ThemeProvider>,
  );
}

const ref = (id: string, path: string) => ({ id, name: path.split('/').pop() ?? path, kind: 'file', path });

function finding(id: number, severity: ProjectFinding['severity'], title: string, extra: Partial<ProjectFinding> = {}): ProjectFinding {
  return {
    id, artifact: ref(`art_${id}`, `/etc/f${id}`), source: 'config-analyzer', severity, category: 'config:x', title, description: 'Why it matters',
    value: 'evidence', offset: null, length: null, location: { view: 'config', line: 3 }, details: {}, created_at: 0, ...extra,
  }; // prettier-ignore
}

function node(id: string, extra: Partial<GraphNode> = {}): GraphNode {
  return { id, kind: 'artifact', label: id, artifact_id: id, artifact_kind: 'file', file_type: 'ELF', path: `/${id}`, address: null, findings: 0, severity: null, expandable: false, collapsed: 0, ...extra };
}

const edge = (source: string, target: string, kind = 'CONTAINS'): GraphEdge => ({ source, target, kind, label: null });

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('navigation', () => {
  it('picks the tab a location opens', () => {
    const all = (t: string) => ['details', 'hex', 'code', 'config', 'web', 'yara', 'strings', 'elf'].includes(t);
    expect(tabFor(null, all)).toBe('details');
    expect(tabFor({ view: 'strings', offset: 10 }, all)).toBe('hex');
    expect(tabFor({ view: 'strings' }, all)).toBe('strings');
    expect(tabFor({ view: 'code', address: 4096 }, all)).toBe('code');
    expect(tabFor({ view: 'config', line: 2 }, all)).toBe('config');
    expect(tabFor({ view: 'web', endpoint: '/x' }, (t) => t === 'details')).toBe('details');
    expect(tabFor({ view: 'yara', offset: 5 }, (t) => t === 'details' || t === 'hex')).toBe('hex');
    expect(hexAddress(4096)).toBe('0x1000');
    expect(hexAddress(null)).toBeNull();
  });

  it('sends list filters as repeated query parameters', async () => {
    fetchMock.mockImplementation(() => json({ total: 0, offset: 0, items: [], by_severity: {}, by_source: {} }));
    await intelApi.findings('p', { severity: ['CRITICAL', 'WARNING'], q: 'telnet' });
    const url = new URL(fetchMock.mock.calls[0][0] as string, 'http://x');
    expect(url.searchParams.getAll('severity')).toEqual(['CRITICAL', 'WARNING']);
    expect(url.searchParams.get('q')).toBe('telnet');
  });
});

describe('graph layout', () => {
  it('layers containment left to right and functions by calls', () => {
    const nodes = [
      node('fw', { file_type: 'FIRMWARE' }),
      node('fs', { file_type: 'FILESYSTEM' }),
      node('httpd'),
      node('libc'),
      node('fn:main', { kind: 'function', label: 'main' }),
      node('fn:login', { kind: 'function', label: 'login' }),
      node('fn:auth', { kind: 'function', label: 'authenticate' }),
      node('rule:X', { kind: 'rule' }),
    ];
    const edges = [
      edge('fw', 'fs'),
      edge('fs', 'httpd'),
      edge('fs', 'libc'),
      edge('httpd', 'libc', 'DEPENDS_ON'),
      edge('httpd', 'fn:main', 'CONTAINS_FUNCTION'),
      edge('httpd', 'fn:login', 'CONTAINS_FUNCTION'),
      edge('httpd', 'fn:auth', 'CONTAINS_FUNCTION'),
      edge('fn:main', 'fn:login', 'CALLS'),
      edge('fn:login', 'fn:auth', 'CALLS'),
      edge('fn:auth', 'fn:main', 'CALLS'), // a cycle must not loop forever
      edge('httpd', 'rule:X', 'MATCHES'),
    ];
    const layout = layoutGraph(nodes, edges);
    const layer = (id: string) => layout.byId.get(id)?.layer;
    expect([layer('fw'), layer('fs'), layer('httpd')]).toEqual([0, 1, 2]);
    expect(layer('fn:login')).toBeGreaterThan(layer('fn:main') ?? 0);
    expect(layer('fn:auth')).toBeGreaterThan(layer('fn:login') ?? 0);
    expect(layer('rule:X')).toBe(3);
    // No two nodes overlap.
    const spots = new Set(layout.nodes.map((n) => `${n.x},${n.y}`));
    expect(spots.size).toBe(nodes.length);
    expect(edgePath(layout.byId.get('fw')!, layout.byId.get('fs')!)).toMatch(/^M\d+/);
    expect(matchNodes(nodes, 'AUTH')).toEqual(['fn:auth']);
    expect(matchNodes(nodes, '  ')).toEqual([]);
  });
});

describe('findings view', () => {
  it('lists findings most severe first and opens the artifact at the finding', async () => {
    const items = [finding(1, 'CRITICAL', 'Telnet service'), finding(2, 'INFORMATION', 'Hardcoded IP address', { location: { view: 'strings', offset: 64 } })];
    fetchMock.mockImplementation((url: string) => {
      const u = new URL(url, 'http://x');
      const sev = u.searchParams.getAll('severity');
      const list = sev.length ? items.filter((f) => sev.includes(f.severity)) : items;
      return json({ total: list.length, offset: 0, items: list, by_severity: { CRITICAL: 1, INFORMATION: 1 }, by_source: { 'config-analyzer': 2 } });
    });
    const onOpen = vi.fn();
    wrap(<FindingsView projectId="p" onOpen={onOpen} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Telnet service' }));
    expect(onOpen).toHaveBeenCalledWith('art_1', { view: 'config', line: 3 });
    fireEvent.click(screen.getByRole('button', { name: /Critical \(1\)/ }));
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Hardcoded IP address' })).toBeNull());
    const last = new URL(fetchMock.mock.calls.at(-1)?.[0] as string, 'http://x');
    expect(last.searchParams.getAll('severity')).toEqual(['CRITICAL']);
  });
});

describe('search view', () => {
  it('groups hits and opens the matching artifact and view', async () => {
    fetchMock.mockImplementation(() =>
      json({
        query: 'telnet',
        groups: [
          { kind: 'endpoint', label: 'Web endpoints', total: 1, hits: [{ kind: 'endpoint', text: '/goform/telnetEnable', context: 'script', artifact: ref('art_www', '/www'), location: { view: 'web', endpoint: '/goform/telnetEnable' }, severity: null }] },
          { kind: 'finding', label: 'Findings', total: 3, hits: [{ kind: 'finding', text: 'Telnet service: telnetd -l /bin/sh', context: 'config-analyzer', artifact: ref('art_rc', '/etc/init.d/rcS'), location: { view: 'config', line: 3 }, severity: 'CRITICAL' }] },
        ],
      }),
    );
    const onOpen = vi.fn();
    wrap(<SearchView projectId="p" onOpen={onOpen} />);
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'telnet' } });
    fireEvent.click(screen.getByRole('button', { name: 'Search' }));
    expect(await screen.findByText('Web endpoints')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '/goform/telnetEnable' }));
    expect(onOpen).toHaveBeenCalledWith('art_www', { view: 'web', endpoint: '/goform/telnetEnable' });
    expect(screen.getByRole('button', { name: 'Show up to 200' })).toBeTruthy();
  });
});

describe('graph view', () => {
  it('draws nodes, inspects relationships and re-centres on double click', async () => {
    const overview = {
      nodes: [node('fw', { file_type: 'FIRMWARE', label: 'router.bin' }), node('httpd', { label: 'httpd', findings: 2, severity: 'WARNING' }), node('libc', { label: 'libc.so' })],
      edges: [edge('fw', 'httpd'), edge('fw', 'libc'), edge('httpd', 'libc', 'DEPENDS_ON')],
      focus: null, truncated: false, kinds: ['CONTAINS', 'DEPENDS_ON', 'CALLS'],
    }; // prettier-ignore
    const focused = {
      nodes: [node('httpd', { label: 'httpd' }), node('fn:main', { kind: 'function', label: 'main', artifact_id: 'httpd', address: 4096 })],
      edges: [edge('httpd', 'fn:main', 'CONTAINS_FUNCTION')],
      focus: 'httpd', truncated: false, kinds: ['CONTAINS', 'CONTAINS_FUNCTION'],
    }; // prettier-ignore
    fetchMock.mockImplementation((url: string) => json(new URL(url, 'http://x').searchParams.get('focus') ? focused : overview));
    const onOpen = vi.fn();
    wrap(<GraphView projectId="p" onOpen={onOpen} />);
    const httpd = await screen.findByRole('button', { name: /ELF httpd, 2 findings/ });
    fireEvent.click(httpd);
    const inspector = screen.getByRole('complementary', { name: 'Selected node' });
    expect(within(inspector).getByRole('button', { name: 'libc.so' })).toBeTruthy();
    fireEvent.click(within(inspector).getByRole('button', { name: 'Open artifact' }));
    expect(onOpen).toHaveBeenCalledWith('httpd', null);
    // Filtering a relationship kind hides its edges.
    expect(document.querySelectorAll('.fp-edge-depends_on.fp-graph-edge')).toHaveLength(1);
    fireEvent.click(screen.getByRole('checkbox', { name: 'Depends on' }));
    expect(document.querySelectorAll('.fp-edge-depends_on.fp-graph-edge')).toHaveLength(0);
    fireEvent.doubleClick(httpd);
    const main = await screen.findByRole('button', { name: /Function main/ });
    fireEvent.doubleClick(main);
    expect(onOpen).toHaveBeenCalledWith('httpd', { view: 'code', address: 4096 });
    fireEvent.click(screen.getByRole('button', { name: '← Back' }));
    expect(await screen.findByRole('button', { name: /ELF httpd, 2 findings/ })).toBeTruthy();
  });
});

describe('artifact views', () => {
  const artifact: Artifact = {
    id: 'art_rc', project_id: 'p', parent_id: 'art_fs', kind: 'file', file_type: 'SCRIPT', name: 'rcS', path: '/etc/init.d/rcS', offset: null, source_size: null,
    size: 40, depth: 2, has_content: true, extraction_id: null, mime: 'text/plain', entropy: 4, hashes: null, architecture: null, detection: null, details: {},
    created_at: 0, analysis_status: 'complete',
  }; // prettier-ignore
  const result = { id: 'res_1', artifact_id: 'art_rc', job_id: null, analyzer: 'config-analyzer', analyzer_version: '1.0.0', tool: 'config-analyzer', tool_version: 'builtin',
    config: { format: 'init-script' }, input_sha256: 'a'.repeat(64), cache_key: 'b'.repeat(64), status: 'complete', error: null, exit_code: 0, output_hash: null,
    cached: false, started_at: 0, ended_at: 1, summary: {}, stale: false }; // prettier-ignore

  it('opens the configuration view at a finding location', async () => {
    fetchMock.mockImplementation((url: string) => {
      const p = new URL(url, 'http://x').pathname;
      if (p.endsWith('/analysis/config-analyzer'))
        return json({
          result,
          data: {
            format: 'init-script', title: 'Init script', columns: ['line', 'command', 'services'], notes: [], truncated: false,
            records: [{ line: 2, command: 'mount -t proc proc /proc', services: '' }, { line: 3, command: 'telnetd -l /bin/sh &', services: 'telnetd' }],
            findings: [{ severity: 'CRITICAL', category: 'config:service:telnetd', title: 'Telnet service', description: 'No password.', value: 'telnetd -l /bin/sh &', line: 3 }],
          },
        }); // prettier-ignore
      return json({ detail: 'none' }, 404);
    });
    wrap(<ArtifactAnalysis projectId="p" artifact={artifact} details={<p>details</p>} location={{ view: 'config', line: 3 }} locationNonce={1} />);
    expect((await screen.findAllByText('telnetd -l /bin/sh &')).length).toBeGreaterThan(0);
    expect(screen.getByRole('tab', { name: 'Config' }).getAttribute('aria-selected')).toBe('true');
    expect(screen.getByText('Telnet service')).toBeTruthy();
  });

  it('shows the web application tab for a directory without content', async () => {
    fetchMock.mockImplementation((url: string) => {
      const p = new URL(url, 'http://x').pathname;
      if (p.endsWith('/analysis/web-analyzer'))
        return json({
          result: { ...result, analyzer: 'web-analyzer' },
          data: {
            roots: ['/www'], counts: { pages: 2, javascript: 1, endpoints: 1 }, files: { pages: ['/www/index.html'] }, notes: [], truncated: false, servers: [],
            endpoints: [{ path: '/cgi-bin/login.cgi', kinds: ['form'], methods: ['POST'], sources: ['/www/index.html'], flag: 'Authentication endpoint' }],
            findings: [],
          },
        }); // prettier-ignore
      return json({ detail: 'none' }, 404);
    });
    const dir = { ...artifact, id: 'art_www', kind: 'directory', file_type: 'DIRECTORY', name: 'www', path: '/www', has_content: false };
    wrap(<ArtifactAnalysis projectId="p" artifact={dir} details={<p>details</p>} location={{ view: 'web', endpoint: '/cgi-bin/login.cgi' }} locationNonce={2} />);
    expect(await screen.findByText('/cgi-bin/login.cgi')).toBeTruthy();
    expect(screen.queryByRole('tab', { name: 'Hex' })).toBeNull();
    expect(screen.getByRole('tab', { name: 'Web app' }).getAttribute('aria-selected')).toBe('true');
  });
});
