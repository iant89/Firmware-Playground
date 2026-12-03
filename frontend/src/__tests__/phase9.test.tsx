import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ThemeProvider } from '@enterprise-ui/react';
import type { ReactNode } from 'react';
import { AnalysisProvider } from '../analysis/useAnalysis';
import { ComponentsView } from '../sbom/ComponentsView';
import { ReportsView } from '../sbom/ReportsView';
import { cvssTone, phase9Urls, type Component, type Inventory, type Match } from '../lib/phase9Api';

const fetchMock = vi.fn();

function json(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));
}

function wrap(children: ReactNode) {
  return render(
    <ThemeProvider theme="light">
      <AnalysisProvider jobs={[]} version={0}>
        {children}
      </AnalysisProvider>
    </ThemeProvider>,
  );
}

const inventory: Inventory = {
  built_at: 1_700_000_000_000,
  matched_at: 1_700_000_000_500,
  digest: 'ab'.repeat(32),
  summary: { components: 2, with_cpe: 1, scanned: 9, scan_failed: 0, vulnerabilities: 1, matches: 1, feeds: 1 },
  job: null,
  feeds: 1,
};

const busybox: Component = {
  id: 'cmp_1', name: 'busybox', version: '1.24.1', product: 'busybox', kind: 'application', confidence: 'high',
  cpe: 'cpe:2.3:a:busybox:busybox:1.24.1:*:*:*:*:*:*:*', purl: 'pkg:generic/busybox@1.24.1', licenses: ['GPL-2.0'],
  primary_artifact_id: 'art_bb', methods: ['version-string', 'package-database'], paths: ['/bin/busybox'], vulnerabilities: 1, max_severity: 'HIGH',
}; // prettier-ignore

const vendor: Component = { ...busybox, id: 'cmp_2', name: 'vendor-tools', version: '3.1-2', product: null, cpe: null, purl: 'pkg:generic/vendor-tools@3.1-2', vulnerabilities: 0, max_severity: null, methods: ['package-database'] };

const match: Match = {
  component_id: 'cmp_1', component: 'busybox', version: '1.24.1', primary_artifact_id: 'art_bb', range: '< 1.30.0', criteria: 'cpe:2.3:a:busybox:busybox:*',
  vulnerability: { cve: 'CVE-2099-0001', summary: 'A test issue <b>bold</b>.', severity: 'HIGH', score: 7.5, vector: null, published: null, modified: null, cwes: [], references: [], feed_id: 'feed_1' },
}; // prettier-ignore

function routes(url: string) {
  if (url.startsWith('/api/projects/p1/inventory')) return json(inventory);
  if (url === '/api/vulnerabilities/feeds') return json([{ id: 'feed_1', name: 'nvd-2024.json.gz', format: 'nvd-2.0', sha256: 'x', total: 10, kept: 4, stored: 4, imported_at: 0, details: {} }]);
  if (url.startsWith('/api/projects/p1/vulnerabilities')) return json({ total: 1, by_severity: { HIGH: 1 }, items: [match] });
  if (url.startsWith('/api/projects/p1/components/cmp_1'))
    return json({ component: busybox, evidence: [{ method: 'version-string', artifact_id: 'art_bb', path: '/bin/busybox', detail: 'BusyBox v1.24.1', offset: 4096 }], evidence_total: 1, hashes: [], packages: ['busybox'], matches: [match] });
  if (url.startsWith('/api/projects/p1/components')) return json({ total: 2, items: [busybox, vendor] });
  return json({ detail: `unexpected ${url}` }, 404);
}

beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockImplementation((url: string) => routes(url));
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('phase 9 helpers', () => {
  it('builds download links and tones', () => {
    expect(phase9Urls.report('p 1', 'pdf', ['firmware', 'components'])).toBe('/api/projects/p%201/report?format=pdf&sections=firmware%2Ccomponents');
    expect(phase9Urls.report('p1', 'html', undefined, false)).toBe('/api/projects/p1/report?format=html&download=false');
    expect(phase9Urls.sbom('p1', 'spdx')).toBe('/api/projects/p1/sbom?format=spdx');
    expect(cvssTone('CRITICAL')).toBe('error');
    expect(cvssTone('medium')).toBe('warning');
    expect(cvssTone(null)).toBe('neutral');
  });
});

describe('ComponentsView', () => {
  it('shows components, matches and a component with its evidence', async () => {
    const onOpen = vi.fn();
    wrap(<ComponentsView projectId="p1" onOpen={onOpen} />);
    expect(await screen.findByRole('button', { name: 'vendor-tools' })).toBeTruthy();
    expect(screen.getAllByText('CVE-2099-0001')[0].closest('a')?.getAttribute('href')).toBe('https://nvd.nist.gov/vuln/detail/CVE-2099-0001');
    // Summaries are text, never markup.
    expect(screen.getAllByText('A test issue <b>bold</b>.').length).toBeGreaterThan(0);
    expect(screen.getByText('Download CycloneDX SBOM').getAttribute('href')).toBe('/api/projects/p1/sbom?format=cyclonedx');
    fireEvent.click(screen.getAllByRole('button', { name: 'busybox' })[0]);
    expect(await screen.findByText('Evidence (1)')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '/bin/busybox' }));
    expect(onOpen).toHaveBeenCalledWith('art_bb', { view: 'hex', offset: 4096, length: 15 });
    expect(screen.getByText('nvd-2024.json.gz')).toBeTruthy();
  });

  it('opens a component named by a finding', async () => {
    wrap(<ComponentsView projectId="p1" onOpen={vi.fn()} focus={{ componentId: 'cmp_1', nonce: 1 }} />);
    expect(await screen.findByText('Evidence (1)')).toBeTruthy();
  });

  it('asks for an inventory when none exists', async () => {
    fetchMock.mockImplementation((url: string) => (url.startsWith('/api/projects/p1/inventory') ? json({ ...inventory, built_at: null, feeds: 0 }) : url === '/api/vulnerabilities/feeds' ? json([]) : routes(url)));
    wrap(<ComponentsView projectId="p1" onOpen={vi.fn()} />);
    expect(await screen.findByRole('button', { name: 'Build inventory' })).toBeTruthy();
    expect(screen.queryByText('Components')).toBeNull();
    fetchMock.mockImplementationOnce(() => json({ id: 'job_1' }, 202));
    fireEvent.click(screen.getByRole('button', { name: 'Build inventory' }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([u, init]) => u === '/api/projects/p1/inventory' && init?.method === 'POST')).toBe(true));
  });
});

describe('ReportsView', () => {
  it('links every report format and starts an export', async () => {
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (url === '/api/projects/p1/exports' && init?.method === 'POST') return json({ id: 'job_9' }, 202);
      if (url === '/api/projects/p1/exports')
        return json([{ job: { id: 'job_8', status: 'complete', created_at: 0, output: 'ok', error: null }, kind: 'project', artifact_id: 'a', artifact_path: '/fw.bin', size: 2048, available: true }]);
      return json({}, 404);
    });
    wrap(<ReportsView projectId="p1" />);
    expect(screen.getByText('PDF').getAttribute('href')).toBe('/api/projects/p1/report?format=pdf');
    expect(screen.getByText('SPDX 2.3 (JSON)').getAttribute('href')).toBe('/api/projects/p1/sbom?format=spdx');
    expect((await screen.findByText('.tar.gz')).getAttribute('href')).toBe('/api/projects/p1/exports/job_8/download');
    fireEvent.click(screen.getByRole('checkbox', { name: 'Strings' }));
    expect(screen.getByText('JSON').getAttribute('href')).toContain('sections=firmware%2Cstructures');
    expect(screen.getByText('JSON').getAttribute('href')).not.toContain('strings');
    fireEvent.click(screen.getByRole('button', { name: 'Export project archive' }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([u, init]) => u === '/api/projects/p1/exports' && init?.method === 'POST' && String(init.body).includes('"project"'))).toBe(true));
  });
});
