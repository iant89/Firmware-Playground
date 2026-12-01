import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ThemeProvider } from '@enterprise-ui/react';
import { HexViewer } from '../analysis/HexViewer';
import { StringsView } from '../analysis/StringsView';
import { EntropyChart } from '../analysis/EntropyView';
import { AnalysisProvider } from '../analysis/useAnalysis';
import type { EntropyData } from '../lib/api';

const fetchMock = vi.fn();
const bytes = new Uint8Array(64);
bytes.set([0x27, 0x05, 0x19, 0x56], 0);
bytes.set(new TextEncoder().encode('MIPS'), 0x20);

function json(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('HexViewer', () => {
  beforeEach(() => {
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (url.includes('/content')) return Promise.resolve(new Response(bytes, { status: 200, headers: { 'x-total-size': '64' } }));
      if (url.includes('/boundaries')) return json([{ offset: 0, size: 32, label: 'uImage header', kind: 'structure', source: 'layout' }]);
      if (url.includes('/annotations') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body));
        return json({ id: 'ann_1', artifact_id: 'art_1', created_at: 0, updated_at: 0, note: '', color: null, ...body }, 201);
      }
      if (url.includes('/annotations')) return json([]);
      if (url.includes('/search')) return json({ pattern_hex: '4d 49 50 53', matches: [0x20], truncated: false, next_start: null });
      return json({ detail: 'not found' }, 404);
    });
  });

  it('shows addresses, bytes and ASCII, and decodes the bytes at the cursor', async () => {
    render(
      <ThemeProvider theme="dark">
        <HexViewer projectId="p" artifactId="art_1" name="fw.bin" size={64} />
      </ThemeProvider>,
    );
    const grid = await screen.findByRole('grid', { name: 'Hex view of fw.bin' });
    await waitFor(() => expect(grid.textContent).toContain('27051956'));
    await waitFor(() => expect(grid.textContent).toContain('MIPS'));
    expect(grid.textContent).toContain('00000020');
    // Big endian uint32 of 27 05 19 56 is the uImage magic.
    fireEvent.click(screen.getByRole('button', { name: 'Big endian' }));
    await waitFor(() => expect(screen.getByText('0x27051956')).toBeTruthy());
    expect(screen.getByText(/in uImage header/)).toBeTruthy();
  });

  it('jumps to an offset, searches and bookmarks', async () => {
    render(
      <ThemeProvider theme="dark">
        <HexViewer projectId="p" artifactId="art_1" name="fw.bin" size={64} />
      </ThemeProvider>,
    );
    await screen.findByRole('grid');
    fireEvent.change(screen.getByLabelText('Jump to offset'), { target: { value: '0x99' } });
    fireEvent.click(screen.getByRole('button', { name: 'Go' }));
    expect(await screen.findByText(/Enter an offset from 0/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Jump to offset'), { target: { value: '0x20' } });
    fireEvent.click(screen.getByRole('button', { name: 'Go' }));
    await waitFor(() => expect(screen.getByText(/Cursor 0x00000020/)).toBeTruthy());

    fireEvent.change(screen.getByLabelText('Pattern'), { target: { value: '4d495053' } });
    fireEvent.click(screen.getByRole('button', { name: 'Find' }));
    expect(await screen.findByText(/Match 1 of 1 at 0x00000020/)).toBeTruthy();
    expect(fetchMock.mock.calls.some(([u]) => String(u).includes('pattern=4d495053') && String(u).includes('mode=hex'))).toBe(true);

    fireEvent.change(screen.getByLabelText('Label'), { target: { value: 'arch name' } });
    fireEvent.click(screen.getByRole('button', { name: 'Annotate selection' }));
    expect(await screen.findByText('arch name')).toBeTruthy();
    const post = fetchMock.mock.calls.find(([u, i]) => String(u).includes('/annotations') && i?.method === 'POST');
    expect(JSON.parse(String(post![1].body))).toMatchObject({ kind: 'annotation', offset: 0x20, length: 4, label: 'arch name' });
  });
});

describe('StringsView', () => {
  it('offers to run the analyzer when there is no result, then posts the configuration', async () => {
    fetchMock.mockImplementation((_url: string, init?: RequestInit) => {
      if (init?.method === 'POST') return json({ id: 'job_1', tool: 'analyze-artifact', status: 'queued', artifact_id: 'art_1', logs: [], progress: 0, created_at: 0 }, 202);
      return json({ detail: 'no strings result for this artifact' }, 404);
    });
    render(
      <ThemeProvider theme="dark">
        <AnalysisProvider jobs={[]} version={0}>
          <StringsView projectId="p" artifactId="art_1" onJump={() => undefined} />
        </AnalysisProvider>
      </ThemeProvider>,
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Run strings' }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([, i]) => i?.method === 'POST')).toBe(true));
    const [, init] = fetchMock.mock.calls.find(([, i]) => i?.method === 'POST')!;
    expect(JSON.parse(String(init.body))).toEqual({ analyzers: ['strings'], config: { strings: { min_length: 4 } }, force: false });
  });

  it('lists findings and strings from a result', async () => {
    fetchMock.mockImplementation((url: string) => {
      if (url.includes('/analysis/strings'))
        return json({
          result: { id: 'res_1', analyzer: 'strings', status: 'complete', stale: false, cached: false, config: {}, started_at: 0, ended_at: 1, summary: {} },
          data: {
            size: 10, min_length: 4, total: 1, stored: 1, truncated: false, counts: { password: 1 }, encodings: { ascii: 1 },
            category_labels: { password: 'Possible password' },
            findings: [{ category: 'password', title: 'Possible credential', severity: 'warning', value: 'password=admin', offset: 16, count: 1 }],
          },
        });
      if (url.includes('/strings'))
        return json({
          total: 1, stored: 1, truncated: false, matched: 1, offset: 0, counts: {}, encodings: {}, category_labels: { password: 'Possible password' }, min_length: 4,
          items: [{ offset: 16, encoding: 'ascii', length: 14, size: 14, value: '<b>password=admin</b>', categories: ['password'], section: null }],
        });
      return json({}, 404);
    });
    const onJump = vi.fn();
    const { container } = render(
      <ThemeProvider theme="dark">
        <AnalysisProvider jobs={[]} version={0}>
          <StringsView projectId="p" artifactId="art_1" onJump={onJump} />
        </AnalysisProvider>
      </ThemeProvider>,
    );
    expect(await screen.findByText('Possible credential')).toBeTruthy();
    expect(await screen.findByText('<b>password=admin</b>')).toBeTruthy();
    expect(container.querySelector('b')).toBeNull();
    fireEvent.click(screen.getAllByRole('button', { name: '0x00000010' })[0]);
    expect(onJump).toHaveBeenCalledWith(16);
  });
});

describe('EntropyChart', () => {
  it('jumps to the window under the click', () => {
    const data: EntropyData = {
      size: 4096 * 4, window: 4096, requested_window: 4096, overall: 4, points: [0, 0.5, 1, 0.2],
      regions: [{ offset: 0, size: 16384, class: 'code', mean: 0.4, max: 1 }], classes: [], stats: { min: 0, max: 1, mean: 0.4, high_fraction: 0.25 },
    };
    const onSelect = vi.fn();
    render(<EntropyChart data={data} onSelect={onSelect} />);
    const svg = screen.getByRole('img', { name: /Entropy by offset/ });
    svg.getBoundingClientRect = () => ({ left: 0, top: 0, width: 800, height: 178, right: 800, bottom: 178, x: 0, y: 0, toJSON: () => ({}) });
    fireEvent.click(svg, { clientX: 450, clientY: 10 });
    expect(onSelect).toHaveBeenCalledWith(2 * 4096);
  });
});
