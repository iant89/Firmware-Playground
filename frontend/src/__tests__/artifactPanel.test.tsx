import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { ThemeProvider } from '@enterprise-ui/react';
import { ArtifactPanel } from '../discovery/ArtifactPanel';

const fetchMock = vi.fn();

const detail = {
  artifact: {
    id: 'art_html',
    project_id: 'proj_1',
    parent_id: 'art_dir',
    kind: 'file',
    file_type: 'TEXT',
    name: 'index.html',
    path: '/www/index.html',
    offset: null,
    source_size: null,
    size: 40,
    depth: 2,
    has_content: true,
    extraction_id: 'ext_1',
    mime: 'text/plain',
    entropy: 4.2,
    hashes: { md5: 'm', sha1: 's1', sha256: 's256' },
    architecture: null,
    detection: null,
    details: { mode: 0o644, path_sanitized: true, original_path: '../../www/index.html' },
    created_at: 0,
    analysis_status: 'complete',
    child_count: 0,
  },
  ancestors: [
    { id: 'art_fw', name: 'router.bin', kind: 'firmware', path: '/router.bin' },
    { id: 'art_dir', name: 'www', kind: 'directory', path: '/www' },
  ],
  extraction: {
    id: 'ext_1',
    project_id: 'proj_1',
    job_id: 'job_1',
    parent_artifact_id: 'art_fw',
    format: 'squashfs',
    tool: 'PySquashfsImage',
    tool_version: 'PySquashfsImage 0.9.0',
    status: 'complete',
    error: null,
    source_offset: 0,
    source_size: 782,
    depth: 1,
    generated_count: 14,
    started_at: 0,
    ended_at: 1,
    details: {},
  },
  relationships: [
    {
      id: 1,
      kind: 'EXTRACTED_FROM',
      source: { id: 'art_html', name: 'index.html', kind: 'file', path: '/www/index.html' },
      target: { id: 'art_fw', name: 'router.bin', kind: 'firmware', path: '/router.bin' },
      details: {},
    },
  ],
  relationships_truncated: false,
};

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
  fetchMock.mockImplementation((url: string) => {
    if (url.includes('/content')) {
      const body = new TextEncoder().encode('<script>window.pwned = 1</script><b>x</b>');
      return Promise.resolve(new Response(body, { status: 200, headers: { 'x-total-size': '40' } }));
    }
    return Promise.resolve(new Response(JSON.stringify(detail), { status: 200 }));
  });
});

afterEach(() => vi.unstubAllGlobals());

describe('ArtifactPanel', () => {
  it('shows metadata, provenance and a text preview that is never rendered as markup', async () => {
    const { container } = render(
      <ThemeProvider theme="dark">
        <ArtifactPanel projectId="proj_1" artifactId="art_html" onNavigate={() => undefined} />
      </ThemeProvider>,
    );
    await screen.findByText('PySquashfsImage (PySquashfsImage 0.9.0)');
    expect(screen.getByText('-rw-r--r--')).toBeTruthy();
    expect(screen.getByText(/tried to leave the archive/)).toBeTruthy();
    const preview = await screen.findByLabelText('index.html preview');
    await waitFor(() => expect(preview.textContent).toContain('<script>window.pwned = 1</script>'));
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('pre b')).toBeNull();
  });
});
