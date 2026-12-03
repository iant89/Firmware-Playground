import { useEffect, useState } from 'react';
import { Badge, Button, Card, Checkbox, MessageStrip, Table, type TableColumn } from '@enterprise-ui/react';
import { formatBytes, formatTime } from '../lib/format';
import { useAnalysisContext } from '../analysis/useAnalysis';
import { REPORT_SECTIONS, phase9Api, phase9Urls, type ExportItem, type ExportKind } from '../lib/phase9Api';

const EXPORT_LABELS: Record<string, string> = {
  project: 'Project archive',
  binaries: 'Executables and libraries',
  tree: 'Files and folders',
};

/** Phase 9: the project report in four formats, both SBOMs, and archive exports (spec sections 43 and 44). */
export function ReportsView({ projectId }: { projectId: string }) {
  const [sections, setSections] = useState<Set<string>>(new Set(REPORT_SECTIONS.map((s) => s.id)));
  const chosen = sections.size === REPORT_SECTIONS.length ? undefined : [...sections];
  const toggle = (id: string, on: boolean) =>
    setSections((prev) => {
      const next = new Set(prev);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });

  return (
    <div className="fp-stack">
      <Card title="Report" subtitle="Firmware metadata, structures, files, executables, findings, components, vulnerabilities, jobs and tool versions">
        <div className="fp-stack">
          <div className="fp-form-row" role="group" aria-label="Report formats">
            <a className="fp-link" href={phase9Urls.report(projectId, 'html', chosen, false)} target="_blank" rel="noopener">
              Open HTML report
            </a>
            <a className="fp-link" href={phase9Urls.report(projectId, 'html', chosen)} download>
              HTML
            </a>
            <a className="fp-link" href={phase9Urls.report(projectId, 'pdf', chosen)} download>
              PDF
            </a>
            <a className="fp-link" href={phase9Urls.report(projectId, 'markdown', chosen)} download>
              Markdown
            </a>
            <a className="fp-link" href={phase9Urls.report(projectId, 'json', chosen)} download>
              JSON
            </a>
          </div>
          {sections.size === 0 && <MessageStrip tone="warning">Pick at least one section; with none, the report has every section.</MessageStrip>}
          <details>
            <summary>Sections ({sections.size} of {REPORT_SECTIONS.length})</summary>
            <div className="fp-report-sections">
              {REPORT_SECTIONS.map((s) => (
                <Checkbox key={s.id} label={s.label} checked={sections.has(s.id)} onChange={(c) => toggle(s.id, c)} />
              ))}
            </div>
          </details>
          <p className="fp-hint">Long lists are capped in the documents (for example 1,000 findings); the JSON report and the project archive say when, and the app has every item.</p>
        </div>
      </Card>
      <Card title="Software bill of materials" subtitle="Built from the component inventory on the Components tab">
        <div className="fp-form-row">
          <a className="fp-link" href={phase9Urls.sbom(projectId, 'cyclonedx')} download>
            CycloneDX 1.6 (JSON, with matched vulnerabilities)
          </a>
          <a className="fp-link" href={phase9Urls.sbom(projectId, 'spdx')} download>
            SPDX 2.3 (JSON)
          </a>
        </div>
      </Card>
      <ExportsCard projectId={projectId} />
    </div>
  );
}

function ExportsCard({ projectId }: { projectId: string }) {
  const { jobs } = useAnalysisContext();
  const [items, setItems] = useState<ExportItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<ExportKind | null>(null);
  const settled = jobs.filter((j) => j.tool === 'export-archive' && (j.status === 'complete' || j.status === 'failed')).length;
  const running = jobs.filter((j) => j.tool === 'export-archive' && (j.status === 'queued' || j.status === 'running')).length;

  useEffect(() => {
    let live = true;
    phase9Api
      .exports(projectId)
      .then((d) => live && (setItems(d), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, settled, running]);

  const start = async (kind: ExportKind) => {
    setBusy(kind);
    setError(null);
    try {
      await phase9Api.startExport(projectId, kind);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const columns: TableColumn<ExportItem>[] = [
    { id: 'kind', header: 'Export', rowHeader: true, cell: (e) => `${EXPORT_LABELS[e.kind] ?? e.kind}${e.kind === 'tree' && e.artifact_path ? `: ${e.artifact_path}` : ''}` },
    { id: 'started', header: 'Started', cell: (e) => formatTime(e.job.created_at) },
    {
      id: 'status',
      header: 'Status',
      cell: (e) =>
        e.job.status === 'complete' ? (
          e.available ? <Badge tone="success">Ready</Badge> : <Badge tone="neutral">Removed</Badge>
        ) : e.job.status === 'failed' ? (
          <Badge tone="error">Failed</Badge>
        ) : (
          <Badge tone="information">{e.job.status}</Badge>
        ),
    },
    { id: 'size', header: 'Size', align: 'end', cell: (e) => (e.size != null ? formatBytes(e.size) : '—') },
    {
      id: 'download',
      header: 'Download',
      wrap: true,
      cell: (e) =>
        e.available ? (
          <a className="fp-link" href={phase9Urls.exportDownload(projectId, e.job.id)} download>
            .tar.gz
          </a>
        ) : (
          <span className="fp-hint">{e.job.error ?? e.job.output ?? ''}</span>
        ),
    },
  ];

  return (
    <Card title="Archive exports" subtitle="gzip tar archives with a metadata manifest and SHA-256 checksums">
      <div className="fp-stack">
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        <div className="fp-form-row">
          <Button size="sm" variant="primary" loading={busy === 'project'} onClick={() => start('project')}>
            Export project archive
          </Button>
          <Button size="sm" variant="secondary" loading={busy === 'binaries'} onClick={() => start('binaries')}>
            Export executables and libraries
          </Button>
        </div>
        <p className="fp-hint">
          The project archive holds the original image, everything extracted, every analysis result, findings, annotations, the report and both SBOMs. To export one
          folder, filesystem or file, open it on the Files tab and use Export.
        </p>
        <Table columns={columns} data={items ?? []} loading={items == null} getRowId={(e) => e.job.id} caption="Exports" responsive="stack" emptyState="No exports yet." />
      </div>
    </Card>
  );
}
