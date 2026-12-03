import { useEffect, useState } from 'react';
import { Badge, Button, Card, EmptyState, Input, MessageStrip, Select, Table, type TableColumn } from '@enterprise-ui/react';
import { api, type Project } from '../lib/api';
import { formatTime } from '../lib/format';
import { compareApi, percent, type Comparison } from './compareApi';

export function comparisonHref(id: string): string {
  return `#/compare/${encodeURIComponent(id)}`;
}

export function StatusBadge({ comparison }: { comparison: Comparison }) {
  if (comparison.status === 'complete' && comparison.stale) return <Badge tone="warning">Out of date</Badge>;
  const tone = comparison.status === 'complete' ? 'success' : comparison.status === 'failed' ? 'error' : 'information';
  const label = { complete: 'Complete', failed: 'Failed', queued: 'Queued', running: 'Running' }[comparison.status] ?? comparison.status;
  return <Badge tone={tone}>{label}</Badge>;
}

/** Firmware diff (spec section 23): every comparison, and a form to compare two projects. */
export function ComparisonsPage({ initialBase }: { initialBase?: string | null }) {
  const [projects, setProjects] = useState<Project[]>([]);
  const [items, setItems] = useState<Comparison[] | null>(null);
  const [baseId, setBaseId] = useState<string>(initialBase ?? '');
  const [targetId, setTargetId] = useState<string>('');
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.listProjects().then(setProjects, (e: Error) => setError(e.message));
    compareApi.list().then(setItems, (e: Error) => setError(e.message));
  }, []);

  const withFirmware = projects.filter((p) => p.firmware_artifact_id);
  const options = [{ value: '', label: 'Choose a project' }, ...withFirmware.map((p) => ({ value: p.id, label: p.name }))];

  const create = async () => {
    setBusy(true);
    setError(null);
    try {
      const { comparison } = await compareApi.create(baseId, targetId, name.trim() || undefined);
      window.location.hash = comparisonHref(comparison.id);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const columns: TableColumn<Comparison>[] = [
    {
      id: 'name',
      header: 'Comparison',
      rowHeader: true,
      wrap: true,
      cell: (c) => (
        <a className="fp-link" href={comparisonHref(c.id)}>
          {c.name}
        </a>
      ),
    },
    { id: 'base', header: 'Base (older)', wrap: true, cell: (c) => c.base.firmware ?? c.base.project ?? '—' },
    { id: 'target', header: 'Target (newer)', wrap: true, cell: (c) => c.target.firmware ?? c.target.project ?? '—' },
    { id: 'status', header: 'Status', cell: (c) => <StatusBadge comparison={c} /> },
    {
      id: 'files',
      header: 'Files',
      cell: (c) =>
        c.status === 'complete' ? (
          <span className="fp-mono">
            +{c.summary.files_added ?? 0} −{c.summary.files_removed ?? 0} ~{c.summary.files_modified ?? 0}
          </span>
        ) : (
          '—'
        ),
    },
    { id: 'similarity', header: 'Image similarity', cell: (c) => percent(c.summary.similarity) },
    { id: 'created', header: 'Created', cell: (c) => formatTime(c.created_at) },
  ];

  return (
    <div className="fp-stack">
      <Card title="Compare firmware" subtitle="Pick the older image as the base and the newer one as the target.">
        <div className="fp-stack">
          {error && <MessageStrip tone="error">{error}</MessageStrip>}
          {projects.length > 0 && withFirmware.length < 2 && (
            <MessageStrip tone="information">Upload firmware to at least two projects to compare them.</MessageStrip>
          )}
          <div className="fp-form-row">
            <Select label="Base (older)" value={baseId} onChange={(v) => setBaseId(v ?? '')} options={options} />
            <Select label="Target (newer)" value={targetId} onChange={(v) => setTargetId(v ?? '')} options={options} />
            <Input label="Name (optional)" value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
            <Button onClick={create} disabled={busy || !baseId || !targetId || baseId === targetId}>
              {busy ? 'Starting…' : 'Compare'}
            </Button>
          </div>
          {baseId && baseId === targetId && <p className="fp-hint">Choose two different projects.</p>}
        </div>
      </Card>
      <Card title="Comparisons" subtitle={items ? `${items.length} comparisons` : 'Loading…'}>
        {items && items.length === 0 ? (
          <EmptyState title="No comparisons yet" description="Compare two firmware projects to see what changed between them." headingLevel={3} size="sm" />
        ) : (
          <Table
            columns={columns}
            data={items ?? []}
            loading={items == null}
            getRowId={(c) => c.id}
            caption="Comparisons"
            hideCaption
            responsive="stack"
            onRowClick={(c) => (window.location.hash = comparisonHref(c.id))}
          />
        )}
      </Card>
    </div>
  );
}
