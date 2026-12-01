import { useEffect, useMemo, useState } from 'react';
import { Badge, Card, EmptyState, MessageStrip, SearchField, Table, type TableColumn } from '@enterprise-ui/react';
import { analysisApi, type ProjectAnalysisRow } from '../lib/api';
import { formatBytes } from '../lib/format';
import { useAnalysisContext } from './useAnalysis';

interface ElfSummary {
  architecture?: string;
  bits?: number;
  type?: string;
  abi?: string;
  stripped?: boolean;
  dependencies?: string[];
  interpreter?: string | null;
}

/** Every ELF binary in the project with the ELF analyzer's summary. Click a path to open it in the Files tab. */
export function BinariesView({ projectId, onOpen }: { projectId: string; onOpen: (artifactId: string) => void }) {
  const { version } = useAnalysisContext();
  const [rows, setRows] = useState<ProjectAnalysisRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState('');

  useEffect(() => {
    let live = true;
    analysisApi
      .listProjectAnalysis(projectId, 'elf-analyzer')
      .then((r) => live && setRows(r))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, version]);

  const shown = useMemo(() => {
    const needle = filter.toLowerCase();
    return (rows ?? []).filter((r) => !needle || r.artifact.path.toLowerCase().includes(needle) || JSON.stringify(r.result.summary).toLowerCase().includes(needle));
  }, [rows, filter]);

  const arches = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of rows ?? []) {
      const arch = (r.result.summary as ElfSummary).architecture ?? 'unknown';
      counts.set(arch, (counts.get(arch) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, [rows]);

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (rows && rows.length === 0) {
    return (
      <EmptyState
        title="No ELF binaries analysed yet"
        description="The ELF analyzer runs on every extracted ELF file after discovery. Progress shows under Analysis jobs on the Overview tab."
        headingLevel={3}
      />
    );
  }

  const columns: TableColumn<ProjectAnalysisRow>[] = [
    {
      id: 'path',
      header: 'Path',
      rowHeader: true,
      wrap: true,
      cell: (r) => (
        <button type="button" className="fp-link fp-mono" onClick={() => onOpen(r.artifact.id)}>
          {r.artifact.path}
        </button>
      ),
    },
    { id: 'arch', header: 'Architecture', cell: (r) => (r.result.summary as ElfSummary).architecture ?? '—' },
    { id: 'abi', header: 'ABI', cell: (r) => (r.result.summary as ElfSummary).abi ?? '—' },
    { id: 'type', header: 'Type', cell: (r) => (r.result.summary as ElfSummary).type ?? '—' },
    {
      id: 'stripped',
      header: 'Stripped',
      cell: (r) => {
        const s = (r.result.summary as ElfSummary).stripped;
        return s == null ? '—' : s ? 'Yes' : 'No';
      },
    },
    { id: 'size', header: 'Size', align: 'end', cell: (r) => formatBytes(r.size) },
    { id: 'deps', header: 'Dependencies', wrap: true, cell: (r) => ((r.result.summary as ElfSummary).dependencies ?? []).join(', ') || '—' },
    {
      id: 'status',
      header: 'Analysis',
      cell: (r) => (
        <Badge tone={r.result.status === 'complete' ? (r.result.stale ? 'warning' : 'success') : 'error'}>
          {r.result.status === 'complete' ? (r.result.stale ? 'stale' : 'complete') : 'failed'}
        </Badge>
      ),
    },
  ];

  return (
    <Card
      title="ELF binaries"
      subtitle={rows ? `${rows.length.toLocaleString()} binaries: ${arches.map(([a, n]) => `${n} ${a}`).join(', ')}` : 'Loading…'}
    >
      <div className="fp-stack">
        <SearchField label="Filter by path, architecture or library" size="sm" value={filter} onChange={setFilter} onClear={() => setFilter('')} />
        <Table
          columns={columns}
          data={shown}
          loading={rows == null}
          getRowId={(r) => r.result.id}
          caption="ELF binaries"
          responsive="stack"
          maxHeight={640}
          emptyState="Nothing matches the filter"
          virtualization={shown.length > 200 ? { rowHeight: 40, height: 640 } : undefined}
        />
      </div>
    </Card>
  );
}
