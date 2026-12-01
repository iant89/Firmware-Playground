import { useEffect, useState } from 'react';
import {
  Badge,
  Card,
  DiffViewer,
  EmptyState,
  MessageStrip,
  Pagination,
  SearchField,
  SegmentedButton,
  Select,
  Switch,
  Table,
  type DiffEntry,
  type TableColumn,
} from '@enterprise-ui/react';
import { SEVERITIES, SEVERITY_LABELS, type Severity } from '../lib/api';
import { formatBytes } from '../lib/format';
import { SeverityBadge } from '../intel/ArtifactIntel';
import {
  compareApi,
  FILE_STATUSES,
  percent,
  STATUS_LABELS,
  STATUS_MARKS,
  statusTone,
  type BinaryEntry,
  type Comparison,
  type ConfigChange,
  type ElfChange,
  type FileEntry,
  type FileStatus,
  type FindingChange,
  type FunctionsOverview,
  type Overview,
  type Page,
  type StringChange,
  type WebChange,
} from './compareApi';
import { FunctionDiffTable, PairPanel, RegionMap, RegionsTable } from './PairPanel';

const PAGE = 200;

export function ChangeBadge({ status }: { status: string }) {
  return (
    <Badge tone={statusTone(status)}>
      <span aria-hidden="true">{STATUS_MARKS[status] ?? ''} </span>
      {STATUS_LABELS[status as FileStatus] ?? status}
    </Badge>
  );
}

function usePage<T>(load: () => Promise<Page<T>>, deps: unknown[]): { data: Page<T> | null; error: string | null; loading: boolean } {
  const [data, setData] = useState<Page<T> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let live = true;
    setLoading(true);
    load()
      .then((d) => live && (setData(d), setError(null)))
      .catch((e: Error) => live && setError(e.message))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return { data, error, loading };
}

function located(path: string, container: string) {
  return (
    <span className="fp-path">
      {container && <span className="fp-hint fp-mono">{container} › </span>}
      <span className="fp-mono">{path}</span>
    </span>
  );
}

// --- Files --------------------------------------------------------------------------------------

/** Filesystem diff (spec section 23): + added, − removed, ~ modified, moved and metadata-only changes. */
export function FilesView({ comparison, version, onFunctions }: { comparison: Comparison; version: number; onFunctions: (entry: FileEntry) => void }) {
  const [status, setStatus] = useState<FileStatus[]>(['added', 'removed', 'modified', 'moved']);
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [dirs, setDirs] = useState(false);
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<FileEntry | null>(null);
  const { data, error, loading } = usePage(
    () => compareApi.files(comparison.id, { status, q: query, include_directories: dirs, offset: (page - 1) * PAGE, limit: PAGE }),
    [comparison.id, status, query, dirs, page, version],
  );
  const counts = (data?.counts ?? {}) as Record<string, number>;
  const columns: TableColumn<FileEntry>[] = [
    { id: 'status', header: 'Change', minWidth: 120, cell: (e) => <ChangeBadge status={e.status} /> },
    {
      id: 'path',
      header: 'Path',
      rowHeader: true,
      wrap: true,
      cell: (e) => (
        <span className="fp-stack-tight">
          {located(e.path, e.container)}
          {e.from_path && <span className="fp-hint">from {e.from_container ? `${e.from_container} › ` : ''}{e.from_path}</span>}
          {e.link_b !== undefined && e.link_a !== undefined && (
            <span className="fp-hint">
              link {e.link_a ?? '—'} → {e.link_b ?? '—'}
            </span>
          )}
        </span>
      ),
    },
    { id: 'type', header: 'Type', cell: (e) => (e.type_a && e.type_b && e.type_a !== e.type_b ? `${e.type_a} → ${e.type_b}` : (e.type_b ?? e.type_a ?? e.kind)) },
    {
      id: 'size',
      header: 'Size',
      cell: (e) => (e.size_a != null && e.size_b != null && e.size_a !== e.size_b ? `${formatBytes(e.size_a)} → ${formatBytes(e.size_b)}` : formatBytes(e.size_b ?? e.size_a)),
    },
    { id: 'what', header: 'What changed', wrap: true, cell: (e) => e.changes.join(', ') || '—' },
    {
      id: 'functions',
      header: 'Functions',
      cell: (e) =>
        e.pair?.counts ? (
          <span className="fp-mono">
            +{e.pair.counts.added} −{e.pair.counts.removed} ~{e.pair.counts.modified}
          </span>
        ) : (
          '—'
        ),
    },
  ];
  return (
    <div className="fp-stack">
      <Card title="Files" subtitle={data ? `${data.total.toLocaleString()} entries` : 'Loading…'}>
        <div className="fp-stack">
          {error && <MessageStrip tone="error">{error}</MessageStrip>}
          <div className="fp-form-row">
            <SegmentedButton
              aria-label="Change"
              size="sm"
              selectionMode="multiple"
              value={status}
              onChange={(v) => (setStatus(v as FileStatus[]), setPage(1))}
              items={FILE_STATUSES.map((s) => ({ value: s, label: `${STATUS_MARKS[s]} ${STATUS_LABELS[s]} (${(counts[s] ?? 0).toLocaleString()})` }))}
            />
            <form
              className="fp-form-row"
              onSubmit={(e) => {
                e.preventDefault();
                setPage(1);
                setQuery(q.trim());
              }}
            >
              <SearchField
                label="Filter by path"
                size="sm"
                value={q}
                onChange={setQ}
                onSearch={(v) => (setPage(1), setQuery(v.trim()))}
                onClear={() => (setQ(''), setQuery(''), setPage(1))}
              />
            </form>
            <Switch label="Directories" checked={dirs} onChange={(v) => (setDirs(v), setPage(1))} />
          </div>
          <Table
            columns={columns}
            data={data?.items ?? []}
            loading={loading && !data}
            getRowId={(e) => `${e.container}|${e.path}|${e.a_id ?? ''}|${e.b_id ?? ''}`}
            caption="Changed files"
            hideCaption
            responsive="stack"
            maxHeight={560}
            emptyState="Nothing matches the filter"
            onRowClick={(e) => setSelected(e)}
          />
          {data && data.total > PAGE && <Pagination page={page} onPageChange={setPage} totalItems={data.total} pageSize={PAGE} showSummary />}
        </div>
      </Card>
      {selected && <FileDetail key={`${selected.a_id}:${selected.b_id}`} comparison={comparison} entry={selected} version={version} onFunctions={onFunctions} />}
    </div>
  );
}

function FileDetail({ comparison, entry, version, onFunctions }: { comparison: Comparison; entry: FileEntry; version: number; onFunctions: (entry: FileEntry) => void }) {
  return (
    <Card title={entry.path} subtitle={`${STATUS_LABELS[entry.status]}${entry.container ? ` in ${entry.container}` : ''}`}>
      <div className="fp-stack">
        <dl className="fp-facts">
          <dt>Base</dt>
          <dd className="fp-mono">{entry.sha256_a ? `${entry.sha256_a} · ${formatBytes(entry.size_a)}` : 'not present'}</dd>
          <dt>Target</dt>
          <dd className="fp-mono">{entry.sha256_b ? `${entry.sha256_b} · ${formatBytes(entry.size_b)}` : 'not present'}</dd>
          {entry.mode_a !== undefined && (
            <>
              <dt>Mode</dt>
              <dd className="fp-mono">
                {entry.mode_a?.toString(8) ?? '—'} → {entry.mode_b?.toString(8) ?? '—'}
              </dd>
            </>
          )}
          <dt>Open</dt>
          <dd>
            {entry.a_id && <a href={`#/projects/${encodeURIComponent(comparison.base.project_id)}`}>{comparison.base.project}</a>}
            {entry.a_id && entry.b_id && ' · '}
            {entry.b_id && <a href={`#/projects/${encodeURIComponent(comparison.target.project_id)}`}>{comparison.target.project}</a>}
          </dd>
        </dl>
        {entry.a_id && entry.b_id && entry.sha256_a && entry.sha256_b && entry.sha256_a !== entry.sha256_b ? (
          <PairPanel comparison={comparison} aId={entry.a_id} bId={entry.b_id} version={version} onFunctions={entry.type_a === 'ELF' && entry.type_b === 'ELF' ? () => onFunctions(entry) : undefined} />
        ) : (
          <p className="fp-hint">{entry.a_id && entry.b_id ? 'The content is the same on both sides.' : 'This file exists on one side only, so there is nothing to diff.'}</p>
        )}
      </div>
    </Card>
  );
}

// --- Functions ------------------------------------------------------------------------------------

/** Function diff of every modified executable (spec section 23: functions added, removed, modified). */
export function FunctionsView({ comparison, version, focus }: { comparison: Comparison; version: number; focus: { a: string; b: string; path: string } | null }) {
  const [data, setData] = useState<FunctionsOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<BinaryEntry | null>(null);

  useEffect(() => {
    let live = true;
    compareApi
      .functions(comparison.id)
      .then((d) => {
        if (!live) return;
        setData(d);
        if (focus) setSelected(d.binaries.find((b) => b.a_id === focus.a && b.b_id === focus.b) ?? null);
      })
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [comparison.id, version, focus]);

  const columns: TableColumn<BinaryEntry>[] = [
    { id: 'path', header: 'Executable', rowHeader: true, wrap: true, cell: (b) => located(b.path, b.container) },
    { id: 'provider', header: 'From', cell: (b) => (b.provider === 'ghidra' ? 'Ghidra' : b.provider ? 'Capstone' : '—') },
    { id: 'modified', header: 'Modified', cell: (b) => b.counts?.modified ?? '—' },
    { id: 'added', header: 'Added', cell: (b) => b.counts?.added ?? '—' },
    { id: 'removed', header: 'Removed', cell: (b) => b.counts?.removed ?? '—' },
    { id: 'unchanged', header: 'Unchanged', cell: (b) => b.counts?.unchanged ?? '—' },
    { id: 'status', header: 'Status', wrap: true, cell: (b) => (b.error ? <span className="fp-hint">{b.error}</span> : b.on_demand ? 'Compared on demand' : (b.status ?? '—')) },
  ];
  return (
    <div className="fp-stack">
      <Card title="Executables" subtitle={data ? `${data.binaries.length} compared${data.skipped ? `, ${data.skipped} more not compared automatically` : ''}` : 'Loading…'}>
        <div className="fp-stack">
          {error && <MessageStrip tone="error">{error}</MessageStrip>}
          {data && data.binaries.length === 0 ? (
            <EmptyState
              title="No modified executables"
              description="Functions are compared for ELF files whose content changed. Any two files can be compared from the Files view."
              headingLevel={3}
              size="sm"
            />
          ) : (
            <Table
              columns={columns}
              data={data?.binaries ?? []}
              loading={!data}
              getRowId={(b) => `${b.a_id}:${b.b_id}`}
              caption="Executables"
              hideCaption
              responsive="stack"
              maxHeight={360}
              onRowClick={setSelected}
            />
          )}
        </div>
      </Card>
      {selected && selected.status === 'complete' && (
        <Card title={selected.path} subtitle={selected.arch ?? 'Functions'}>
          <FunctionDiffTable key={`${selected.a_id}:${selected.b_id}`} comparison={comparison} aId={selected.a_id} bId={selected.b_id} />
        </Card>
      )}
    </div>
  );
}

// --- Binary ----------------------------------------------------------------------------------------

/** Binary diff of the two firmware images: a map of changed regions and the list of them. */
export function BinaryView({ comparison, overview }: { comparison: Comparison; overview: Overview }) {
  const { data, error } = usePage(() => compareApi.regions(comparison.id, 0, 20000), [comparison.id]);
  const binary = overview.firmware.binary;
  if (binary.error) return <MessageStrip tone="warning">{binary.error}</MessageStrip>;
  const stats = binary.summary;
  return (
    <div className="fp-stack">
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      <Card title="Firmware images" subtitle={stats ? `${percent(stats.similarity)} similar · ${stats.changed_regions.toLocaleString()} changed regions` : ''}>
        <div className="fp-stack">
          {stats && (
            <dl className="fp-facts">
              <dt>Sizes</dt>
              <dd>
                {formatBytes(stats.size_a)} → {formatBytes(stats.size_b)}
              </dd>
              <dt>Same bytes</dt>
              <dd>{formatBytes(stats.equal_bytes)}</dd>
              <dt>Only in base</dt>
              <dd>{formatBytes(stats.deleted_bytes + stats.replaced_a_bytes)}</dd>
              <dt>Only in target</dt>
              <dd>{formatBytes(stats.inserted_bytes + stats.replaced_b_bytes)}</dd>
            </dl>
          )}
          {data && stats && <RegionMap regions={data.items} sizeA={stats.size_a} sizeB={stats.size_b} />}
        </div>
      </Card>
      {data && (
        <RegionsTable
          regions={data.items}
          total={data.total}
          truncated={Boolean(data.counts.truncated)}
          base={{ projectId: comparison.base.project_id, artifactId: overview.base.firmware_id }}
          target={{ projectId: comparison.target.project_id, artifactId: overview.target.firmware_id }}
        />
      )}
    </div>
  );
}

// --- Strings -----------------------------------------------------------------------------------------

export function StringsChanges({ comparison, overview }: { comparison: Comparison; overview: Overview }) {
  const [change, setChange] = useState<'added' | 'removed'>('added');
  const [category, setCategory] = useState('');
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  const { data, error, loading } = usePage(
    () => compareApi.strings(comparison.id, change, { q: query, category, offset: (page - 1) * PAGE, limit: PAGE }),
    [comparison.id, change, category, query, page],
  );
  const info = overview.strings;
  if (!info.available) return <MessageStrip tone="information">{info.reason ?? 'Strings are not available for both images.'}</MessageStrip>;
  const labels = info.category_labels ?? {};
  const categories = Object.entries(info.categories ?? {});
  const columns: TableColumn<StringChange>[] = [
    { id: 'value', header: 'String', rowHeader: true, wrap: true, cell: (s) => <span className="fp-mono fp-string">{s.value}</span> },
    {
      id: 'categories',
      header: 'Kind',
      wrap: true,
      cell: (s) => (
        <span className="fp-tags">
          {s.categories.map((c) => (
            <Badge key={c} tone="information">
              {labels[c] ?? c}
            </Badge>
          ))}
        </span>
      ),
    },
    { id: 'encoding', header: 'Encoding', cell: (s) => s.encoding ?? '—' },
  ];
  return (
    <Card
      title="Strings in the firmware image"
      subtitle={`${(info.added_count ?? 0).toLocaleString()} new, ${(info.removed_count ?? 0).toLocaleString()} gone, of ${(info.total_a ?? 0).toLocaleString()} → ${(info.total_b ?? 0).toLocaleString()}`}
    >
      <div className="fp-stack">
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        <div className="fp-form-row">
          <SegmentedButton
            aria-label="Change"
            size="sm"
            selectionMode="single"
            value={[change]}
            onChange={(v) => v[0] && (setChange(v[0] as 'added' | 'removed'), setPage(1))}
            items={[
              { value: 'added', label: `New (${(info.added_count ?? 0).toLocaleString()})` },
              { value: 'removed', label: `Gone (${(info.removed_count ?? 0).toLocaleString()})` },
            ]}
          />
          <Select
            label="Kind"
            size="sm"
            value={category}
            onChange={(v) => (setCategory(v ?? ''), setPage(1))}
            options={[{ value: '', label: 'All strings' }, ...categories.map(([c, n]) => ({ value: c, label: `${labels[c] ?? c} (+${n.added} −${n.removed})` }))]}
          />
          <form
            className="fp-form-row"
            onSubmit={(e) => {
              e.preventDefault();
              setPage(1);
              setQuery(q.trim());
            }}
          >
            <SearchField label="Filter" size="sm" value={q} onChange={setQ} onSearch={(v) => (setPage(1), setQuery(v.trim()))} onClear={() => (setQ(''), setQuery(''), setPage(1))} />
          </form>
        </div>
        <Table
          columns={columns}
          data={data?.items ?? []}
          loading={loading && !data}
          getRowId={(s) => `${s.value}-${s.offset}`}
          caption="Changed strings"
          hideCaption
          responsive="stack"
          maxHeight={560}
          emptyState="Nothing matches the filter"
        />
        {data && data.total > PAGE && <Pagination page={page} onPageChange={setPage} totalItems={data.total} pageSize={PAGE} showSummary />}
      </div>
    </Card>
  );
}

// --- Configuration, executables, web ----------------------------------------------------------------------

export function AnalysisChanges({ comparison }: { comparison: Comparison }) {
  const [data, setData] = useState<{ config: ConfigChange[]; elf: ElfChange[]; web: WebChange[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    compareApi.analysis(comparison.id).then(setData, (e: Error) => setError(e.message));
  }, [comparison.id]);
  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!data) return <p>Loading…</p>;
  return (
    <div className="fp-stack">
      <Card title="Configuration" subtitle={`${data.config.length} files or blocks changed`}>
        {data.config.length === 0 ? (
          <p className="fp-hint">No configuration values changed.</p>
        ) : (
          <div className="fp-stack">
            {data.config.map((c) => (
              <ConfigDiff key={`${c.container}|${c.path}`} change={c} />
            ))}
          </div>
        )}
      </Card>
      <ElfChanges items={data.elf} />
      {data.web.length > 0 && (
        <Card title="Web endpoints" subtitle="Endpoints of the embedded web application">
          <div className="fp-stack">
            {data.web.map((w) => (
              <div key={`${w.container}|${w.path}`} className="fp-stack-tight">
                <strong>{located(w.path === '<firmware>' ? 'Firmware image' : w.path, w.container)}</strong>
                <ul className="fp-change-list">
                  {w.added.map((e) => (
                    <li key={`+${e.path}`}>
                      <ChangeBadge status="added" /> <span className="fp-mono">{e.path}</span> {e.flag && <Badge tone="warning">{e.flag}</Badge>}
                    </li>
                  ))}
                  {w.removed.map((e) => (
                    <li key={`-${e.path}`}>
                      <ChangeBadge status="removed" /> <span className="fp-mono">{e.path}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}

function ConfigDiff({ change }: { change: ConfigChange }) {
  const entries: DiffEntry[] = [
    ...change.changed.map((c) => ({ path: c.key, kind: 'modified' as const, before: c.a, after: c.b })),
    ...change.added.map((c) => ({ path: c.key, kind: 'added' as const, after: c.value })),
    ...change.removed.map((c) => ({ path: c.key, kind: 'removed' as const, before: c.value })),
  ];
  const title = change.path === '<firmware>' ? 'Firmware image (U-Boot environment and NVRAM blocks)' : `${change.container ? `${change.container} › ` : ''}${change.path}`;
  return (
    <section className="fp-stack-tight">
      <div className="fp-form-row">
        <strong className="fp-mono">{title}</strong>
        {change.title && <Badge tone="neutral">{change.title}</Badge>}
        {change.status !== 'modified' && <ChangeBadge status={change.status} />}
      </div>
      {entries.length > 0 ? <DiffViewer changes={entries} /> : <p className="fp-hint">No values parsed.</p>}
    </section>
  );
}

function flag(value: unknown): string {
  return value === true ? 'yes' : value === false ? 'no' : value == null ? '—' : String(value);
}

function ElfChanges({ items }: { items: ElfChange[] }) {
  const columns: TableColumn<ElfChange>[] = [
    { id: 'status', header: 'Change', minWidth: 120, cell: (e) => <ChangeBadge status={e.status} /> },
    { id: 'path', header: 'Executable', rowHeader: true, wrap: true, cell: (e) => located(e.path, e.container) },
    {
      id: 'security',
      header: 'Hardening',
      wrap: true,
      cell: (e) =>
        e.security?.length ? (
          <span className="fp-stack-tight">
            {e.security.map((s) => (
              <span key={s.name}>
                {(e.weakened ?? []).includes(s.name) && <Badge tone="error">Weaker</Badge>} {s.name.toUpperCase()}: {flag(s.a)} → {flag(s.b)}
              </span>
            ))}
          </span>
        ) : e.b && !e.a ? (
          Object.entries(e.b.security)
            .map(([k, v]) => `${k.toUpperCase()} ${flag(v)}`)
            .join(', ')
        ) : (
          '—'
        ),
    },
    {
      id: 'interface',
      header: 'Imports, exports, libraries',
      wrap: true,
      cell: (e) => {
        const parts: string[] = [];
        for (const [label, added, removed] of [
          ['imports', e.imports_added, e.imports_removed],
          ['exports', e.exports_added, e.exports_removed],
          ['libraries', e.dependencies_added, e.dependencies_removed],
        ] as const) {
          if (added?.length) parts.push(`+${label}: ${added.slice(0, 8).join(', ')}${added.length > 8 ? '…' : ''}`);
          if (removed?.length) parts.push(`−${label}: ${removed.slice(0, 8).join(', ')}${removed.length > 8 ? '…' : ''}`);
        }
        return parts.length ? <span className="fp-mono fp-stack-tight">{parts.map((p) => <span key={p}>{p}</span>)}</span> : e.unchanged_interface ? 'Same interface' : '—';
      },
    },
    {
      id: 'properties',
      header: 'Header',
      wrap: true,
      cell: (e) => (e.properties?.length ? e.properties.map((p) => `${p.name}: ${flag(p.a)} → ${flag(p.b)}`).join('; ') : '—'),
    },
  ];
  return (
    <Card title="Executables and libraries" subtitle={`${items.length} added, removed or changed`}>
      <Table
        columns={columns}
        data={items}
        getRowId={(e) => `${e.container}|${e.path}|${e.status}`}
        caption="Executable changes"
        hideCaption
        responsive="stack"
        maxHeight={560}
        emptyState="No ELF files changed"
      />
    </Card>
  );
}

// --- Findings ----------------------------------------------------------------------------------------------

export function FindingsChanges({ comparison, overview }: { comparison: Comparison; overview: Overview }) {
  const [change, setChange] = useState<'new' | 'resolved'>('new');
  const [severity, setSeverity] = useState<Severity[]>([]);
  const [page, setPage] = useState(1);
  const { data, error, loading } = usePage(
    () => compareApi.findings(comparison.id, change, { severity, offset: (page - 1) * PAGE, limit: PAGE }),
    [comparison.id, change, severity, page],
  );
  const f = overview.findings;
  const bySeverity = change === 'new' ? f.new_by_severity : f.resolved_by_severity;
  const columns: TableColumn<FindingChange>[] = [
    { id: 'severity', header: 'Severity', minWidth: 110, cell: (x) => <SeverityBadge severity={x.severity} /> },
    { id: 'title', header: 'Finding', rowHeader: true, wrap: true, cell: (x) => x.title },
    { id: 'value', header: 'Evidence', wrap: true, cell: (x) => <span className="fp-mono fp-string">{x.value || '—'}</span> },
    { id: 'path', header: 'Where', wrap: true, cell: (x) => (x.path === '<firmware>' ? 'Firmware image' : located(x.path, x.container)) },
    { id: 'source', header: 'Source', cell: (x) => x.source },
  ];
  return (
    <Card title="Findings" subtitle={`${f.total_a.toLocaleString()} in the base, ${f.total_b.toLocaleString()} in the target, ${f.persisting.toLocaleString()} in both`}>
      <div className="fp-stack">
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        <div className="fp-form-row">
          <SegmentedButton
            aria-label="Change"
            size="sm"
            selectionMode="single"
            value={[change]}
            onChange={(v) => v[0] && (setChange(v[0] as 'new' | 'resolved'), setPage(1))}
            items={[
              { value: 'new', label: `New in the target (${f.new_count.toLocaleString()})` },
              { value: 'resolved', label: `Gone from the target (${f.resolved_count.toLocaleString()})` },
            ]}
          />
          <SegmentedButton
            aria-label="Severity"
            size="sm"
            selectionMode="multiple"
            value={severity}
            onChange={(v) => (setSeverity(v as Severity[]), setPage(1))}
            items={SEVERITIES.map((s) => ({ value: s, label: `${SEVERITY_LABELS[s]} (${(bySeverity[s] ?? 0).toLocaleString()})` }))}
          />
        </div>
        <Table
          columns={columns}
          data={data?.items ?? []}
          loading={loading && !data}
          getRowId={(x) => `${x.source}|${x.category}|${x.value}|${x.path}|${x.container}`}
          caption="Changed findings"
          hideCaption
          responsive="stack"
          maxHeight={560}
          emptyState="Nothing here"
        />
        {data && data.total > PAGE && <Pagination page={page} onPageChange={setPage} totalItems={data.total} pageSize={PAGE} showSummary />}
      </div>
    </Card>
  );
}

