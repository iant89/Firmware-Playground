import { useEffect, useMemo, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  DescriptionList,
  EmptyState,
  MessageStrip,
  SearchField,
  Select,
  Table,
  type TableColumn,
} from '@enterprise-ui/react';
import {
  intelApi,
  severityTone,
  SEVERITY_LABELS,
  type ConfigData,
  type ConfigFinding,
  type ProjectFinding,
  type ViewLocation,
  type WebData,
  type WebEndpoint,
  type YaraData,
} from '../lib/api';
import { formatOffset } from '../lib/format';
import { AnalysisGate, ResultProvenance } from '../analysis/AnalysisGate';
import { useAnalysis, useAnalysisContext } from '../analysis/useAnalysis';

const CONFIG_FORMATS = [
  { value: 'auto', label: 'Detect format' },
  { value: 'passwd', label: 'passwd' },
  { value: 'shadow', label: 'shadow' },
  { value: 'group', label: 'group' },
  { value: 'hosts', label: 'hosts' },
  { value: 'resolv', label: 'resolv.conf' },
  { value: 'inittab', label: 'inittab' },
  { value: 'init-script', label: 'Init script' },
  { value: 'uci', label: 'OpenWrt UCI' },
  { value: 'nvram', label: 'NVRAM' },
  { value: 'uboot-env', label: 'U-Boot environment' },
  { value: 'busybox-config', label: 'BusyBox .config' },
  { value: 'sshd-config', label: 'sshd_config' },
  { value: 'scan', label: 'Scan image for U-Boot / NVRAM blocks' },
];

export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  if (!severity) return null;
  return <Badge tone={severityTone(severity)}>{SEVERITY_LABELS[severity as keyof typeof SEVERITY_LABELS] ?? severity}</Badge>;
}

/** Findings of one artifact (spec section 42), from every analyzer that ran on it. */
export function ArtifactFindings({ projectId, artifactId, onOpen }: { projectId: string; artifactId: string; onOpen: (location: ViewLocation) => void }) {
  const { version } = useAnalysisContext();
  const [items, setItems] = useState<ProjectFinding[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    intelApi
      .findings(projectId, { artifact_id: artifactId, limit: 500 })
      .then((page) => live && (setItems(page.items), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, artifactId, version]);

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!items) return <p>Loading findings…</p>;
  if (!items.length)
    return (
      <EmptyState
        title="No findings for this artifact"
        description="Findings come from the strings, configuration, web application, ELF and YARA analyzers. Run one of them from its tab."
        headingLevel={3}
        size="sm"
      />
    );
  return <FindingsTable items={items} onOpen={(f) => onOpen(f.location)} showArtifact={false} />;
}

export function FindingsTable({
  items,
  onOpen,
  showArtifact = true,
  loading = false,
}: {
  items: ProjectFinding[];
  onOpen: (finding: ProjectFinding) => void;
  showArtifact?: boolean;
  loading?: boolean;
}) {
  const columns: TableColumn<ProjectFinding>[] = [
    { id: 'severity', header: 'Severity', minWidth: 110, cell: (f) => <SeverityBadge severity={f.severity} /> },
    {
      id: 'title',
      header: 'Finding',
      rowHeader: true,
      wrap: true,
      cell: (f) => (
        <span className="fp-finding">
          <button type="button" className="fp-link" onClick={() => onOpen(f)}>
            {f.title}
          </button>
          {f.description && <span className="fp-hint">{f.description}</span>}
        </span>
      ),
    },
    { id: 'value', header: 'Evidence', wrap: true, cell: (f) => <span className="fp-mono fp-string">{f.value || '—'}</span> },
    ...(showArtifact
      ? [{ id: 'artifact', header: 'Artifact', wrap: true, cell: (f: ProjectFinding) => <span className="fp-mono">{f.artifact.path}</span> }]
      : []),
    { id: 'source', header: 'Source', cell: (f) => f.source },
    { id: 'offset', header: 'Offset', cell: (f) => (f.offset == null ? '—' : <span className="fp-mono">{formatOffset(f.offset)}</span>) },
  ];
  return (
    <Table
      columns={columns}
      data={items}
      loading={loading}
      getRowId={(f) => String(f.id)}
      caption="Findings"
      hideCaption
      responsive="stack"
      maxHeight={640}
      onRowClick={onOpen}
    />
  );
}

function FindingList({ findings, onOpen }: { findings: ConfigFinding[]; onOpen?: (f: ConfigFinding) => void }) {
  if (!findings.length) return null;
  return (
    <ul className="fp-finding-list" aria-label="Findings">
      {findings.map((f, i) => (
        <li key={`${f.category}-${f.value}-${i}`}>
          <SeverityBadge severity={f.severity} />{' '}
          {onOpen && (f.line != null || f.offset != null) ? (
            <button type="button" className="fp-link" onClick={() => onOpen(f)}>
              {f.title}
            </button>
          ) : (
            <strong>{f.title}</strong>
          )}
          {f.line != null && <span className="fp-hint"> line {f.line}</span>}
          <div className="fp-hint">{f.description}</div>
          {f.value && <code className="fp-mono fp-string">{f.value}</code>}
        </li>
      ))}
    </ul>
  );
}

// --- Configuration -------------------------------------------------------------------------

/** Configuration analysis of one file (spec section 20): the parsed records, their findings and any embedded blocks. */
export function ConfigView({
  projectId,
  artifactId,
  line,
  onJump,
}: {
  projectId: string;
  artifactId: string;
  line?: number | null;
  onJump: (offset: number, length?: number) => void;
}) {
  const state = useAnalysis<ConfigData>(projectId, artifactId, 'config-analyzer');
  const [format, setFormat] = useState('auto');
  return (
    <AnalysisGate
      state={state}
      title="Configuration"
      description="Parses accounts, init scripts, inittab, UCI, NVRAM, U-Boot environments, hosts, DNS, BusyBox and sshd configuration, and reports weak or risky settings."
      runConfig={{ format }}
      controls={<Select label="Format" size="sm" value={format} options={CONFIG_FORMATS} onChange={(v) => setFormat(v ?? 'auto')} />}
    >
      {(data) => <ConfigResult data={data} line={line} onJump={onJump} />}
    </AnalysisGate>
  );
}

function ConfigResult({ data, line, onJump }: { data: ConfigData; line?: number | null; onJump: (offset: number, length?: number) => void }) {
  const [filter, setFilter] = useState('');
  const columns = data.columns.length ? data.columns : Object.keys(data.records[0] ?? {});
  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const list: Record<string, string | number | null>[] = data.records.map((r, i) => ({ ...r, __id: String(i) }));
    return q ? list.filter((r) => Object.values(r).some((v) => v != null && String(v).toLowerCase().includes(q))) : list;
  }, [data.records, filter]);
  const tableColumns: TableColumn<Record<string, string | number | null>>[] = columns.map((c, i) => ({
    id: c,
    header: c.replace(/_/g, ' '),
    rowHeader: i === 0,
    wrap: true,
    cell: (r) => {
      const v = r[c];
      if (c === 'offset' && typeof v === 'number')
        return (
          <button type="button" className="fp-link fp-mono" onClick={() => onJump(v)}>
            {formatOffset(v)}
          </button>
        );
      return <span className={c === 'line' ? undefined : 'fp-mono fp-string'}>{v == null || v === '' ? '—' : String(v)}</span>;
    },
  }));
  return (
    <div className="fp-stack">
      {data.notes.map((n) => (
        <MessageStrip key={n} tone="information">
          {n}
        </MessageStrip>
      ))}
      {data.findings.length > 0 && (
        <Card title="Findings" subtitle={`${data.findings.length} from this ${data.title}`}>
          <FindingList findings={data.findings} onOpen={(f) => f.offset != null && onJump(f.offset)} />
        </Card>
      )}
      {data.blocks && data.blocks.length > 0 && (
        <Card title="Embedded blocks" subtitle="U-Boot environments and NVRAM found inside the image">
          <ul className="fp-finding-list">
            {data.blocks.map((b) => (
              <li key={b.offset}>
                <strong>{b.kind === 'uboot-env' ? 'U-Boot environment' : 'NVRAM'}</strong> at{' '}
                <button type="button" className="fp-link fp-mono" onClick={() => onJump(b.offset, b.size)}>
                  {formatOffset(b.offset)}
                </button>{' '}
                · {b.size.toLocaleString()} bytes · {b.variables} variables{b.redundant ? ' · redundant layout' : ''}
              </li>
            ))}
          </ul>
        </Card>
      )}
      <Card title={data.title} subtitle={`${data.records.length.toLocaleString()} entries${data.truncated ? ' (first 5,000)' : ''}`}>
        <div className="fp-stack">
          <SearchField label="Filter entries" size="sm" value={filter} onChange={setFilter} onClear={() => setFilter('')} />
          <Table
            columns={tableColumns}
            data={rows}
            getRowId={(r) => String(r.__id)}
            caption={data.title}
            hideCaption
            responsive="stack"
            maxHeight={560}
            getRowHighlight={(r) => (line != null && r.line === line ? 'warning' : undefined)}
            virtualization={rows.length > 300 ? { rowHeight: 40, height: 560 } : undefined}
          />
        </div>
      </Card>
    </div>
  );
}

// --- Web application -----------------------------------------------------------------------

const WEB_COUNTS: [string, string][] = [
  ['pages', 'Pages'],
  ['javascript', 'JavaScript'],
  ['css', 'CSS'],
  ['images', 'Images'],
  ['templates', 'Templates'],
  ['cgi', 'CGI binaries'],
  ['server_binaries', 'Web servers'],
  ['server_config', 'Server configuration'],
  ['endpoints', 'HTTP endpoints'],
];

/** Embedded web application (spec section 21) found under a web root directory or a filesystem. */
export function WebView({ projectId, artifactId, endpoint }: { projectId: string; artifactId: string; endpoint?: string | null }) {
  const state = useAnalysis<WebData>(projectId, artifactId, 'web-analyzer');
  return (
    <AnalysisGate
      state={state}
      title="Web application"
      description="Counts pages, scripts, styles, images, templates and CGI programs, reads web server configuration, and collects HTTP endpoints from forms, scripts and the server binary."
    >
      {(data) => <WebResult data={data} endpoint={endpoint} />}
    </AnalysisGate>
  );
}

function WebResult({ data, endpoint }: { data: WebData; endpoint?: string | null }) {
  const [filter, setFilter] = useState(endpoint ?? '');
  useEffect(() => setFilter(endpoint ?? ''), [endpoint]);
  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return q ? data.endpoints.filter((e) => e.path.toLowerCase().includes(q) || e.sources.some((s) => s.toLowerCase().includes(q))) : data.endpoints;
  }, [data.endpoints, filter]);
  const columns: TableColumn<WebEndpoint>[] = [
    { id: 'path', header: 'Endpoint', rowHeader: true, wrap: true, cell: (e) => <span className="fp-mono">{e.path}</span> },
    { id: 'methods', header: 'Methods', cell: (e) => e.methods.join(', ') || '—' },
    { id: 'kinds', header: 'Found in', cell: (e) => e.kinds.join(', ') },
    { id: 'sources', header: 'Sources', wrap: true, cell: (e) => <span className="fp-mono">{e.sources.join(', ')}</span> },
    { id: 'flag', header: 'Flag', cell: (e) => (e.flag ? <Badge tone="warning">{e.flag}</Badge> : '') },
  ];
  return (
    <div className="fp-stack">
      {data.notes.map((n) => (
        <MessageStrip key={n} tone="information">
          {n}
        </MessageStrip>
      ))}
      <Card title="Web application" subtitle={data.roots.length ? `Web root ${data.roots.join(', ')}` : 'Web server without a web root'}>
        <DescriptionList columns={3} items={WEB_COUNTS.map(([key, label]) => ({ term: label, description: (data.counts[key] ?? 0).toLocaleString() }))} />
      </Card>
      {data.findings.length > 0 && (
        <Card title="Findings">
          <FindingList findings={data.findings} />
        </Card>
      )}
      <Card title="HTTP endpoints" subtitle={`${data.endpoints.length.toLocaleString()} endpoints${data.truncated ? ' (limit reached)' : ''}`}>
        <div className="fp-stack">
          <SearchField label="Filter endpoints" size="sm" value={filter} onChange={setFilter} onClear={() => setFilter('')} />
          <Table
            columns={columns}
            data={rows}
            getRowId={(e) => e.path}
            caption="HTTP endpoints"
            hideCaption
            responsive="stack"
            maxHeight={560}
            getRowHighlight={(e) => (endpoint && e.path === endpoint ? 'warning' : undefined)}
            virtualization={rows.length > 300 ? { rowHeight: 40, height: 560 } : undefined}
          />
        </div>
      </Card>
      {data.servers.length > 0 && (
        <Card title="Web servers" subtitle="Server binaries and their configuration">
          <ul className="fp-finding-list">
            {data.servers.map((s) => (
              <li key={s.file}>
                <strong>{s.server}</strong> <span className="fp-mono">{s.file}</span>
                {s.endpoints_in_binary != null && <span className="fp-hint"> · {s.endpoints_in_binary} endpoint strings in the binary</span>}
                {Object.entries(s.settings).map(([k, v]) => (
                  <div key={k} className="fp-mono fp-hint">
                    {k}: {v.join(', ')}
                  </div>
                ))}
              </li>
            ))}
          </ul>
        </Card>
      )}
      <Card title="Files" subtitle="By category">
        {Object.entries(data.files).map(([category, paths]) => (
          <details key={category}>
            <summary>
              {category} ({paths.length.toLocaleString()})
            </summary>
            <pre className="fp-log fp-mono">{paths.join('\n')}</pre>
          </details>
        ))}
      </Card>
    </div>
  );
}

// --- YARA ------------------------------------------------------------------------------------

/** YARA matches on one artifact (spec section 22): rule, meta, matched strings and their offsets. */
export function YaraMatches({
  projectId,
  artifactId,
  container,
  onJump,
}: {
  projectId: string;
  artifactId: string;
  /** Offer a recursive scan of everything inside (firmware, filesystems). */
  container: boolean;
  onJump: (offset: number, length?: number) => void;
}) {
  const state = useAnalysis<YaraData>(projectId, artifactId, 'yara');
  const { jobs } = useAnalysisContext();
  const [error, setError] = useState<string | null>(null);
  const [started, setStarted] = useState<string | null>(null);
  const running = state.running || jobs.some((j) => j.id === started && (j.status === 'queued' || j.status === 'running'));

  const scan = async (recursive: boolean) => {
    setError(null);
    try {
      const job = await intelApi.scanYara(projectId, artifactId, { recursive, force: Boolean(state.detail) && !recursive });
      setStarted(job.id);
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const buttons = (
    <div className="fp-form-row">
      <Button variant={state.detail ? 'secondary' : 'primary'} onClick={() => scan(false)} loading={running} disabled={running}>
        {state.detail ? 'Scan again' : 'Scan with YARA'}
      </Button>
      {container && (
        <Button variant="secondary" onClick={() => scan(true)} disabled={running}>
          Scan everything inside
        </Button>
      )}
    </div>
  );

  if (state.loading && !state.detail) return <p>Loading YARA results…</p>;
  if (!state.detail)
    return (
      <div className="fp-stack">
        {(error || state.error) && <MessageStrip tone="error">{error ?? state.error}</MessageStrip>}
        <EmptyState
          title={running ? 'YARA is running' : 'Not scanned with YARA yet'}
          description="Runs the built-in rules and every enabled imported rule file. Manage rules on the project's YARA tab."
          headingLevel={3}
          size="sm"
          actions={buttons}
        />
      </div>
    );
  const { result, data } = state.detail;
  return (
    <div className="fp-stack">
      {(error || state.error) && <MessageStrip tone="error">{error ?? state.error}</MessageStrip>}
      {result.status === 'failed' && <MessageStrip tone="error">YARA failed on this artifact: {result.error}</MessageStrip>}
      <div className="fp-form-row fp-analysis-bar">
        {buttons}
        <ResultProvenance result={result} />
      </div>
      {data && data.matches.length === 0 && <MessageStrip tone="success">No rule matched ({data.rules} rules).</MessageStrip>}
      {data?.matches.map((m) => (
        <Card
          key={`${m.namespace}:${m.rule}`}
          title={String(m.meta.title ?? m.rule)}
          subtitle={`${m.rule} · ${m.namespace}${m.tags.length ? ` · ${m.tags.join(', ')}` : ''}`}
        >
          <div className="fp-stack">
            <span>
              <SeverityBadge severity={String(m.meta.severity ?? 'NOTICE').toUpperCase()} /> {m.meta.description ? String(m.meta.description) : null}
            </span>
            <ul className="fp-finding-list" aria-label={`Strings matched by ${m.rule}`}>
              {m.strings.map((s) => (
                <li key={s.identifier}>
                  <code className="fp-mono">{s.identifier}</code> <span className="fp-hint">{s.count} match{s.count === 1 ? '' : 'es'}</span>
                  {s.instances.map((inst) => (
                    <div key={inst.offset} className="fp-mono">
                      <button type="button" className="fp-link" onClick={() => onJump(inst.offset, inst.length)}>
                        {formatOffset(inst.offset)}
                      </button>{' '}
                      <span className="fp-string">{inst.text}</span>
                    </div>
                  ))}
                </li>
              ))}
            </ul>
          </div>
        </Card>
      ))}
    </div>
  );
}
