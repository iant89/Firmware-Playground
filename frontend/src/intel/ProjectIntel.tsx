import { useEffect, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Input,
  MessageStrip,
  Pagination,
  SearchField,
  SegmentedButton,
  Select,
  Switch,
  Table,
  TextArea,
  type TableColumn,
} from '@enterprise-ui/react';
import {
  analysisApi,
  intelApi,
  SEVERITIES,
  SEVERITY_LABELS,
  type GlobalSearch,
  type FindingsPage,
  type ProjectAnalysisRow,
  type Severity,
  type YaraStatus,
} from '../lib/api';
import { plural, type OpenArtifact } from '../lib/navigation';
import { useAnalysisContext } from '../analysis/useAnalysis';
import { FindingsTable, SeverityBadge } from './ArtifactIntel';

const PAGE = 100;
const SOURCE_LABELS: Record<string, string> = {
  strings: 'Strings',
  yara: 'YARA',
  'config-analyzer': 'Configuration',
  'web-analyzer': 'Web application',
  'elf-analyzer': 'ELF',
  'vulnerability-matcher': 'Vulnerabilities',
};

// --- Findings ---------------------------------------------------------------------------------

/** Every finding in the project (spec section 42), most severe first, each linked to its artifact and view. */
export function FindingsView({ projectId, onOpen }: { projectId: string; onOpen: OpenArtifact }) {
  const { version } = useAnalysisContext();
  const [severity, setSeverity] = useState<Severity[]>([]);
  const [source, setSource] = useState('');
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  const [data, setData] = useState<FindingsPage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let live = true;
    setLoading(true);
    intelApi
      .findings(projectId, { severity: severity.length ? severity : undefined, source: source ? [source] : undefined, q: query || undefined, offset: (page - 1) * PAGE, limit: PAGE })
      .then((d) => live && (setData(d), setError(null)))
      .catch((e: Error) => live && setError(e.message))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [projectId, severity, source, query, page, version]);

  const counts = data?.by_severity ?? {};
  const sources = Object.entries(data?.by_source ?? {});
  return (
    <Card title="Findings" subtitle={data ? `${data.total.toLocaleString()} findings` : 'Loading…'}>
      <div className="fp-stack">
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        <div className="fp-form-row">
          <SegmentedButton
            aria-label="Severity"
            size="sm"
            selectionMode="multiple"
            value={severity}
            onChange={(v) => (setSeverity(v as Severity[]), setPage(1))}
            items={SEVERITIES.map((s) => ({ value: s, label: `${SEVERITY_LABELS[s]} (${(counts[s] ?? 0).toLocaleString()})` }))}
          />
          <Select
            label="Source"
            size="sm"
            value={source}
            onChange={(v) => (setSource(v ?? ''), setPage(1))}
            options={[{ value: '', label: 'All analyzers' }, ...sources.map(([s, n]) => ({ value: s, label: `${SOURCE_LABELS[s] ?? s} (${n.toLocaleString()})` }))]}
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
              label="Search findings"
              size="sm"
              value={q}
              onChange={setQ}
              onSearch={(v) => (setPage(1), setQuery(v.trim()))}
              onClear={() => (setQ(''), setQuery(''), setPage(1))}
            />
          </form>
        </div>
        {data && data.total === 0 && !loading ? (
          <EmptyState
            title={query || severity.length || source ? 'No findings match' : 'No findings yet'}
            description="Findings appear as analyzers finish: strings, configuration, web application, ELF and YARA."
            headingLevel={3}
            size="sm"
          />
        ) : (
          <FindingsTable items={data?.items ?? []} loading={loading && !data} onOpen={(f) => onOpen(f.artifact.id, f.location)} />
        )}
        {data && data.total > PAGE && <Pagination page={page} onPageChange={setPage} totalItems={data.total} pageSize={PAGE} showSummary />}
      </div>
    </Card>
  );
}

// --- Global search ------------------------------------------------------------------------------

/** Global search (spec section 45). Every hit opens its artifact in the matching view. */
export function SearchView({ projectId, onOpen }: { projectId: string; onOpen: OpenArtifact }) {
  const [q, setQ] = useState('');
  const [result, setResult] = useState<GlobalSearch | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (text: string, kind?: string) => {
    const query = text.trim();
    if (query.length < 2) {
      setError('Type at least two characters.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      if (kind) {
        const more = await intelApi.search(projectId, query, [kind], 200);
        setResult((r) => (r ? { ...r, groups: r.groups.map((g) => (g.kind === kind ? more.groups[0] ?? g : g)) } : more));
        setExpanded(kind);
      } else {
        setResult(await intelApi.search(projectId, query));
        setExpanded(null);
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fp-stack">
      <Card title="Search" subtitle="Artifact names, paths, strings, symbols, functions, decompiled code, configuration, URLs, IP addresses, endpoints, findings and YARA matches">
        <form
          className="fp-form-row"
          role="search"
          onSubmit={(e) => {
            e.preventDefault();
            void run(q);
          }}
        >
          <SearchField label="Search this firmware" value={q} onChange={setQ} onSearch={(v) => void run(v)} onClear={() => (setQ(''), setResult(null))} loading={loading} />
          <Button type="submit" variant="primary" loading={loading}>
            Search
          </Button>
        </form>
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
      </Card>
      {result && result.groups.length === 0 && <EmptyState title={`Nothing matches “${result.query}”`} headingLevel={3} size="sm" />}
      {result?.groups.map((g) => (
        <Card key={g.kind} title={g.label} subtitle={g.total >= 1000 ? 'More than 1,000 matches' : `${g.total.toLocaleString()} ${g.total === 1 ? 'match' : 'matches'}`}>
          <ul className="fp-search-hits">
            {g.hits.map((h, i) => (
              <li key={`${h.artifact.id}-${i}`}>
                <button type="button" className="fp-link fp-search-hit" onClick={() => onOpen(h.artifact.id, h.location)}>
                  <span className="fp-mono fp-string">{h.text}</span>
                </button>
                <span className="fp-hint">
                  {h.severity && <SeverityBadge severity={h.severity} />} <span className="fp-mono">{h.artifact.path}</span>
                  {h.context ? ` · ${h.context}` : ''}
                </span>
              </li>
            ))}
          </ul>
          {g.total > g.hits.length && expanded !== g.kind && (
            <Button size="sm" variant="secondary" onClick={() => void run(result.query, g.kind)}>
              Show up to 200
            </Button>
          )}
        </Card>
      ))}
    </div>
  );
}

// --- Configuration and web applications ----------------------------------------------------------

/** Configuration files and web applications across the project (spec sections 20 and 21). */
export function ConfigWebView({ projectId, onOpen }: { projectId: string; onOpen: OpenArtifact }) {
  const { version } = useAnalysisContext();
  const [config, setConfig] = useState<ProjectAnalysisRow[] | null>(null);
  const [web, setWeb] = useState<ProjectAnalysisRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    Promise.all([analysisApi.listProjectAnalysis(projectId, 'config-analyzer'), analysisApi.listProjectAnalysis(projectId, 'web-analyzer')])
      .then(([c, w]) => live && (setConfig(c), setWeb(w), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, version]);

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;

  const findingsCell = (r: ProjectAnalysisRow) => {
    const f = (r.result.summary.findings ?? {}) as Record<string, number>;
    const parts = SEVERITIES.filter((s) => f[s]).map((s) => (
      <Badge key={s} tone={s === 'CRITICAL' ? 'error' : s === 'WARNING' ? 'warning' : s === 'NOTICE' ? 'information' : 'neutral'}>
        {f[s]} {SEVERITY_LABELS[s].toLowerCase()}
      </Badge>
    ));
    return parts.length ? <span className="fp-tags">{parts}</span> : '—';
  };
  const configColumns: TableColumn<ProjectAnalysisRow>[] = [
    {
      id: 'path',
      header: 'File',
      rowHeader: true,
      wrap: true,
      cell: (r) => (
        <button type="button" className="fp-link fp-mono" onClick={() => onOpen(r.artifact.id, { view: 'config' })}>
          {r.artifact.path}
        </button>
      ),
    },
    { id: 'format', header: 'Format', cell: (r) => String(r.result.summary.title ?? r.result.summary.format ?? '—') },
    { id: 'records', header: 'Entries', align: 'end', cell: (r) => Number(r.result.summary.records ?? 0).toLocaleString() },
    { id: 'findings', header: 'Findings', cell: findingsCell },
    { id: 'status', header: 'Status', cell: (r) => <Badge tone={r.result.status === 'complete' ? 'success' : 'error'}>{r.result.status}</Badge> },
  ];
  return (
    <div className="fp-stack">
      <Card title="Web applications" subtitle="Web roots and web servers found in the extracted filesystems">
        {web && web.length === 0 ? (
          <p>No web root (/www, /htdocs, /web, /var/www…) or web server binary was found.</p>
        ) : (
          <ul className="fp-finding-list">
            {(web ?? []).map((r) => {
              const counts = (r.result.summary.counts ?? {}) as Record<string, number>;
              return (
                <li key={r.artifact.id}>
                  <button type="button" className="fp-link fp-mono" onClick={() => onOpen(r.artifact.id, { view: 'web' })}>
                    {r.artifact.path}
                  </button>{' '}
                  <span className="fp-hint">
                    {plural(counts.pages ?? 0, 'page')} · {plural(counts.javascript ?? 0, 'script')} · {counts.cgi ?? 0} CGI · {plural(counts.endpoints ?? 0, 'endpoint')}
                    {r.result.summary.flagged_endpoints ? ` · ${String(r.result.summary.flagged_endpoints)} flagged` : ''}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </Card>
      <Card title="Configuration" subtitle="Configuration files parsed by the configuration analyzer, and U-Boot / NVRAM blocks in the image">
        <Table
          columns={configColumns}
          data={config ?? []}
          loading={config == null}
          getRowId={(r) => r.artifact.id}
          caption="Configuration files"
          hideCaption
          responsive="stack"
          maxHeight={640}
          emptyState={<p>No configuration files analyzed yet.</p>}
        />
      </Card>
    </div>
  );
}

// --- YARA rules ------------------------------------------------------------------------------------

/** YARA rule management (spec section 22): built-in rules, imported rule files, project-wide scan and export. */
export function YaraRulesView({ projectId, firmwareId }: { projectId: string; firmwareId: string }) {
  const { jobs } = useAnalysisContext();
  const [status, setStatus] = useState<YaraStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [source, setSource] = useState('');
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [scanJob, setScanJob] = useState<string | null>(null);
  const scanning = jobs.some((j) => j.tool === 'analyze-yara' && (j.status === 'queued' || j.status === 'running'));

  const load = () =>
    intelApi
      .yara()
      .then((s) => (setStatus(s), setError(null)))
      .catch((e: Error) => setError(e.message));
  useEffect(() => {
    void load();
  }, []);

  const save = async () => {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const rule = await intelApi.importRule({ name: name.trim(), source });
      setNotice(`Imported ${rule.rule_names.length} rule${rule.rule_names.length === 1 ? '' : 's'}: ${rule.rule_names.join(', ')}. Scan again to apply them.`);
      setName('');
      setSource('');
      await load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const scanAll = async () => {
    setError(null);
    try {
      setScanJob((await intelApi.scanYara(projectId, firmwareId, { recursive: true })).id);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const readFile = async (file: File | undefined) => {
    if (!file) return;
    setSource(await file.text());
    if (!name) setName(file.name.replace(/\.(yara?|rules?)$/i, ''));
  };

  if (!status) return error ? <MessageStrip tone="error">{error}</MessageStrip> : <p>Loading YARA…</p>;
  const lastScan = scanJob ? jobs.find((j) => j.id === scanJob) : undefined;
  return (
    <div className="fp-stack">
      {!status.available && (
        <MessageStrip tone="information">
          YARA is not installed on the server, so rules cannot run. Everything else works without it. Install it with <code>pip install yara-python</code> (the Docker image
          includes it).
        </MessageStrip>
      )}
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      {notice && <MessageStrip tone="success">{notice}</MessageStrip>}
      <Card title="Scan" subtitle={status.available ? `YARA ${status.version} · rule set ${status.ruleset?.slice(0, 12) ?? '—'}` : 'Unavailable'}>
        <div className="fp-form-row">
          <Button variant="primary" onClick={scanAll} disabled={!status.available || scanning} loading={scanning}>
            {scanning ? 'Scanning…' : 'Scan the whole firmware'}
          </Button>
          <a className="fp-link" href={intelApi.yaraExportUrl(projectId)} download>
            Export matches (JSON)
          </a>
        </div>
        {lastScan?.output && <p className="fp-hint">{lastScan.output}</p>}
        <p className="fp-hint">
          Scans the firmware image and every extracted file. Results are cached by file content and rule set, so unchanged files are not scanned twice. Matches
          appear under Findings.
        </p>
      </Card>
      <Card title="Rules" subtitle="Built-in rules always run. Imported rule files run while enabled.">
        <ul className="fp-finding-list">
          {status.rules.map((r) => (
            <li key={r.id}>
              <span className="fp-form-row">
                <strong>{r.name}</strong>
                <Badge tone={r.builtin ? 'information' : 'neutral'}>{r.builtin ? 'Built-in' : 'Imported'}</Badge>
                {!r.builtin && (
                  <>
                    <Switch
                      label="Enabled"
                      checked={r.enabled}
                      onChange={(checked) => void intelApi.updateRule(r.id, { enabled: checked }).then(load, (e: Error) => setError(e.message))}
                    />
                    <Button size="sm" variant="secondary" onClick={() => void intelApi.deleteRule(r.id).then(load, (e: Error) => setError(e.message))}>
                      Delete
                    </Button>
                  </>
                )}
              </span>
              <div className="fp-hint fp-mono">{r.rule_names.join(', ')}</div>
              {r.source && (
                <details>
                  <summary>Source</summary>
                  <pre className="fp-log fp-mono">{r.source}</pre>
                </details>
              )}
            </li>
          ))}
        </ul>
      </Card>
      <Card title="Import rules" subtitle="A .yar file that compiles on its own. include is not allowed.">
        <form
          className="fp-stack"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <Input aria-label="Rule file name" placeholder="Name, for example vendor-backdoors" value={name} onChange={(e) => setName(e.target.value)} />
          <input type="file" accept=".yar,.yara,.rule,.rules,text/plain" aria-label="Load a rule file" onChange={(e) => void readFile(e.target.files?.[0])} />
          <TextArea
            aria-label="Rule source"
            rows={10}
            className="fp-mono"
            placeholder={'rule Example {\n  meta:\n    severity = "WARNING"\n    title = "Example finding"\n  strings:\n    $a = "secret"\n  condition:\n    $a\n}'}
            value={source}
            onChange={(e) => setSource(e.target.value)}
          />
          <p className="fp-hint">
            Optional meta fields set the finding: <code>severity</code> (INFORMATION, NOTICE, WARNING, CRITICAL), <code>title</code> and <code>description</code>.
          </p>
          <div className="fp-form-row">
            <Button type="submit" variant="primary" loading={saving} disabled={!status.available || !name.trim() || !source.trim()}>
              Import
            </Button>
          </div>
        </form>
      </Card>
    </div>
  );
}
