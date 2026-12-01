import { useCallback, useEffect, useState } from 'react';
import { Badge, Button, Card, MessageStrip, MetricCard, ProgressBar, Tab, TabList, TabPanel, Table, Tabs, type TableColumn } from '@enterprise-ui/react';
import { formatBytes, formatOffset, formatTime } from '../lib/format';
import { plural } from '../lib/navigation';
import { useProjectJobs } from '../lib/useJobs';
import { compareApi, percent, type Comparison, type LayoutRow, type Overview } from './compareApi';
import { StatusBadge } from './ComparisonsPage';
import { AnalysisChanges, BinaryView, FilesView, FindingsChanges, FunctionsView, StringsChanges } from './CompareViews';
import type { FileEntry } from './compareApi';

/** One comparison: summary, files, functions, binary regions, strings, configuration and executables, findings. */
export function ComparisonView({ comparisonId }: { comparisonId: string }) {
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState('overview');
  const [version, setVersion] = useState(0);
  // A pair picked in the Files view, shown in the Functions view.
  const [focusPair, setFocusPair] = useState<{ a: string; b: string; path: string } | null>(null);

  const refresh = useCallback(async () => {
    try {
      const c = await compareApi.get(comparisonId);
      setComparison(c);
      setOverview(c.status === 'complete' ? await compareApi.overview(comparisonId) : null);
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [comparisonId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const jobs = useProjectJobs(comparison?.target.project_id ?? '', (job) => {
    if (job.tool === 'compare-firmware' && job.params?.comparison_id === comparisonId) {
      void refresh();
      setVersion((v) => v + 1);
    }
    if (job.tool === 'compare-files' && job.params?.comparison_id === comparisonId) setVersion((v) => v + 1);
    if (job.tool.startsWith('analyze-') || job.tool === 'discover-firmware') void refresh();
  });
  const job = comparison?.job_id ? jobs.find((j) => j.id === comparison.job_id) : undefined;
  const running = comparison?.status === 'queued' || comparison?.status === 'running' || job?.status === 'queued' || job?.status === 'running';

  const rerun = async (force: boolean) => {
    try {
      const { comparison: c } = await compareApi.run(comparisonId, force);
      setComparison(c);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  if (error && !comparison) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!comparison) return <p>Loading comparison…</p>;

  const openFunctions = (entry: FileEntry) => {
    if (entry.a_id && entry.b_id) {
      setFocusPair({ a: entry.a_id, b: entry.b_id, path: entry.path });
      setTab('functions');
    }
  };

  return (
    <div className="fp-stack">
      <Card
        title={comparison.name}
        subtitle={`${comparison.base.firmware ?? comparison.base.project} → ${comparison.target.firmware ?? comparison.target.project}`}
      >
        <div className="fp-stack">
          <div className="fp-form-row">
            <StatusBadge comparison={comparison} />
            {comparison.cached && <Badge tone="information">Stored result reused</Badge>}
            <span className="fp-hint">
              Base <a href={`#/projects/${encodeURIComponent(comparison.base.project_id)}`}>{comparison.base.project}</a> · target{' '}
              <a href={`#/projects/${encodeURIComponent(comparison.target.project_id)}`}>{comparison.target.project}</a>
              {comparison.ended_at ? ` · finished ${formatTime(comparison.ended_at)}` : ''}
            </span>
          </div>
          {comparison.stale && (
            <MessageStrip tone="warning">
              Discovery or analysis ran in one of the projects after this comparison. Run it again to include the new results.
            </MessageStrip>
          )}
          {comparison.error && <MessageStrip tone="error">{comparison.error}</MessageStrip>}
          {error && <MessageStrip tone="error">{error}</MessageStrip>}
          {running && (
            <ProgressBar value={Math.round((job?.progress ?? 0) * 100)} max={100} label={job?.logs.at(-1) ?? 'Comparing'} aria-label="Comparison progress" />
          )}
          <div className="fp-form-row">
            <Button size="sm" variant="secondary" disabled={running} onClick={() => void rerun(false)}>
              Run again
            </Button>
            <Button size="sm" variant="secondary" disabled={running} onClick={() => void rerun(true)}>
              Recompute everything
            </Button>
          </div>
          {job && job.logs.length > 1 && (
            <details>
              <summary>Log ({job.logs.length} lines)</summary>
              <pre className="fp-log fp-mono">{job.logs.join('\n')}</pre>
            </details>
          )}
        </div>
      </Card>

      {comparison.status === 'complete' && overview && (
        <Tabs value={tab} onValueChange={setTab} activation="manual">
          <TabList aria-label="Comparison views">
            <Tab value="overview">Overview</Tab>
            <Tab value="files" count={(overview.filesystem.files.added ?? 0) + (overview.filesystem.files.removed ?? 0) + (overview.filesystem.files.modified ?? 0)}>
              Files
            </Tab>
            <Tab value="functions" count={overview.summary.binaries_modified}>
              Functions
            </Tab>
            <Tab value="binary" count={overview.summary.changed_regions ?? undefined}>
              Binary
            </Tab>
            <Tab value="strings">Strings</Tab>
            <Tab value="analysis" count={overview.counts.config + overview.counts.elf + overview.counts.web}>
              Config &amp; executables
            </Tab>
            <Tab value="findings" count={overview.findings.new_count + overview.findings.resolved_count}>
              Findings
            </Tab>
          </TabList>
          <TabPanel value="overview">
            <OverviewPanel overview={overview} comparison={comparison} onTab={setTab} />
          </TabPanel>
          <TabPanel value="files">
            {tab === 'files' && <FilesView comparison={comparison} version={version} onFunctions={openFunctions} />}
          </TabPanel>
          <TabPanel value="functions">
            {tab === 'functions' && <FunctionsView comparison={comparison} version={version} focus={focusPair} />}
          </TabPanel>
          <TabPanel value="binary">{tab === 'binary' && <BinaryView comparison={comparison} overview={overview} />}</TabPanel>
          <TabPanel value="strings">{tab === 'strings' && <StringsChanges comparison={comparison} overview={overview} />}</TabPanel>
          <TabPanel value="analysis">{tab === 'analysis' && <AnalysisChanges comparison={comparison} />}</TabPanel>
          <TabPanel value="findings">{tab === 'findings' && <FindingsChanges comparison={comparison} overview={overview} />}</TabPanel>
        </Tabs>
      )}
    </div>
  );
}

function OverviewPanel({ overview, comparison, onTab }: { overview: Overview; comparison: Comparison; onTab: (tab: string) => void }) {
  const s = overview.summary;
  const hashes = overview.firmware.hashes;
  const rows = (['name', 'size', 'sha256', 'sha1', 'md5', 'entropy', 'architecture', 'detection', 'mime'] as const).map((key) => ({ key, ...hashes[key] }));
  const fmt = (key: string, v: unknown) =>
    v == null ? '—' : key === 'size' ? formatBytes(v as number) : key === 'entropy' ? `${(v as number).toFixed(3)} bits/byte` : String(v);
  const hashColumns: TableColumn<(typeof rows)[number]>[] = [
    { id: 'key', header: 'Property', rowHeader: true, cell: (r) => r.key },
    { id: 'changed', header: 'Change', cell: (r) => (r.changed ? <Badge tone="warning">Changed</Badge> : <Badge tone="neutral">Same</Badge>) },
    { id: 'a', header: 'Base', wrap: true, cell: (r) => <span className="fp-mono fp-breakall">{fmt(r.key, r.a)}</span> },
    { id: 'b', header: 'Target', wrap: true, cell: (r) => <span className="fp-mono fp-breakall">{fmt(r.key, r.b)}</span> },
  ];
  return (
    <div className="fp-stack">
      {s.identical && <MessageStrip tone="success">The two firmware images are byte for byte identical.</MessageStrip>}
      {overview.notes.map((n) => (
        <MessageStrip key={n} tone="information">
          {n}
        </MessageStrip>
      ))}
      <div className="fp-metrics">
        <MetricCard
          title="Files"
          value={`+${s.files_added ?? 0} −${s.files_removed ?? 0} ~${s.files_modified ?? 0}`}
          subtitle={`${s.files_moved ?? 0} moved`}
          onClick={() => onTab('files')}
          headingLevel={3}
        />
        <MetricCard
          title="Functions"
          value={`+${s.functions_added ?? 0} −${s.functions_removed ?? 0} ~${s.functions_modified ?? 0}`}
          subtitle={`in ${s.binaries_compared ?? 0} of ${s.binaries_modified ?? 0} changed executables`}
          onClick={() => onTab('functions')}
          headingLevel={3}
        />
        <MetricCard title="Image similarity" value={percent(s.similarity)} subtitle={plural(s.changed_regions ?? 0, 'changed region')} onClick={() => onTab('binary')} headingLevel={3} />
        <MetricCard
          title="Findings"
          value={`+${s.findings_new ?? 0} −${s.findings_resolved ?? 0}`}
          subtitle={`${s.new_critical ?? 0} new critical`}
          tone={(s.new_critical ?? 0) > 0 ? 'error' : undefined}
          onClick={() => onTab('findings')}
          headingLevel={3}
        />
        <MetricCard
          title="Strings"
          value={s.strings_added == null ? '—' : `+${s.strings_added} −${s.strings_removed ?? 0}`}
          subtitle="in the firmware image"
          onClick={() => onTab('strings')}
          headingLevel={3}
        />
        <MetricCard
          title="Config & hardening"
          value={`${s.config_files_changed ?? 0} files`}
          subtitle={`${s.hardening_weakened ?? 0} executables with weaker hardening`}
          tone={(s.hardening_weakened ?? 0) > 0 ? 'warning' : undefined}
          onClick={() => onTab('analysis')}
          headingLevel={3}
        />
      </div>
      <Card title="Firmware images" subtitle="Hashes and properties">
        <Table columns={hashColumns} data={rows} getRowId={(r) => r.key} caption="Firmware properties" hideCaption responsive="stack" />
      </Card>
      <LayoutCard rows={overview.firmware.layout.structures} />
      <Card title="Reproducibility" subtitle="What this result was computed from">
        <dl className="fp-facts">
          <dt>Comparison engine</dt>
          <dd>{overview.engine_version}</dd>
          <dt>Inputs digest</dt>
          <dd className="fp-mono">{overview.inputs.digest}</dd>
          <dt>Base SHA-256</dt>
          <dd className="fp-mono">{overview.inputs.base_firmware_sha256}</dd>
          <dt>Target SHA-256</dt>
          <dd className="fp-mono">{overview.inputs.target_firmware_sha256}</dd>
          <dt>Configuration</dt>
          <dd className="fp-mono">{JSON.stringify(overview.config)}</dd>
          <dt>Stored result</dt>
          <dd>{comparison.cached ? 'Reused: nothing changed since the last run' : 'Computed in this run'}</dd>
        </dl>
      </Card>
    </div>
  );
}

function LayoutCard({ rows }: { rows: LayoutRow[] }) {
  const columns: TableColumn<LayoutRow>[] = [
    { id: 'status', header: 'Change', cell: (r) => <Badge tone={r.status === 'added' ? 'success' : r.status === 'removed' ? 'error' : r.status === 'unchanged' ? 'neutral' : 'warning'}>{r.status}</Badge> },
    { id: 'label', header: 'Structure', rowHeader: true, wrap: true, cell: (r) => r.label },
    { id: 'a', header: 'Base offset · size', cell: (r) => (r.a ? <span className="fp-mono">{formatOffset(r.a.offset)} · {formatBytes(r.a.size)}</span> : '—') },
    { id: 'b', header: 'Target offset · size', cell: (r) => (r.b ? <span className="fp-mono">{formatOffset(r.b.offset)} · {formatBytes(r.b.size)}</span> : '—') },
  ];
  return (
    <Card title="Firmware layout" subtitle="Structures found by the signature engine, aligned between the two images">
      <Table
        columns={columns}
        data={rows}
        getRowId={(r) => `${r.label}-${r.a?.offset ?? 'x'}-${r.b?.offset ?? 'x'}`}
        caption="Layout"
        hideCaption
        responsive="stack"
        emptyState="No structures detected"
      />
    </Card>
  );
}
