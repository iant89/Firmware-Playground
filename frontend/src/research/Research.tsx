import { useCallback, useEffect, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  DescriptionList,
  EmptyState,
  Input,
  MessageStrip,
  Pagination,
  SearchField,
  Switch,
  Table,
  TextArea,
  type TableColumn,
} from '@enterprise-ui/react';
import {
  intelApi,
  researchApi,
  type Artifact,
  type EmulationResult,
  type FindingsPage,
  type ResearchContext,
  type ResearchRun,
  type ResearchStatus,
  type RunStatus,
  type SyscallPage,
} from '../lib/api';
import { formatBytes, formatTime } from '../lib/format';
import { plural, type OpenArtifact } from '../lib/navigation';
import { FindingsTable } from '../intel/ArtifactIntel';

const ACTIVE: RunStatus[] = ['queued', 'running'];
const SYSCALL_PAGE = 200;

export function runTone(status: RunStatus): 'success' | 'error' | 'warning' | 'information' | 'neutral' {
  if (status === 'complete') return 'success';
  if (status === 'failed' || status === 'refused') return 'error';
  if (status === 'cancelled') return 'warning';
  return 'information';
}

export function hex(value: number | null | undefined): string {
  return value == null ? '—' : `0x${value.toString(16)}`;
}

/** One line on how a run ended. */
export function runOutcome(run: ResearchRun): string {
  if (ACTIVE.includes(run.status)) return run.status === 'queued' ? 'Waiting for the research worker' : 'Running in the research worker';
  if (run.status !== 'complete') return run.error ?? run.status;
  const s = run.summary;
  const end = s.timed_out ? 'stopped at the time limit' : s.signal ? `ended by ${s.signal}` : `exit code ${s.exit_code ?? '?'}`;
  const parts = [end, plural(s.syscalls ?? 0, 'system call')];
  if (s.listening?.length) parts.push(`listens on ${s.listening.join(', ')}`);
  if (s.gdb_stops != null) parts.push(plural(s.gdb_stops, 'GDB stop'));
  return parts.join(' · ');
}

/** Lines of `KEY=VALUE` into an environment. Blank lines are skipped; a line without `=` is an error. */
export function parseEnv(text: string): Record<string, string> {
  const env: Record<string, string> = {};
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    const at = line.indexOf('=');
    if (at <= 0) throw new Error(`"${line}" is not KEY=VALUE`);
    env[line.slice(0, at)] = line.slice(at + 1);
  }
  return env;
}

function useStatus(): [ResearchStatus | null, string | null, () => void] {
  const [status, setStatus] = useState<ResearchStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(() => {
    researchApi
      .status()
      .then((s) => (setStatus(s), setError(null)))
      .catch((e: Error) => setError(e.message));
  }, []);
  useEffect(() => {
    load();
    const timer = window.setInterval(load, 5000);
    return () => window.clearInterval(timer);
  }, [load]);
  return [status, error, load];
}

// --- Worker status ------------------------------------------------------------------------------

const CHECK_LABELS: Record<string, string> = {
  network: 'No network',
  user: 'Not root',
  capabilities: 'No capabilities',
  no_new_privs: 'No new privileges',
  data_read_only: 'No project data',
  seccomp: 'Seccomp profile',
  memory_limit: 'Memory limit',
  pids_limit: 'Process limit',
};

/** Whether the isolated research worker is up, what it checked about its own boundary, and its tools. */
export function WorkerStatus({ status }: { status: ResearchStatus }) {
  const tone = status.isolated ? 'success' : status.online ? 'error' : 'neutral';
  const label = status.isolated ? 'Isolated' : status.online ? 'Not isolated' : status.enabled ? 'Not running' : 'Disabled';
  return (
    <Card title="Research worker" subtitle="Emulation and GDB run only in this separate, isolated container (spec section 36).">
      <div className="fp-stack">
        <div className="fp-form-row">
          <Badge tone={tone}>{label}</Badge>
          {status.worker?.worker_id && <span className="fp-hint fp-mono">worker {status.worker.worker_id}</span>}
          {status.worker?.busy && <Badge tone="information">Busy</Badge>}
        </div>
        {status.reasons.map((r) => (
          <MessageStrip key={r} tone={status.online ? 'warning' : 'information'}>
            {r}
          </MessageStrip>
        ))}
        {status.isolation && (
          <ul className="fp-tools" aria-label="Isolation checks">
            {status.isolation.checks.map((c) => (
              <li key={c.name}>
                <Badge tone={c.ok ? 'success' : c.required ? 'error' : 'neutral'}>{c.ok ? 'Pass' : c.required ? 'Fail' : 'Off'}</Badge>{' '}
                <strong>{CHECK_LABELS[c.name] ?? c.name}</strong>
                {!c.required && <span className="fp-hint"> (informational)</span>} <span className="fp-hint">{c.detail}</span>
              </li>
            ))}
          </ul>
        )}
        {status.online && (
          <ul className="fp-tools" aria-label="Research tools">
            {Object.entries(status.tools).map(([name, tool]) => (
              <li key={name}>
                <Badge tone={tool.installed ? 'success' : 'neutral'}>{tool.installed ? 'Installed' : 'Not found'}</Badge> <strong>{name}</strong>
                {tool.version ? ` ${tool.version}` : ''}
                {tool.targets?.length ? <span className="fp-hint"> {tool.targets.length} targets</span> : null}
                {tool.note ? <span className="fp-hint"> {tool.note}</span> : null}
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}

// --- Project tab -----------------------------------------------------------------------------------

/** Project Research tab: worker status, every run, and the behaviour findings emulation produced. */
export function ResearchView({ projectId, onOpen, version }: { projectId: string; onOpen: OpenArtifact; version: number }) {
  const [status, statusError] = useStatus();
  const [runs, setRuns] = useState<ResearchRun[] | null>(null);
  const [findings, setFindings] = useState<FindingsPage | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    Promise.all([researchApi.runs(projectId, { limit: 200 }), intelApi.findings(projectId, { category_prefix: ['dynamic:'], limit: 200 })])
      .then(([r, f]) => live && (setRuns(r.items), setFindings(f), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, version]);

  return (
    <div className="fp-stack">
      {statusError && <MessageStrip tone="error">{statusError}</MessageStrip>}
      {status && <WorkerStatus status={status} />}
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      <Card title="Emulation runs" subtitle="Start a run from an ELF file's Dynamic tab in Files.">
        {runs && runs.length === 0 ? (
          <EmptyState
            title="No runs yet"
            description="Open an ELF executable in the Files tab and use its Dynamic tab to run it under QEMU with syscall tracing and GDB breakpoints."
            headingLevel={3}
            size="sm"
          />
        ) : (
          <RunsTable runs={runs ?? []} loading={runs == null} onSelect={setSelected} onOpenArtifact={(id) => onOpen(id, { view: 'research' })} />
        )}
      </Card>
      {selected && <RunDetail projectId={projectId} runId={selected} />}
      <Card title="Behaviour findings" subtitle="What programs did while emulated: ports, shell commands, sensitive files, devices, crashes.">
        {findings && findings.total === 0 ? (
          <p className="fp-hint">No behaviour findings yet.</p>
        ) : (
          <FindingsTable items={findings?.items ?? []} loading={findings == null} onOpen={(f) => onOpen(f.artifact.id, f.location)} />
        )}
      </Card>
    </div>
  );
}

function RunsTable({
  runs,
  loading,
  onSelect,
  onOpenArtifact,
}: {
  runs: ResearchRun[];
  loading: boolean;
  onSelect: (id: string) => void;
  onOpenArtifact?: (artifactId: string) => void;
}) {
  const columns: TableColumn<ResearchRun>[] = [
    { id: 'status', header: 'Status', minWidth: 110, cell: (r) => <Badge tone={runTone(r.status)}>{r.status}</Badge> },
    {
      id: 'title',
      header: 'Command',
      rowHeader: true,
      wrap: true,
      cell: (r) => (
        <button type="button" className="fp-link fp-mono" onClick={() => onSelect(r.id)}>
          {r.title}
        </button>
      ),
    },
    { id: 'outcome', header: 'Outcome', wrap: true, cell: (r) => runOutcome(r) },
    { id: 'when', header: 'Started', cell: (r) => formatTime(r.created_at) },
    ...(onOpenArtifact
      ? [
          {
            id: 'artifact',
            header: 'Artifact',
            cell: (r: ResearchRun) => (
              <button type="button" className="fp-link" onClick={() => onOpenArtifact(r.artifact_id)}>
                Open
              </button>
            ),
          },
        ]
      : []),
  ];
  return <Table columns={columns} data={runs} loading={loading} getRowId={(r) => r.id} caption="Emulation runs" hideCaption responsive="stack" maxHeight={480} />;
}

// --- Artifact tab ----------------------------------------------------------------------------------

/** The Dynamic tab of an ELF artifact: run it under QEMU in the research worker and read the results. */
export function ArtifactResearch({ projectId, artifact, runId }: { projectId: string; artifact: Artifact; runId?: string | null }) {
  const [context, setContext] = useState<ResearchContext | null>(null);
  const [runs, setRuns] = useState<ResearchRun[] | null>(null);
  const [selected, setSelected] = useState<string | null>(runId ?? null);
  const [error, setError] = useState<string | null>(null);
  const [version, setVersion] = useState(0);

  useEffect(() => {
    setSelected(runId ?? null);
  }, [runId]);

  useEffect(() => {
    let live = true;
    Promise.all([researchApi.context(projectId, artifact.id), researchApi.runs(projectId, { artifact_id: artifact.id, limit: 50 })])
      .then(([c, r]) => live && (setContext(c), setRuns(r.items), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, artifact.id, version]);

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!context) return <p>Loading…</p>;
  if (!context.runnable) return <MessageStrip tone="information">Only ELF executables can be emulated.</MessageStrip>;

  return (
    <div className="fp-stack">
      {!context.status.ready.emulate && <WorkerStatus status={context.status} />}
      <EmulateForm
        projectId={projectId}
        artifact={artifact}
        context={context}
        onStarted={(run) => {
          setSelected(run.id);
          setVersion((v) => v + 1);
        }}
      />
      {runs && runs.length > 0 && (
        <Card title="Runs of this file">
          <RunsTable runs={runs} loading={false} onSelect={setSelected} />
        </Card>
      )}
      {selected && <RunDetail projectId={projectId} runId={selected} onChange={() => setVersion((v) => v + 1)} />}
    </div>
  );
}

function EmulateForm({ projectId, artifact, context, onStarted }: { projectId: string; artifact: Artifact; context: ResearchContext; onStarted: (run: ResearchRun) => void }) {
  const [args, setArgs] = useState('');
  const [env, setEnv] = useState('');
  const [stdin, setStdin] = useState('');
  const [timeout, setTimeoutValue] = useState('30');
  const [strace, setStrace] = useState(true);
  const [useRootfs, setUseRootfs] = useState(true);
  const [breakpoints, setBreakpoints] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ready = context.status.ready.emulate;
  const gdbReady = context.status.ready.gdb;

  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      const bps = breakpoints
        .split(/[\s,]+/)
        .map((b) => b.trim())
        .filter(Boolean);
      const run = await researchApi.emulate(projectId, artifact.id, {
        args: args.split('\n').filter((a) => a.length > 0),
        env: parseEnv(env),
        stdin,
        timeout_s: Number(timeout) || undefined,
        strace,
        use_rootfs: useRootfs,
        gdb: bps.length ? { breakpoints: bps, max_stops: 20 } : null,
      });
      onStarted(run);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Run under QEMU" subtitle={`${context.guest_path}${context.rootfs ? ` in ${context.rootfs.path}` : ' (no root filesystem found)'}`}>
      <form
        className="fp-stack"
        onSubmit={(e) => {
          e.preventDefault();
          void start();
        }}
      >
        <p className="fp-hint">
          The program runs in the isolated research worker with no network. It cannot start other programs: those attempts are recorded in the trace and refused.
        </p>
        <TextArea label="Arguments, one per line" rows={2} className="fp-mono" value={args} onChange={(e) => setArgs(e.target.value)} />
        <TextArea label="Environment, KEY=VALUE per line" rows={2} className="fp-mono" value={env} onChange={(e) => setEnv(e.target.value)} />
        <TextArea label="Standard input" rows={2} className="fp-mono" value={stdin} onChange={(e) => setStdin(e.target.value)} />
        <div className="fp-form-row">
          <Input label="Time limit (seconds)" inputMode="numeric" value={timeout} onChange={(e) => setTimeoutValue(e.target.value)} />
          <Input
            label="GDB breakpoints"
            placeholder="main, 0x10450"
            className="fp-mono"
            value={breakpoints}
            disabled={!gdbReady}
            onChange={(e) => setBreakpoints(e.target.value)}
          />
        </div>
        <div className="fp-form-row">
          <Switch label="Trace system calls" checked={strace} onChange={setStrace} />
          <Switch label="Use the firmware's root filesystem" checked={useRootfs} disabled={!context.rootfs} onChange={setUseRootfs} />
        </div>
        {!gdbReady && ready && <p className="fp-hint">GDB is not installed in the research worker, so breakpoints are off.</p>}
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        <div className="fp-form-row">
          <Button type="submit" variant="primary" loading={busy} disabled={!ready}>
            Run
          </Button>
          {!ready && <span className="fp-hint">The research worker must be running and isolated.</span>}
        </div>
      </form>
    </Card>
  );
}

// --- Run detail ---------------------------------------------------------------------------------------

/** Everything about one run: outcome, output, behaviour summary, GDB stops and the syscall list. Polls while active. */
export function RunDetail({ projectId, runId, onChange }: { projectId: string; runId: string; onChange?: () => void }) {
  const [data, setData] = useState<{ run: ResearchRun; result: EmulationResult | null } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    let timer: number | undefined;
    let wasActive = false;
    const load = () =>
      researchApi
        .run(projectId, runId)
        .then((d) => {
          if (!live) return;
          setData(d);
          setError(null);
          const active = ACTIVE.includes(d.run.status);
          if (active) timer = window.setTimeout(load, 1000);
          else if (wasActive) onChange?.();
          wasActive = active;
        })
        .catch((e: Error) => live && setError(e.message));
    setData(null);
    void load();
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId, runId]);

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!data) return <p>Loading run…</p>;
  const { run, result } = data;
  const active = ACTIVE.includes(run.status);
  const trace = result?.trace;

  return (
    <Card
      title={run.title}
      subtitle={`${run.status} · ${formatTime(run.created_at)}`}
      headerActions={
        active ? (
          <Button size="sm" variant="secondary" onClick={() => void researchApi.cancel(projectId, run.id).catch((e: Error) => setError(e.message))}>
            Cancel
          </Button>
        ) : undefined
      }
    >
      <div className="fp-stack">
        {run.error && <MessageStrip tone={run.status === 'cancelled' ? 'warning' : 'error'}>{run.error}</MessageStrip>}
        {active && <MessageStrip tone="information">{runOutcome(run)}…</MessageStrip>}
        {result && (
          <DescriptionList
            columns={3}
            items={[
              { term: 'Outcome', description: runOutcome(run) },
              { term: 'Emulator', description: result.target ? `qemu-${result.target} ${result.qemu ?? ''}` : '—' },
              { term: 'Time', description: result.seconds != null ? `${result.seconds.toFixed(2)} s` : '—' },
              { term: 'Root filesystem', description: result.rootfs ? `${result.rootfs.files} files, ${formatBytes(result.rootfs.bytes)}` : 'None' },
              { term: 'Program starts', description: result.confinement?.seccomp ?? '—' },
              { term: 'File access', description: result.confinement?.filesystem ?? '—' },
            ]}
          />
        )}
        {result && (
          <>
            <Output label="Standard output" text={result.stdout ?? ''} size={result.stdout_bytes ?? 0} />
            <Output label="Standard error" text={result.stderr ?? ''} size={result.stderr_bytes ?? 0} />
          </>
        )}
        {trace && <Behaviour trace={trace} />}
        {result?.gdb && <GdbStops gdb={result.gdb} />}
        {trace && run.status === 'complete' && <SyscallTable projectId={projectId} runId={run.id} counts={trace.counts} />}
      </div>
    </Card>
  );
}

function Output({ label, text, size }: { label: string; text: string; size: number }) {
  if (!text) return <p className="fp-hint">{label}: empty</p>;
  return (
    <details open={label === 'Standard output'}>
      <summary>
        {label} ({formatBytes(size)}
        {size > text.length ? ', first part shown' : ''})
      </summary>
      <pre className="fp-log fp-mono">{text}</pre>
    </details>
  );
}

function Behaviour({ trace }: { trace: NonNullable<EmulationResult['trace']> }) {
  const items = [
    {
      term: 'Listening',
      description: trace.listening.length ? trace.listening.map((l) => `${l.address ?? '*'}:${l.port}`).join(', ') : 'None',
    },
    {
      term: 'Program starts (refused)',
      description: trace.execs.length ? trace.execs.map((e) => e.argv.join(' ') || e.path).join('; ') : 'None',
    },
    { term: 'Signals', description: trace.signals.length ? trace.signals.map((s) => s.signal).join(', ') : 'None' },
    { term: 'Devices', description: trace.devices.length ? trace.devices.join(', ') : 'None' },
    {
      term: 'Missing files',
      description: trace.missing_files.length ? trace.missing_files.slice(0, 12).map((m) => m.path).join(', ') + (trace.missing_files.length > 12 ? ' …' : '') : 'None',
      span: 'full' as const,
    },
  ];
  return (
    <section aria-label="Behaviour" className="fp-stack">
      <h3>Behaviour</h3>
      <DescriptionList columns={2} items={items} />
      {trace.files.length > 0 && (
        <details>
          <summary>{plural(trace.files.length, 'file')} touched</summary>
          <ul className="fp-finding-list fp-mono">
            {trace.files.map((f) => (
              <li key={f.path}>
                {f.path} {f.write && <Badge tone="warning">write</Badge>} {f.failed > 0 && <Badge tone="neutral">{f.failed} failed</Badge>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

function GdbStops({ gdb }: { gdb: NonNullable<EmulationResult['gdb']> }) {
  return (
    <section aria-label="GDB" className="fp-stack">
      <h3>GDB</h3>
      <p className="fp-hint">
        Breakpoints:{' '}
        {gdb.breakpoints.map((b) => (
          <span key={b.spec}>
            <Badge tone={b.ok ? 'success' : 'error'}>{b.spec}</Badge>{' '}
          </span>
        ))}
        {gdb.exited ? ' The program ended.' : ''}
      </p>
      {gdb.errors.map((e) => (
        <MessageStrip key={e} tone="warning">
          {e}
        </MessageStrip>
      ))}
      {gdb.stops.length === 0 && <p className="fp-hint">No breakpoint was hit.</p>}
      {gdb.stops.map((stop, i) => (
        <details key={i} open={i === 0}>
          <summary>
            Stop {i + 1}: <span className="fp-mono">{hex(stop.address)}</span> {stop.function ?? ''}
          </summary>
          <pre className="fp-log fp-mono">{stop.backtrace.join('\n')}</pre>
          <pre className="fp-log fp-mono">
            {Object.entries(stop.registers)
              .map(([name, value]) => `${name.padEnd(6)} ${hex(value)}`)
              .join('\n')}
          </pre>
          {stop.stack.words.length > 0 && <pre className="fp-log fp-mono">{`stack: ${stop.stack.words.map((w) => hex(w)).join(' ')}`}</pre>}
        </details>
      ))}
    </section>
  );
}

function SyscallTable({ projectId, runId, counts }: { projectId: string; runId: string; counts: Record<string, number> }) {
  const [name, setName] = useState<string>('');
  const [q, setQ] = useState('');
  const [failed, setFailed] = useState(false);
  const [page, setPage] = useState(1);
  const [data, setData] = useState<SyscallPage | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    researchApi
      .syscalls(projectId, runId, { name: name ? [name] : undefined, q: q || undefined, failed, offset: (page - 1) * SYSCALL_PAGE, limit: SYSCALL_PAGE })
      .then((d) => live && (setData(d), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, runId, name, q, failed, page]);

  const columns: TableColumn<SyscallPage['items'][number]>[] = [
    { id: 'seq', header: '#', cell: (e) => e.seq },
    { id: 'pid', header: 'PID', cell: (e) => e.pid ?? '—' },
    { id: 'name', header: 'Call', rowHeader: true, cell: (e) => <span className="fp-mono">{e.name}</span> },
    { id: 'args', header: 'Arguments', wrap: true, cell: (e) => <span className="fp-mono fp-string">{e.args}</span> },
    {
      id: 'ret',
      header: 'Result',
      cell: (e) => (e.kind === 'signal' ? <Badge tone="warning">signal</Badge> : e.errno != null ? <Badge tone="error">{e.error ?? `errno ${e.errno}`}</Badge> : <span className="fp-mono">{e.ret ?? '—'}</span>),
    },
  ];
  const top = Object.entries(counts).slice(0, 12);
  return (
    <section aria-label="System calls" className="fp-stack">
      <h3>System calls</h3>
      <div className="fp-tags">
        <Button size="sm" variant={name === '' ? 'primary' : 'secondary'} onClick={() => (setName(''), setPage(1))}>
          All
        </Button>
        {top.map(([n, c]) => (
          <Button key={n} size="sm" variant={name === n ? 'primary' : 'secondary'} onClick={() => (setName(n), setPage(1))}>
            {n} ({c})
          </Button>
        ))}
      </div>
      <div className="fp-form-row">
        <SearchField label="Search arguments" size="sm" value={q} onChange={(v) => (setQ(v), setPage(1))} onClear={() => (setQ(''), setPage(1))} />
        <Switch label="Failures and signals only" checked={failed} onChange={(v) => (setFailed(v), setPage(1))} />
      </div>
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      {data?.truncated && <MessageStrip tone="information">The run made {data.all.toLocaleString()} calls; the first {data.recorded.toLocaleString()} were kept.</MessageStrip>}
      <Table columns={columns} data={data?.items ?? []} loading={data == null} getRowId={(e) => String(e.seq)} caption="System calls" hideCaption responsive="stack" maxHeight={520} />
      {data && data.total > SYSCALL_PAGE && <Pagination page={page} onPageChange={setPage} totalItems={data.total} pageSize={SYSCALL_PAGE} showSummary />}
    </section>
  );
}
