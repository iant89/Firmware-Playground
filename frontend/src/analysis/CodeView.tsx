import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Input,
  MessageStrip,
  SearchField,
  SegmentedButton,
  Select,
  StepInput,
  Tab,
  TabList,
  TabPanel,
  Table,
  Tabs,
  type TableColumn,
} from '@enterprise-ui/react';
import {
  codeApi,
  parseAddress,
  sameAddress,
  type CodeFunction,
  type CodeOverview,
  type CodeSourceName,
  type CodeSymbol,
  type Decompiled,
  type FunctionDetail,
  type Instruction,
  type Listing,
  type Xref,
  type XrefPage,
} from '../lib/api';
import { formatBytes, formatOffset } from '../lib/format';
import { ResultProvenance } from './AnalysisGate';
import { useAnalysis, useAnalysisContext } from './useAnalysis';

interface Props {
  projectId: string;
  artifactId: string;
  /** Opens the hex viewer at a file offset. */
  onJumpHex: (offset: number, length?: number) => void;
  /** Open at this address (from search, findings or the graph) instead of main. */
  initial?: CodeJump | null;
}

export interface CodeJump {
  address: string;
  view: 'listing' | 'decompiled';
  nonce: number;
}

interface Place {
  address: string;
  nonce: number;
}

const SOURCE_LABELS: Record<CodeSourceName, string> = { disassembly: 'Capstone', ghidra: 'Ghidra' };
const FUNCTION_PAGE = 2000;

/**
 * Reverse engineering for one binary (spec sections 15 and 16): function browser, disassembly with clickable
 * addresses and navigable cross-references, Ghidra's decompiled code, symbols and references.
 * Capstone results are always there for ELF files; Ghidra results are used when Ghidra is installed and has run.
 */
export function CodeView({ projectId, artifactId, onJumpHex, initial }: Props) {
  const { version } = useAnalysisContext();
  const capstone = useAnalysis<Record<string, unknown>>(projectId, artifactId, 'disassembly');
  const ghidra = useAnalysis<Record<string, unknown>>(projectId, artifactId, 'ghidra');
  const [overview, setOverview] = useState<CodeOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [choice, setChoice] = useState<CodeSourceName | null>(null);

  useEffect(() => {
    let live = true;
    codeApi
      .overview(projectId, artifactId)
      .then((o) => live && (setOverview(o), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, artifactId, version]);

  useEffect(() => setChoice(null), [artifactId]);

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!overview) return <p>Loading code analysis…</p>;

  const complete = overview.sources.filter((s) => s.result?.status === 'complete').map((s) => s.analyzer);
  const source: CodeSourceName | null = choice && complete.includes(choice) ? choice : overview.source;
  const capstoneSource = overview.sources.find((s) => s.analyzer === 'disassembly');
  const ghidraSource = overview.sources.find((s) => s.analyzer === 'ghidra');

  if (!source) {
    const failed = overview.sources.find((s) => s.result?.status === 'failed');
    return (
      <div className="fp-stack">
        {failed && (
          <MessageStrip tone="error">
            {failed.title} failed on this file: {failed.result?.error ?? 'unknown error'}. The file may be damaged, packed or deliberately malformed.
          </MessageStrip>
        )}
        {capstone.error && <MessageStrip tone="error">{capstone.error}</MessageStrip>}
        <EmptyState
          title={capstone.running ? 'Disassembly is running' : 'No code analysis yet'}
          description={
            capstoneSource?.available
              ? 'Disassembles the file with Capstone: functions, basic blocks, calls through the PLT and GOT, cross-references and the strings the code uses.'
              : capstoneSource?.problem ?? 'Capstone is not available.'
          }
          headingLevel={3}
          size="sm"
          actions={
            capstoneSource?.available ? (
              <Button onClick={() => capstone.run()} loading={capstone.running} disabled={capstone.running}>
                {capstone.running ? 'Running…' : 'Run disassembly'}
              </Button>
            ) : undefined
          }
        />
        {ghidraSource && <GhidraPanel source={ghidraSource} state={ghidra} />}
      </div>
    );
  }

  return (
    <div className="fp-stack">
      <CodeHeader
        overview={overview}
        source={source}
        complete={complete}
        onSource={setChoice}
        capstoneRunning={capstone.running}
        onRerunCapstone={() => capstone.run(undefined, true)}
      />
      {overview.warnings.map((w) => (
        <MessageStrip key={w} tone="warning">
          {w}
        </MessageStrip>
      ))}
      {overview.truncated.length > 0 && (
        <MessageStrip tone="warning">Analysis stopped at a limit ({overview.truncated.join(', ')}). Some functions or references may be missing.</MessageStrip>
      )}
      {ghidraSource && <GhidraPanel source={ghidraSource} state={ghidra} compact />}
      <CodeWorkspace
        key={`${artifactId}-${source}`}
        projectId={projectId}
        artifactId={artifactId}
        source={source}
        overview={overview}
        onJumpHex={onJumpHex}
        initial={initial}
      />
    </div>
  );
}

function CodeHeader({
  overview,
  source,
  complete,
  onSource,
  capstoneRunning,
  onRerunCapstone,
}: {
  overview: CodeOverview;
  source: CodeSourceName;
  complete: CodeSourceName[];
  onSource: (s: CodeSourceName) => void;
  capstoneRunning: boolean;
  onRerunCapstone: () => void;
}) {
  const result = overview.sources.find((s) => s.analyzer === source)?.result;
  const counts = overview.counts;
  return (
    <div className="fp-form-row fp-analysis-bar">
      {complete.length > 1 ? (
        <SegmentedButton
          aria-label="Analysis provider"
          size="sm"
          selectionMode="single"
          value={[source]}
          onChange={(v) => v[0] && onSource(v[0] as CodeSourceName)}
          items={complete.map((s) => ({ value: s, label: SOURCE_LABELS[s] }))}
        />
      ) : (
        <Badge tone="information">{SOURCE_LABELS[source]}</Badge>
      )}
      <span className="fp-hint">
        {overview.arch_label ?? overview.arch ?? 'Unknown architecture'}
        {overview.entry ? ` · entry ${overview.entry}` : ''} · {Number(counts.functions ?? 0).toLocaleString()} functions ·{' '}
        {Number(counts.xrefs ?? 0).toLocaleString()} references
        {counts.decompiled != null ? ` · ${Number(counts.decompiled).toLocaleString()} decompiled` : ''}
      </span>
      {source === 'disassembly' && (
        <Button size="sm" variant="secondary" onClick={onRerunCapstone} loading={capstoneRunning} disabled={capstoneRunning}>
          Run again
        </Button>
      )}
      {result && <ResultProvenance result={result} />}
    </div>
  );
}

function GhidraPanel({
  source,
  state,
  compact = false,
}: {
  source: CodeOverview['sources'][number];
  state: ReturnType<typeof useAnalysis<Record<string, unknown>>>;
  compact?: boolean;
}) {
  const [limit, setLimit] = useState<number | null>(2000);
  const result = source.result;
  if (!source.available) {
    if (compact) return null;
    return (
      <MessageStrip tone="information">
        Decompiled code needs Ghidra, which is not installed here. {source.problem} The disassembly, functions, symbols and references above work without it.
      </MessageStrip>
    );
  }
  const run = (force: boolean) => state.run({ decompile_limit: limit ?? 2000 }, force);
  if (result?.status === 'complete' && compact && !result.stale) return null;
  return (
    <Card title="Ghidra" subtitle={result?.status === 'complete' ? `Decompiled with ${result.tool_version}` : 'Headless analysis and decompilation in a dedicated worker'}>
      <div className="fp-stack">
        {state.error && <MessageStrip tone="error">{state.error}</MessageStrip>}
        {result?.status === 'failed' && <MessageStrip tone="error">Ghidra failed on this file: {result.error}</MessageStrip>}
        {result?.stale && <MessageStrip tone="warning">This result came from another Ghidra or analyzer version. Run it again to refresh it.</MessageStrip>}
        <div className="fp-form-row">
          <StepInput label="Decompile at most" min={0} max={20000} step={100} value={limit} onChange={setLimit} size="sm" />
          <Button onClick={() => run(result != null)} loading={state.running} disabled={state.running}>
            {state.running ? 'Ghidra is running…' : result ? 'Run Ghidra again' : 'Run Ghidra'}
          </Button>
        </div>
        <p className="fp-hint">Ghidra can take several minutes on a large binary. Progress shows under Analysis jobs; you can keep working meanwhile.</p>
      </div>
    </Card>
  );
}

// --- Workspace ----------------------------------------------------------------------------

function CodeWorkspace({
  projectId,
  artifactId,
  source,
  overview,
  onJumpHex,
  initial,
}: {
  projectId: string;
  artifactId: string;
  source: CodeSourceName;
  overview: CodeOverview;
  onJumpHex: Props['onJumpHex'];
  initial?: CodeJump | null;
}) {
  const [history, setHistory] = useState<Place[]>([]);
  const [position, setPosition] = useState(-1);
  const [tab, setTab] = useState('listing');
  const [selected, setSelected] = useState<string | null>(null);
  const [current, setCurrent] = useState<CodeFunction | null>(null);
  const place = position >= 0 ? history[position] : null;

  const go = useCallback(
    (address: string, view?: string) => {
      setHistory((h) => [...h.slice(0, position + 1), { address, nonce: Date.now() + Math.random() }].slice(-200));
      setPosition((p) => Math.min(p + 1, 199));
      setSelected(address);
      if (view) setTab(view);
    },
    [position],
  );

  // A requested address wins over the default start.
  useEffect(() => {
    if (initial) go(initial.address, initial.view === 'decompiled' && source === 'ghidra' ? 'decompiled' : 'listing');
    // Only a new request should navigate.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initial?.nonce]);

  // Start at main, the entry point, or the first function.
  useEffect(() => {
    if (initial) return;
    let live = true;
    codeApi
      .functions(projectId, artifactId, { source, q: 'main', limit: 50 })
      .then((page) => {
        if (!live || position >= 0) return;
        const main = page.items.find((f) => f.name === 'main');
        const start = main?.address ?? overview.entry ?? null;
        if (start) go(start);
        else
          void codeApi.functions(projectId, artifactId, { source, limit: 1 }).then((p) => live && p.items[0] && go(p.items[0].address));
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [projectId, artifactId, source]);

  const [goto, setGoto] = useState('');
  const gotoAddress = parseAddress(goto);

  return (
    <div className="fp-code-layout">
      <aside className="fp-code-side" aria-label="Functions">
        <FunctionBrowser projectId={projectId} artifactId={artifactId} source={source} current={current} onOpen={(a) => go(a, tab === 'symbols' ? 'listing' : tab)} />
      </aside>
      <section className="fp-code-main" aria-label="Code">
        <form
          className="fp-form-row fp-code-nav"
          onSubmit={(e) => {
            e.preventDefault();
            if (gotoAddress) go(gotoAddress, tab === 'symbols' ? 'listing' : tab);
          }}
        >
          <Button size="sm" variant="secondary" disabled={position <= 0} onClick={() => setPosition((p) => Math.max(p - 1, 0))} aria-label="Back">
            ← Back
          </Button>
          <Button size="sm" variant="secondary" disabled={position >= history.length - 1} onClick={() => setPosition((p) => p + 1)} aria-label="Forward">
            Forward →
          </Button>
          <Input
            label="Go to address"
            size="sm"
            className="fp-mono"
            value={goto}
            placeholder="0x401000"
            onChange={(e) => setGoto(e.target.value)}
            error={goto !== '' && !gotoAddress ? 'Not an address' : undefined}
          />
          <Button type="submit" size="sm" variant="secondary" disabled={!gotoAddress}>
            Go
          </Button>
          {current && (
            <span className="fp-hint">
              In <span className="fp-mono">{current.name}</span> at <span className="fp-mono">{current.address}</span>
            </span>
          )}
        </form>
        <Tabs value={tab} onValueChange={setTab} activation="manual">
          <TabList aria-label="Code views">
            <Tab value="listing">Disassembly</Tab>
            <Tab value="decompiled">Decompiled</Tab>
            <Tab value="xrefs">Cross references</Tab>
            <Tab value="symbols">Symbols</Tab>
          </TabList>
          <TabPanel value="listing">
            {tab === 'listing' && place && (
              <DisassemblyView
                projectId={projectId}
                artifactId={artifactId}
                source={source}
                place={place}
                selected={selected}
                onSelect={setSelected}
                onNavigate={(a) => go(a)}
                onShowXrefs={(a) => (setSelected(a), setTab('xrefs'))}
                onFunction={setCurrent}
                onJumpHex={onJumpHex}
              />
            )}
            {!place && <p className="fp-hint">Pick a function on the left, or enter an address.</p>}
          </TabPanel>
          <TabPanel value="decompiled">
            {tab === 'decompiled' && place && (
              <DecompiledView
                projectId={projectId}
                artifactId={artifactId}
                address={place.address}
                ghidra={overview.sources.find((s) => s.analyzer === 'ghidra')}
                onNavigate={(a) => go(a, 'decompiled')}
                onFunction={setCurrent}
              />
            )}
          </TabPanel>
          <TabPanel value="xrefs">
            {tab === 'xrefs' && (
              <XrefsView
                projectId={projectId}
                artifactId={artifactId}
                source={source}
                address={selected ?? place?.address ?? null}
                functionAddress={current?.address ?? null}
                onNavigate={(a) => go(a, 'listing')}
              />
            )}
          </TabPanel>
          <TabPanel value="symbols">
            {tab === 'symbols' && <SymbolBrowser projectId={projectId} artifactId={artifactId} source={source} onNavigate={(a) => go(a, 'listing')} />}
          </TabPanel>
        </Tabs>
      </section>
    </div>
  );
}

// --- Function browser --------------------------------------------------------------------

function FunctionBrowser({
  projectId,
  artifactId,
  source,
  current,
  onOpen,
}: {
  projectId: string;
  artifactId: string;
  source: CodeSourceName;
  current: CodeFunction | null;
  onOpen: (address: string) => void;
}) {
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [kind, setKind] = useState('');
  const [sort, setSort] = useState<'address' | 'name' | 'size' | 'callers'>('address');
  const [page, setPage] = useState<{ total: number; matched: number; items: CodeFunction[] } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const timer = setTimeout(() => setQuery(q), 250);
    return () => clearTimeout(timer);
  }, [q]);

  useEffect(() => {
    let live = true;
    codeApi
      .functions(projectId, artifactId, { source, q: query || undefined, kind: kind || undefined, sort, limit: FUNCTION_PAGE })
      .then((p) => live && (setPage(p), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, artifactId, source, query, kind, sort]);

  const columns: TableColumn<CodeFunction>[] = [
    {
      id: 'name',
      header: 'Function',
      rowHeader: true,
      wrap: true,
      cell: (f) => (
        <button type="button" className="fp-link fp-mono fp-code-fname" onClick={() => onOpen(f.address)} aria-current={sameAddress(f.address, current?.address) || undefined}>
          {f.name}
        </button>
      ),
    },
    { id: 'address', header: 'Address', cell: (f) => <span className="fp-mono">{f.address}</span> },
    { id: 'callers', header: 'Callers', align: 'end', cell: (f) => (f.callers ? f.callers.toLocaleString() : '') },
  ];

  return (
    <div className="fp-stack">
      <SearchField label="Find function" size="sm" value={q} onChange={setQ} onClear={() => setQ('')} />
      <div className="fp-form-row">
        <Select
          label="Kind"
          size="sm"
          value={kind}
          onChange={(v) => setKind(v ?? '')}
          options={[
            { value: '', label: 'All' },
            { value: 'function', label: 'Functions' },
            { value: 'thunk', label: 'Imports (PLT thunks)' },
          ]}
        />
        <Select
          label="Sort"
          size="sm"
          value={sort}
          onChange={(v) => setSort((v as typeof sort) ?? 'address')}
          options={[
            { value: 'address', label: 'Address' },
            { value: 'name', label: 'Name' },
            { value: 'size', label: 'Size' },
            { value: 'callers', label: 'Most called' },
          ]}
        />
      </div>
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      {page && (
        <p className="fp-hint">
          {page.matched.toLocaleString()} of {page.total.toLocaleString()} functions
          {page.matched > page.items.length ? `; showing the first ${page.items.length.toLocaleString()}` : ''}
        </p>
      )}
      <Table
        caption="Functions"
        hideCaption
        density="compact"
        columns={columns}
        data={page?.items ?? []}
        loading={page == null}
        getRowId={(f) => f.address}
        getRowHighlight={(f) => (sameAddress(f.address, current?.address) ? 'information' : f.kind === 'thunk' ? 'neutral' : undefined)}
        maxHeight={640}
        emptyState={query ? 'No function matches' : 'No functions found'}
        virtualization={(page?.items.length ?? 0) > 200 ? { rowHeight: 34, height: 640 } : undefined}
      />
    </div>
  );
}

// --- Disassembly --------------------------------------------------------------------------

function DisassemblyView({
  projectId,
  artifactId,
  source,
  place,
  selected,
  onSelect,
  onNavigate,
  onShowXrefs,
  onFunction,
  onJumpHex,
}: {
  projectId: string;
  artifactId: string;
  source: CodeSourceName;
  place: Place;
  selected: string | null;
  onSelect: (address: string) => void;
  onNavigate: (address: string) => void;
  onShowXrefs: (address: string) => void;
  onFunction: (f: CodeFunction | null) => void;
  onJumpHex: Props['onJumpHex'];
}) {
  const [listing, setListing] = useState<Listing | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [showBytes, setShowBytes] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let live = true;
    setLoading(true);
    codeApi
      .listing(projectId, artifactId, place.address, source)
      .then((l) => {
        if (!live) return;
        setListing(l);
        setError(null);
        onFunction(l.function);
      })
      .catch((e: Error) => {
        if (!live) return;
        setError(e.message);
        setListing(null);
        onFunction(null);
      })
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [projectId, artifactId, source, place.address, place.nonce]);

  // Bring the requested address into view once the listing is there.
  useEffect(() => {
    if (!listing || !scrollRef.current) return;
    const row = scrollRef.current.querySelector<HTMLElement>(`[data-address="${BigInt(place.address).toString(16)}"]`);
    if (row && typeof row.scrollIntoView === 'function') row.scrollIntoView({ block: 'center' });
    else scrollRef.current.scrollTop = 0;
  }, [listing, place]);

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!listing) return <p>{loading ? 'Disassembling…' : 'Nothing to show.'}</p>;

  const f = listing.function;
  return (
    <div className="fp-stack">
      <div className="fp-form-row">
        <Button size="sm" variant="secondary" disabled={!listing.previous} onClick={() => listing.previous && onNavigate(listing.previous.address)}>
          ← {listing.previous ? listing.previous.name : 'Previous'}
        </Button>
        <Button size="sm" variant="secondary" disabled={!listing.next} onClick={() => listing.next && onNavigate(listing.next.address)}>
          {listing.next ? listing.next.name : 'Next'} →
        </Button>
        <Button size="sm" variant="tertiary" onClick={() => setShowBytes((v) => !v)}>
          {showBytes ? 'Hide bytes' : 'Show bytes'}
        </Button>
        <span className="fp-hint">
          {f
            ? `${f.kind === 'thunk' ? 'Import thunk' : 'Function'} · ${f.blocks} blocks · ${formatBytes(f.size)}${listing.thumb ? ' · Thumb' : ''}${f.callers ? ` · ${f.callers} callers` : ''}`
            : `Not inside a known function: linear disassembly from ${listing.address}${listing.thumb ? ' (Thumb)' : ''}`}
        </span>
      </div>
      {f?.error && <MessageStrip tone="warning">This function was only partly analyzed: {f.error}</MessageStrip>}
      {listing.truncated && <MessageStrip tone="information">This function is large; the listing shows the part around the address you asked for.</MessageStrip>}
      <div className="fp-code-listing fp-mono" ref={scrollRef} role="table" aria-label={`Disassembly of ${f?.name ?? listing.address}`}>
        {f?.signature && <div className="fp-code-comment">{`// ${f.signature}`}</div>}
        {listing.instructions.map((insn) => (
          <InstructionRow
            key={insn.address}
            insn={insn}
            showBytes={showBytes}
            selected={sameAddress(insn.address, selected)}
            onSelect={onSelect}
            onNavigate={onNavigate}
            onShowXrefs={onShowXrefs}
            onJumpHex={onJumpHex}
          />
        ))}
      </div>
    </div>
  );
}

function InstructionRow({
  insn,
  showBytes,
  selected,
  onSelect,
  onNavigate,
  onShowXrefs,
  onJumpHex,
}: {
  insn: Instruction;
  showBytes: boolean;
  selected: boolean;
  onSelect: (address: string) => void;
  onNavigate: (address: string) => void;
  onShowXrefs: (address: string) => void;
  onJumpHex: Props['onJumpHex'];
}) {
  const key = BigInt(insn.address).toString(16);
  return (
    <>
      {(insn.label || insn.block_start) && (
        <div className={insn.label ? 'fp-code-label' : 'fp-code-block'} role="row">
          {insn.label ? (
            <>
              <span role="cell">{insn.label}:</span>
              {insn.xrefs > 0 && (
                <button type="button" className="fp-link fp-code-xrefs" onClick={() => onShowXrefs(insn.address)}>
                  {insn.xrefs} {insn.xrefs === 1 ? 'reference' : 'references'}
                </button>
              )}
            </>
          ) : null}
        </div>
      )}
      <div className={`fp-code-row${selected ? ' fp-code-selected' : ''}${insn.mnemonic === '.byte' ? ' fp-code-data' : ''}`} role="row" data-address={key}>
        <span role="cell">
          <button
            type="button"
            className="fp-code-addr"
            title="Select; double-click for references"
            onClick={() => onSelect(insn.address)}
            onDoubleClick={() => onShowXrefs(insn.address)}
          >
            {insn.address}
          </button>
        </span>
        {showBytes && (
          <span role="cell" className="fp-code-bytes">
            {insn.offset != null ? (
              <button type="button" className="fp-link" title={`Open in hex at ${formatOffset(insn.offset)}`} onClick={() => onJumpHex(insn.offset!, insn.size)}>
                {insn.bytes}
              </button>
            ) : (
              insn.bytes
            )}
          </span>
        )}
        <span role="cell" className={`fp-code-mn fp-code-kind-${insn.kind ?? 'none'}`}>
          {insn.mnemonic}
        </span>
        <span role="cell" className="fp-code-ops">
          <Operands insn={insn} onNavigate={onNavigate} />
          <Comments insn={insn} onNavigate={onNavigate} />
          {!insn.label && insn.xrefs > 0 && (
            <button type="button" className="fp-link fp-code-xrefs" onClick={() => onShowXrefs(insn.address)} title="Show cross references">
              ↑{insn.xrefs}
            </button>
          )}
        </span>
      </div>
    </>
  );
}

const ADDRESS_IN_OPERANDS = /(#?)(0x[0-9a-f]+)/gi;

/** Operands with every address that is a branch target made clickable. */
function Operands({ insn, onNavigate }: { insn: Instruction; onNavigate: (address: string) => void }) {
  const text = insn.operands;
  if (!insn.target) return <span>{text}</span>;
  const parts: ReactNode[] = [];
  let last = 0;
  for (const match of text.matchAll(ADDRESS_IN_OPERANDS)) {
    const value = match[2];
    if (!sameAddress(value, insn.target)) continue;
    const at = match.index ?? 0;
    parts.push(text.slice(last, at + match[1].length));
    parts.push(
      <button key={at} type="button" className="fp-link" onClick={() => onNavigate(insn.target!)}>
        {insn.target_label ?? value}
      </button>,
    );
    last = at + match[0].length;
  }
  if (last === 0) {
    return (
      <span>
        {text}{' '}
        <button type="button" className="fp-link" onClick={() => onNavigate(insn.target!)}>
          {insn.target_label ?? insn.target}
        </button>
      </span>
    );
  }
  parts.push(text.slice(last));
  return <span>{parts}</span>;
}

function Comments({ insn, onNavigate }: { insn: Instruction; onNavigate: (address: string) => void }) {
  const shown = insn.refs.filter((r) => r.string || r.label);
  if (shown.length === 0) return null;
  return (
    <span className="fp-code-comment">
      {' ; '}
      {shown.slice(0, 3).map((r, i) => (
        <Fragment key={`${r.target}-${r.kind}`}>
          {i > 0 && ', '}
          {r.kind === 'call' ? 'calls ' : ''}
          <button type="button" className="fp-link" onClick={() => onNavigate(r.target)} title={`${r.kind} reference to ${r.target}`}>
            {r.string != null ? JSON.stringify(r.string.length > 80 ? `${r.string.slice(0, 80)}…` : r.string) : r.label}
          </button>
        </Fragment>
      ))}
    </span>
  );
}

// --- Decompiled code ----------------------------------------------------------------------

const C_KEYWORDS = new Set([
  'if', 'else', 'while', 'for', 'do', 'return', 'goto', 'break', 'continue', 'switch', 'case', 'default', 'sizeof',
  'void', 'char', 'short', 'int', 'long', 'float', 'double', 'unsigned', 'signed', 'const', 'struct', 'union', 'enum', 'typedef',
  'bool', 'true', 'false', 'byte', 'uint', 'ulong', 'ushort', 'uchar', 'undefined', 'undefined1', 'undefined2', 'undefined4', 'undefined8',
]); // prettier-ignore
const C_TOKENS = /(\/\*[\s\S]*?\*\/|\/\/[^\n]*)|("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')|([A-Za-z_$.@][\w$.@:]*)/g;

function DecompiledView({
  projectId,
  artifactId,
  address,
  ghidra,
  onNavigate,
  onFunction,
}: {
  projectId: string;
  artifactId: string;
  address: string;
  ghidra: CodeOverview['sources'][number] | undefined;
  onNavigate: (address: string) => void;
  onFunction: (f: CodeFunction) => void;
}) {
  const [result, setResult] = useState<Decompiled | null>(null);
  const [error, setError] = useState<string | null>(null);
  const hasResult = ghidra?.result?.status === 'complete';

  useEffect(() => {
    if (!hasResult) return;
    let live = true;
    setResult(null);
    codeApi
      .decompiled(projectId, artifactId, address)
      .then((d) => {
        if (!live) return;
        setResult(d);
        setError(null);
        onFunction(d.function);
      })
      .catch((e: Error) => live && (setError(e.message), setResult(null)));
    return () => {
      live = false;
    };
  }, [projectId, artifactId, address, hasResult]);

  const links = useMemo(() => new Map((result?.links ?? []).map((l) => [l.name, l.address])), [result]);

  if (!ghidra?.available && !hasResult) {
    return (
      <EmptyState
        title="Decompiled code needs Ghidra"
        description={`${ghidra?.problem ?? 'Ghidra is not installed.'} Install Ghidra and Java on the server (or build the API image with FP_WITH_GHIDRA=true), then restart it. Everything else in this view works without it.`}
        headingLevel={3}
        size="sm"
      />
    );
  }
  if (!hasResult) {
    return <EmptyState title="Ghidra has not run on this file" description="Run Ghidra from the panel above. Decompiled code appears here when it finishes." headingLevel={3} size="sm" />;
  }
  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!result) return <p>Loading decompiled code…</p>;

  const highlight = (code: string): ReactNode[] => {
    const out: ReactNode[] = [];
    let last = 0;
    for (const m of code.matchAll(C_TOKENS)) {
      const at = m.index ?? 0;
      if (at > last) out.push(code.slice(last, at));
      if (m[1]) out.push(<span key={at} className="fp-c-comment">{m[1]}</span>);
      else if (m[2]) out.push(<span key={at} className="fp-c-string">{m[2]}</span>);
      else if (m[3]) {
        const word = m[3];
        const target = links.get(word);
        if (target)
          out.push(
            <button key={at} type="button" className="fp-link" onClick={() => onNavigate(target)} title={target}>
              {word}
            </button>,
          );
        else if (C_KEYWORDS.has(word)) out.push(<span key={at} className="fp-c-keyword">{word}</span>);
        else out.push(word);
      }
      last = at + m[0].length;
    }
    if (last < code.length) out.push(code.slice(last));
    return out;
  };

  return (
    <div className="fp-stack">
      <p className="fp-hint">
        <span className="fp-mono">{result.function.name}</span> at <span className="fp-mono">{result.function.address}</span>, decompiled by Ghidra {result.ghidra}.
        Names that are functions or labels are links.
      </p>
      {result.error && <MessageStrip tone="warning">{result.error}</MessageStrip>}
      {result.code && <pre className="fp-code-c fp-mono">{highlight(result.code)}</pre>}
    </div>
  );
}

// --- Cross references ---------------------------------------------------------------------

function XrefsView({
  projectId,
  artifactId,
  source,
  address,
  functionAddress,
  onNavigate,
}: {
  projectId: string;
  artifactId: string;
  source: CodeSourceName;
  address: string | null;
  functionAddress: string | null;
  onNavigate: (address: string) => void;
}) {
  const [to, setTo] = useState<XrefPage | null>(null);
  const [from, setFrom] = useState<XrefPage | null>(null);
  const [detail, setDetail] = useState<FunctionDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!address) return;
    let live = true;
    Promise.all([codeApi.xrefs(projectId, artifactId, address, 'to', source), codeApi.xrefs(projectId, artifactId, address, 'from', source)])
      .then(([t, f]) => live && (setTo(t), setFrom(f), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, artifactId, source, address]);

  useEffect(() => {
    if (!functionAddress) return setDetail(null);
    let live = true;
    codeApi
      .function(projectId, artifactId, functionAddress, source)
      .then((d) => live && setDetail(d))
      .catch(() => live && setDetail(null));
    return () => {
      live = false;
    };
  }, [projectId, artifactId, source, functionAddress]);

  if (!address) return <p className="fp-hint">Select an address in the disassembly to see what refers to it.</p>;
  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;

  return (
    <div className="fp-stack">
      <Card title={`References to ${to?.label ?? address}`} subtitle={to ? `${to.total.toLocaleString()} references to ${to.address}` : 'Loading…'}>
        <XrefTable rows={to?.items ?? []} side="source" onNavigate={onNavigate} empty="Nothing refers to this address." />
      </Card>
      {from && from.total > 0 && (
        <Card title={`References from ${address}`} subtitle={`${from.total} references`}>
          <XrefTable rows={from.items} side="target" onNavigate={onNavigate} empty="" />
        </Card>
      )}
      {detail && (
        <Card title={`Function ${detail.function.name}`} subtitle={`${detail.callers.length} callers, ${detail.callees.length} callees, ${detail.strings.length} strings`}>
          <Tabs defaultValue="callers" activation="manual">
            <TabList aria-label="Function references">
              <Tab value="callers" count={detail.callers.length}>
                Called from
              </Tab>
              <Tab value="callees" count={detail.callees.length}>
                Calls
              </Tab>
              <Tab value="strings" count={detail.strings.length}>
                Strings
              </Tab>
              <Tab value="data" count={detail.data.length}>
                Data
              </Tab>
            </TabList>
            <TabPanel value="callers">
              <XrefTable rows={detail.callers} side="source" onNavigate={onNavigate} empty="No callers found (it may be called through a pointer)." />
            </TabPanel>
            <TabPanel value="callees">
              <XrefTable rows={detail.callees} side="target" onNavigate={onNavigate} empty="Calls nothing that the analysis could resolve." />
            </TabPanel>
            <TabPanel value="strings">
              <XrefTable rows={detail.strings} side="target" onNavigate={onNavigate} empty="Uses no strings that the analysis could resolve." />
            </TabPanel>
            <TabPanel value="data">
              <XrefTable rows={detail.data} side="target" onNavigate={onNavigate} empty="No other data references." />
            </TabPanel>
          </Tabs>
        </Card>
      )}
    </div>
  );
}

function XrefTable({ rows, side, onNavigate, empty }: { rows: Xref[]; side: 'source' | 'target'; onNavigate: (address: string) => void; empty: string }) {
  const columns: TableColumn<Xref>[] =
    side === 'source'
      ? [
          {
            id: 'from',
            header: 'From',
            rowHeader: true,
            cell: (x) => (
              <button type="button" className="fp-link fp-mono" onClick={() => onNavigate(x.source)}>
                {x.source}
              </button>
            ),
          },
          {
            id: 'function',
            header: 'In function',
            cell: (x) =>
              x.source_function && x.source_function_address ? (
                <button type="button" className="fp-link fp-mono" onClick={() => onNavigate(x.source_function_address!)}>
                  {x.source_function}
                </button>
              ) : (
                '—'
              ),
          },
          { id: 'kind', header: 'Kind', cell: (x) => <Badge tone={x.kind === 'call' ? 'information' : 'neutral'}>{x.kind}</Badge> },
        ]
      : [
          {
            id: 'at',
            header: 'At',
            cell: (x) => (
              <button type="button" className="fp-link fp-mono" onClick={() => onNavigate(x.source)}>
                {x.source}
              </button>
            ),
          },
          {
            id: 'target',
            header: 'Target',
            rowHeader: true,
            wrap: true,
            cell: (x) => (
              <button type="button" className="fp-link fp-mono" onClick={() => onNavigate(x.target)}>
                {x.target_label ?? x.target}
              </button>
            ),
          },
          { id: 'string', header: 'Value', wrap: true, cell: (x) => (x.string != null ? <span className="fp-mono fp-string">{JSON.stringify(x.string)}</span> : '') },
          { id: 'kind', header: 'Kind', cell: (x) => <Badge tone={x.kind === 'call' ? 'information' : 'neutral'}>{x.kind}</Badge> },
        ];
  return (
    <Table
      caption="References"
      hideCaption
      density="compact"
      responsive="stack"
      columns={columns}
      data={rows}
      getRowId={(x) => `${x.source}-${x.target}-${x.kind}`}
      maxHeight={360}
      emptyState={empty || 'None'}
    />
  );
}

// --- Symbols -------------------------------------------------------------------------------

function SymbolBrowser({ projectId, artifactId, source, onNavigate }: { projectId: string; artifactId: string; source: CodeSourceName; onNavigate: (address: string) => void }) {
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [type, setType] = useState('');
  const [page, setPage] = useState<{ total: number; matched: number; types: Record<string, number>; items: CodeSymbol[] } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const timer = setTimeout(() => setQuery(q), 250);
    return () => clearTimeout(timer);
  }, [q]);

  useEffect(() => {
    let live = true;
    codeApi
      .symbols(projectId, artifactId, { source, q: query || undefined, type: type || undefined, limit: 2000 })
      .then((p) => live && (setPage(p), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, artifactId, source, query, type]);

  const columns: TableColumn<CodeSymbol>[] = [
    {
      id: 'name',
      header: 'Name',
      rowHeader: true,
      wrap: true,
      cell: (s) =>
        s.address ? (
          <button type="button" className="fp-link fp-mono" onClick={() => onNavigate(s.address!)}>
            {s.name}
          </button>
        ) : (
          <span className="fp-mono">{s.name}</span>
        ),
    },
    { id: 'address', header: 'Address', cell: (s) => <span className="fp-mono">{s.address ?? 'imported'}</span> },
    { id: 'type', header: 'Type', cell: (s) => s.type },
    { id: 'binding', header: 'Binding', cell: (s) => s.binding ?? '' },
    { id: 'size', header: 'Size', align: 'end', cell: (s) => (s.size ? s.size.toLocaleString() : '') },
    { id: 'source', header: 'From', cell: (s) => s.source },
  ];
  return (
    <div className="fp-stack">
      <div className="fp-form-row">
        <SearchField label="Find symbol" size="sm" value={q} onChange={setQ} onClear={() => setQ('')} />
        <Select
          label="Type"
          size="sm"
          value={type}
          onChange={(v) => setType(v ?? '')}
          options={[
            { value: '', label: 'All types' },
            ...Object.entries(page?.types ?? {})
              .sort((a, b) => b[1] - a[1])
              .map(([t, n]) => ({ value: t, label: `${t} (${n.toLocaleString()})` })),
          ]}
        />
      </div>
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      {page && (
        <p className="fp-hint">
          {page.matched.toLocaleString()} of {page.total.toLocaleString()} symbols{page.matched > page.items.length ? `; showing the first ${page.items.length.toLocaleString()}` : ''}
        </p>
      )}
      <Table
        caption="Symbols"
        hideCaption
        density="compact"
        responsive="stack"
        columns={columns}
        data={page?.items ?? []}
        loading={page == null}
        getRowId={(s) => `${s.name}-${s.address}-${s.source}`}
        maxHeight={560}
        emptyState="No symbols match"
        virtualization={(page?.items.length ?? 0) > 300 ? { rowHeight: 36, height: 560 } : undefined}
      />
    </div>
  );
}
