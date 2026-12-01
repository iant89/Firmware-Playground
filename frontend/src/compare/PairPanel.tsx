import { useEffect, useMemo, useState } from 'react';
import { Badge, Button, Card, MessageStrip, Pagination, ProgressBar, SearchField, SegmentedButton, Table, type TableColumn } from '@enterprise-ui/react';
import { codeApi, fetchContent, type CodeSourceName, type Instruction, type Listing } from '../lib/api';
import { formatBytes, formatOffset } from '../lib/format';
import { hex2 } from '../lib/binary';
import { compareApi, percent, signed, type Comparison, type FunctionRow, type Page, type PairResult, type Region } from './compareApi';
import { diffRows, normalizeInstruction, type DiffRow } from './diffLines';

const OP_LABELS: Record<Region['op'], string> = { equal: 'Same', insert: 'Inserted', delete: 'Deleted', replace: 'Replaced' };
const OP_TONES: Record<Region['op'], 'neutral' | 'success' | 'error' | 'warning'> = { equal: 'neutral', insert: 'success', delete: 'error', replace: 'warning' };
const POLL_MS = 1000;

// --- One pair of files ---------------------------------------------------------------------------

/** Binary regions, a text diff and, for executables, the function diff of one base file against one target file. */
export function PairPanel({ comparison, aId, bId, version, onFunctions }: { comparison: Comparison; aId: string; bId: string; version: number; onFunctions?: () => void }) {
  const [pair, setPair] = useState<PairResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let live = true;
    let timer: number | undefined;
    const load = async () => {
      try {
        let result: PairResult;
        try {
          result = await compareApi.pair(comparison.id, aId, bId);
        } catch (e) {
          if ((e as { status?: number }).status !== 404) throw e;
          // Never compared: start it now. Results are cached, so this is cheap when the pieces exist.
          result = await compareApi.comparePair(comparison.id, aId, bId);
        }
        if (!live) return;
        setPair(result);
        setError(null);
        if (result.status === 'queued' || result.status === 'running') timer = window.setTimeout(() => setTick((t) => t + 1), POLL_MS);
      } catch (e) {
        if (live) setError((e as Error).message);
      }
    };
    void load();
    return () => {
      live = false;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [comparison.id, aId, bId, version, tick]);

  const recompare = async () => {
    try {
      setPair(await compareApi.comparePair(comparison.id, aId, bId, true));
      setTick((t) => t + 1);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!pair) return <p>Loading the comparison of these files…</p>;
  if (pair.status === 'queued' || pair.status === 'running') {
    return <ProgressBar label="Comparing the two files" aria-label="Comparing the two files" />;
  }
  const binary = pair.binary;
  return (
    <div className="fp-stack">
      {pair.error && <MessageStrip tone={pair.status === 'failed' ? 'error' : 'warning'}>{pair.error}</MessageStrip>}
      {binary && (
        <>
          <dl className="fp-facts">
            <dt>Similarity</dt>
            <dd>
              {percent(binary.stats.similarity)} · {binary.stats.changed_regions.toLocaleString()} changed regions
            </dd>
            <dt>Sizes</dt>
            <dd>
              {formatBytes(binary.size_a)} → {formatBytes(binary.size_b)}
            </dd>
          </dl>
          <RegionMap regions={binary.regions} sizeA={binary.size_a} sizeB={binary.size_b} />
        </>
      )}
      {binary?.text && <TextDiffView lines={binary.text.lines} truncated={binary.text.truncated} note={binary.text.note} />}
      {pair.functions && (
        <div className="fp-form-row">
          <span>
            Functions: <strong>{pair.functions.counts.modified}</strong> modified, <strong>{pair.functions.counts.added}</strong> added, <strong>{pair.functions.counts.removed}</strong>{' '}
            removed, {pair.functions.counts.unchanged} unchanged
          </span>
          {onFunctions && (
            <Button size="sm" variant="secondary" onClick={onFunctions}>
              Show functions
            </Button>
          )}
        </div>
      )}
      {pair.functions && !onFunctions && <FunctionDiffTable comparison={comparison} aId={aId} bId={bId} />}
      {binary && !binary.text && binary.regions.length > 0 && (
        <RegionsTable
          regions={binary.regions}
          total={binary.regions_total}
          truncated={binary.truncated}
          base={{ projectId: comparison.base.project_id, artifactId: aId }}
          target={{ projectId: comparison.target.project_id, artifactId: bId }}
        />
      )}
      <div>
        <Button size="sm" variant="secondary" onClick={() => void recompare()}>
          Compare again
        </Button>
      </div>
    </div>
  );
}

function TextDiffView({ lines, truncated, note }: { lines: string[]; truncated: boolean; note: string | null }) {
  if (note) return <p className="fp-hint">{note}</p>;
  return (
    <figure className="fp-textdiff" aria-label="Text differences">
      <pre className="fp-mono">
        {lines.map((line, i) => {
          const kind = line.startsWith('@@') ? 'hunk' : line.startsWith('+') ? 'add' : line.startsWith('-') ? 'del' : 'ctx';
          return (
            <span key={i} className={`fp-textdiff-${kind}`}>
              {line || ' '}
              {'\n'}
            </span>
          );
        })}
      </pre>
      {truncated && <figcaption className="fp-hint">The diff is longer than shown.</figcaption>}
    </figure>
  );
}

// --- Byte regions -----------------------------------------------------------------------------------

/** Two bars, base above target, with the changed bytes of each marked. */
export function RegionMap({ regions, sizeA, sizeB }: { regions: Region[]; sizeA: number; sizeB: number }) {
  const W = 1000;
  const scaleA = sizeA ? W / sizeA : 0;
  const scaleB = sizeB ? W / sizeB : 0;
  const changed = regions.filter((r) => r.op !== 'equal');
  return (
    <figure className="fp-regionmap">
      <svg viewBox={`0 0 ${W} 58`} preserveAspectRatio="none" role="img" aria-label={`${changed.length} changed regions between the base and the target`}>
        <rect x={0} y={4} width={W} height={20} className="fp-regionmap-track" />
        <rect x={0} y={34} width={W} height={20} className="fp-regionmap-track" />
        {changed.map((r, i) => (
          <g key={i}>
            {r.a_size > 0 && <rect x={r.a_offset * scaleA} y={4} width={Math.max(r.a_size * scaleA, 1.5)} height={20} className={`fp-regionmap-${r.op === 'delete' ? 'del' : 'rep'}`} />}
            {r.b_size > 0 && <rect x={r.b_offset * scaleB} y={34} width={Math.max(r.b_size * scaleB, 1.5)} height={20} className={`fp-regionmap-${r.op === 'insert' ? 'add' : 'rep'}`} />}
          </g>
        ))}
      </svg>
      <figcaption className="fp-regionmap-legend fp-hint">
        <span>Top: base ({formatBytes(sizeA)})</span>
        <span>Bottom: target ({formatBytes(sizeB)})</span>
        <span>
          <i className="fp-swatch fp-regionmap-del" /> only in base
        </span>
        <span>
          <i className="fp-swatch fp-regionmap-add" /> only in target
        </span>
        <span>
          <i className="fp-swatch fp-regionmap-rep" /> replaced
        </span>
      </figcaption>
    </figure>
  );
}

interface Source {
  projectId: string;
  artifactId: string;
}

export function RegionsTable({ regions, total, truncated, base, target }: { regions: Region[]; total: number; truncated: boolean; base: Source; target: Source }) {
  const [selected, setSelected] = useState<Region | null>(regions.find((r) => r.op !== 'equal') ?? null);
  const [page, setPage] = useState(1);
  const PAGE = 200;
  const columns: TableColumn<Region>[] = [
    { id: 'op', header: 'Change', cell: (r) => <Badge tone={OP_TONES[r.op]}>{OP_LABELS[r.op]}</Badge> },
    { id: 'a', header: 'Base offset', cell: (r) => <span className="fp-mono">{r.a_size ? formatOffset(r.a_offset) : `at ${formatOffset(r.a_offset)}`}</span> },
    { id: 'as', header: 'Base bytes', cell: (r) => r.a_size.toLocaleString() },
    { id: 'b', header: 'Target offset', cell: (r) => <span className="fp-mono">{r.b_size ? formatOffset(r.b_offset) : `at ${formatOffset(r.b_offset)}`}</span> },
    { id: 'bs', header: 'Target bytes', cell: (r) => r.b_size.toLocaleString() },
  ];
  const shown = regions.slice((page - 1) * PAGE, page * PAGE);
  return (
    <Card title="Changed regions" subtitle={`${total.toLocaleString()} regions${truncated ? ' (list shortened)' : ''}`}>
      <div className="fp-stack">
        <Table
          columns={columns}
          data={shown}
          getRowId={(r) => `${r.a_offset}-${r.b_offset}-${r.op}`}
          caption="Changed regions"
          hideCaption
          responsive="stack"
          maxHeight={360}
          onRowClick={setSelected}
          emptyState="No changed bytes"
        />
        {regions.length > PAGE && <Pagination page={page} onPageChange={setPage} totalItems={regions.length} pageSize={PAGE} showSummary />}
        {selected && <HexPair key={`${selected.a_offset}-${selected.b_offset}`} region={selected} base={base} target={target} />}
      </div>
    </Card>
  );
}

const CONTEXT = 32;
const SHOW = 256;

/** The bytes of one changed region, base and target side by side, with the changed bytes marked. */
export function HexPair({ region, base, target }: { region: Region; base: Source; target: Source }) {
  const [data, setData] = useState<{ a: Uint8Array; aStart: number; b: Uint8Array; bStart: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const aStart = Math.max(0, (region.a_offset - CONTEXT) & ~15);
    const bStart = Math.max(0, (region.b_offset - CONTEXT) & ~15);
    Promise.all([fetchContent(base.projectId, base.artifactId, aStart, SHOW), fetchContent(target.projectId, target.artifactId, bStart, SHOW)]).then(
      ([a, b]) => setData({ a: a.bytes, aStart, b: b.bytes, bStart }),
      (e: Error) => setError(e.message),
    );
  }, [region, base.projectId, base.artifactId, target.projectId, target.artifactId]);
  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!data) return <p>Loading bytes…</p>;
  return (
    <div className="fp-hexpair">
      <HexColumn title="Base" bytes={data.a} start={data.aStart} from={region.a_offset} to={region.a_offset + region.a_size} tone="del" />
      <HexColumn title="Target" bytes={data.b} start={data.bStart} from={region.b_offset} to={region.b_offset + region.b_size} tone="add" />
    </div>
  );
}

function HexColumn({ title, bytes, start, from, to, tone }: { title: string; bytes: Uint8Array; start: number; from: number; to: number; tone: 'add' | 'del' }) {
  const rows: number[] = [];
  for (let i = 0; i < bytes.length; i += 16) rows.push(i);
  return (
    <figure className="fp-hexcol">
      <figcaption>
        <strong>{title}</strong> <span className="fp-hint fp-mono">{from === to ? `insertion point ${formatOffset(from)}` : `${formatOffset(from)}–${formatOffset(to)}`}</span>
      </figcaption>
      <pre className="fp-mono">
        {rows.map((row) => (
          <span key={row}>
            <span className="fp-hint">{(start + row).toString(16).padStart(8, '0')} </span>
            {Array.from(bytes.slice(row, row + 16)).map((byte, k) => {
              const at = start + row + k;
              const inside = at >= from && at < to;
              return (
                <span key={k} className={inside ? `fp-hex-${tone}` : undefined}>
                  {hex2(byte)}{' '}
                </span>
              );
            })}
            {'\n'}
          </span>
        ))}
      </pre>
    </figure>
  );
}

// --- Functions -----------------------------------------------------------------------------------------

const FUNCTION_STATUSES = ['modified', 'added', 'removed', 'unchanged'] as const;
const MATCH_LABELS: Record<string, string> = { name: 'by name', hash: 'by code', fuzzy: 'by similarity', callgraph: 'by call graph' };

function hexAddr(n: number | undefined | null): string {
  return n == null ? '—' : `0x${n.toString(16)}`;
}

/** Functions of one pair of executables: added, removed, modified (with a side-by-side listing) and unchanged. */
export function FunctionDiffTable({ comparison, aId, bId }: { comparison: Comparison; aId: string; bId: string }) {
  const [status, setStatus] = useState<string[]>(['modified', 'added', 'removed']);
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  const [data, setData] = useState<Page<FunctionRow> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<FunctionRow | null>(null);
  const PAGE = 200;

  useEffect(() => {
    let live = true;
    compareApi
      .functionDiff(comparison.id, aId, bId, { status, q: query, offset: (page - 1) * PAGE, limit: PAGE })
      .then((d) => live && (setData(d), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [comparison.id, aId, bId, status, query, page]);

  const counts = (data?.counts ?? {}) as Record<string, number | string | string[]>;
  const provider = (counts.provider as CodeSourceName | undefined) ?? 'disassembly';
  const columns: TableColumn<FunctionRow>[] = [
    { id: 'status', header: 'Change', minWidth: 110, cell: (f) => <Badge tone={f.status === 'added' ? 'success' : f.status === 'removed' ? 'error' : f.status === 'modified' ? 'warning' : 'neutral'}>{f.status}</Badge> },
    {
      id: 'name',
      header: 'Function',
      rowHeader: true,
      wrap: true,
      cell: (f) => {
        const a = f.a?.name;
        const b = f.b?.name;
        return <span className="fp-mono">{a && b && a !== b ? `${a} → ${b}` : (b ?? a)}</span>;
      },
    },
    { id: 'addr', header: 'Address', cell: (f) => <span className="fp-mono">{f.a && f.b ? `${hexAddr(f.a.address)} → ${hexAddr(f.b.address)}` : hexAddr((f.b ?? f.a)?.address)}</span> },
    { id: 'insns', header: 'Instructions', cell: (f) => (f.a && f.b ? `${f.a.instructions} → ${f.b.instructions}` : (f.b ?? f.a)?.instructions) },
    { id: 'similarity', header: 'Similarity', cell: (f) => (f.similarity == null ? '—' : percent(f.similarity, 0)) },
    { id: 'match', header: 'Matched', cell: (f) => (f.match ? MATCH_LABELS[f.match] ?? f.match : '—') },
  ];
  return (
    <div className="fp-stack">
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      {(counts.notes as string[] | undefined)?.map((n) => (
        <MessageStrip key={n} tone="information">
          {n}
        </MessageStrip>
      ))}
      <div className="fp-form-row">
        <SegmentedButton
          aria-label="Change"
          size="sm"
          selectionMode="multiple"
          value={status}
          onChange={(v) => (setStatus(v as string[]), setPage(1))}
          items={FUNCTION_STATUSES.map((s) => ({ value: s, label: `${s[0].toUpperCase()}${s.slice(1)} (${Number(counts[s] ?? 0).toLocaleString()})` }))}
        />
        <form
          className="fp-form-row"
          onSubmit={(e) => {
            e.preventDefault();
            setPage(1);
            setQuery(q.trim());
          }}
        >
          <SearchField label="Function name" size="sm" value={q} onChange={setQ} onSearch={(v) => (setPage(1), setQuery(v.trim()))} onClear={() => (setQ(''), setQuery(''), setPage(1))} />
        </form>
        <span className="fp-hint">{provider === 'ghidra' ? 'From Ghidra' : 'From Capstone'}</span>
      </div>
      <Table
        columns={columns}
        data={data?.items ?? []}
        loading={!data}
        getRowId={(f) => `${f.a?.address ?? 'x'}-${f.b?.address ?? 'x'}-${f.status}`}
        caption="Function changes"
        hideCaption
        responsive="stack"
        maxHeight={420}
        onRowClick={setSelected}
        emptyState="Nothing matches the filter"
      />
      {data && data.total > PAGE && <Pagination page={page} onPageChange={setPage} totalItems={data.total} pageSize={PAGE} showSummary />}
      {selected && <FunctionCodeDiff key={`${selected.a?.address}-${selected.b?.address}`} comparison={comparison} aId={aId} bId={bId} row={selected} provider={provider} />}
    </div>
  );
}

/** Side-by-side listing of one function in both versions, with changed instructions marked. */
export function FunctionCodeDiff({ comparison, aId, bId, row, provider }: { comparison: Comparison; aId: string; bId: string; row: FunctionRow; provider: CodeSourceName }) {
  const [listings, setListings] = useState<{ a: Listing | null; b: Listing | null } | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const get = (projectId: string, artifactId: string, address: number | undefined) =>
      address == null ? Promise.resolve(null) : codeApi.listing(projectId, artifactId, hexAddr(address), provider);
    Promise.all([get(comparison.base.project_id, aId, row.a?.address), get(comparison.target.project_id, bId, row.b?.address)]).then(
      ([a, b]) => setListings({ a, b }),
      (e: Error) => setError(e.message),
    );
  }, [comparison.base.project_id, comparison.target.project_id, aId, bId, row, provider]);

  const a = listings?.a?.instructions ?? [];
  const b = listings?.b?.instructions ?? [];
  const rows = useMemo<DiffRow[]>(() => diffRows(a, b, (i: Instruction) => (i.target_label ? `${i.mnemonic} ${i.target_label}` : normalizeInstruction(i.mnemonic, i.operands))), [a, b]);
  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!listings) return <p>Loading the two listings…</p>;
  const changes = row.changes;
  const changed = rows.filter((r) => r.op !== 'equal').length;
  return (
    <Card title={row.b?.name ?? row.a?.name ?? 'Function'} subtitle={`${changed} changed lines · ${signed(changes?.instructions)} instructions · ${signed(changes?.blocks)} blocks`}>
      <div className="fp-stack">
        {changes && (changes.calls_added.length > 0 || changes.calls_removed.length > 0 || changes.strings_added.length > 0 || changes.strings_removed.length > 0) && (
          <ul className="fp-change-list">
            {changes.calls_added.map((c) => (
              <li key={`ca${c}`}>
                <Badge tone="success">+ call</Badge> <span className="fp-mono">{c}</span>
              </li>
            ))}
            {changes.calls_removed.map((c) => (
              <li key={`cr${c}`}>
                <Badge tone="error">− call</Badge> <span className="fp-mono">{c}</span>
              </li>
            ))}
            {changes.strings_added.map((c) => (
              <li key={`sa${c}`}>
                <Badge tone="success">+ string</Badge> <span className="fp-mono fp-string">{c}</span>
              </li>
            ))}
            {changes.strings_removed.map((c) => (
              <li key={`sr${c}`}>
                <Badge tone="error">− string</Badge> <span className="fp-mono fp-string">{c}</span>
              </li>
            ))}
          </ul>
        )}
        <div className="fp-codediff" role="table" aria-label="Instructions, base and target">
          <div role="row" className="fp-codediff-head">
            <span role="columnheader">Base {row.a ? hexAddr(row.a.address) : '(not present)'}</span>
            <span role="columnheader">Target {row.b ? hexAddr(row.b.address) : '(not present)'}</span>
          </div>
          {rows.map((r, k) => (
            <div role="row" key={k} className={`fp-codediff-row fp-codediff-${r.op}`}>
              <InstructionCell insn={r.a == null ? null : a[r.a]} />
              <InstructionCell insn={r.b == null ? null : b[r.b]} />
            </div>
          ))}
        </div>
        {(listings.a?.truncated || listings.b?.truncated) && <p className="fp-hint">The listing of a large function is shortened.</p>}
      </div>
    </Card>
  );
}

function InstructionCell({ insn }: { insn: Instruction | null }) {
  if (!insn) return <span role="cell" className="fp-codediff-empty" />;
  return (
    <span role="cell" className="fp-mono">
      <span className="fp-hint">{insn.address.replace(/^0x/, '')} </span>
      {insn.mnemonic} {insn.operands}
      {insn.target_label ? <span className="fp-hint"> ; {insn.target_label}</span> : insn.label ? <span className="fp-hint"> ; {insn.label}</span> : null}
    </span>
  );
}
