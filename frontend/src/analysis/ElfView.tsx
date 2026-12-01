import { useMemo, useState } from 'react';
import { Badge, Card, DescriptionList, MessageStrip, SearchField, Tab, TabList, TabPanel, Table, Tabs, type DescriptionListItem, type TableColumn } from '@enterprise-ui/react';
import type { ElfData, ElfSymbol } from '../lib/api';
import { formatBytes, formatOffset } from '../lib/format';
import { AnalysisGate } from './AnalysisGate';
import { useAnalysis } from './useAnalysis';

interface Props {
  projectId: string;
  artifactId: string;
  onJump: (offset: number, length?: number) => void;
}

const BIG_TABLE = 300;

/** ELF analyzer results (spec section 14). */
export function ElfView({ projectId, artifactId, onJump }: Props) {
  const state = useAnalysis<ElfData>(projectId, artifactId, 'elf-analyzer');
  return (
    <AnalysisGate state={state} title="ELF analysis" description="Parses the header, ABI, sections, segments, symbols, imports, exports, dependencies and relocations with LIEF and pyelftools.">
      {(data) => <ElfResult data={data} onJump={onJump} />}
    </AnalysisGate>
  );
}

function yesNo(value: boolean | null | undefined, good: boolean): React.ReactNode {
  if (value == null) return '—';
  return <Badge tone={value === good ? 'success' : 'warning'}>{value ? 'Yes' : 'No'}</Badge>;
}

function ElfResult({ data, onJump }: { data: ElfData; onJump: Props['onJump'] }) {
  const [tab, setTab] = useState('sections');
  const abi = data.abi;
  const summary: DescriptionListItem[] = [
    { term: 'Format', description: `ELF${data.bits}` },
    { term: 'Architecture', description: data.architecture },
    { term: 'ABI', description: [abi.name, abi.isa, abi.float && `${abi.float} float`].filter(Boolean).join(', ') || '—' },
    { term: 'Endianness', description: data.endianness === 'little' ? 'Little' : 'Big' },
    { term: 'Bits', description: String(data.bits) },
    { term: 'Type', description: `${data.type}${data.kind ? ` (${data.kind})` : ''}` },
    { term: 'Entry point', description: <span className="fp-mono">{data.entry_point}</span> },
    { term: 'Stripped', description: data.stripped ? 'Yes' : 'No' },
    { term: 'Debug information', description: data.has_debug_info ? 'Yes' : 'No' },
    { term: 'OS ABI', description: `${abi.os_abi} (version ${abi.abi_version}), flags ${abi.flags}` },
  ];
  if (data.interpreter) summary.push({ term: 'Interpreter', description: <span className="fp-mono">{data.interpreter}</span> });
  if (data.soname) summary.push({ term: 'SONAME', description: <span className="fp-mono">{data.soname}</span> });
  if (data.rpath || data.runpath) summary.push({ term: 'RPATH / RUNPATH', description: <span className="fp-mono">{data.rpath ?? data.runpath}</span> });
  if (data.build_id) summary.push({ term: 'Build ID', description: <span className="fp-mono">{data.build_id}</span>, span: 'full' });

  const security: DescriptionListItem[] = [
    { term: 'NX (non-executable stack)', description: yesNo(data.security.nx, true) },
    { term: 'PIE', description: yesNo(data.security.pie, true) },
    { term: 'RELRO', description: data.security.relro ? <Badge tone={data.security.relro === 'full' ? 'success' : 'warning'}>{data.security.relro}</Badge> : '—' },
    { term: 'Stack canary', description: yesNo(data.security.canary, true) },
    { term: 'FORTIFY_SOURCE', description: yesNo(data.security.fortify, true) },
  ];

  const counts = data.counts;
  return (
    <div className="fp-stack">
      {data.warnings.map((w) => (
        <MessageStrip key={w} tone="warning">
          {w}
        </MessageStrip>
      ))}
      <Card title="ELF header" subtitle={`Parsed with ${data.parser}${data.cross_check.agree === false ? '; parsers disagree' : data.cross_check.pyelftools ? ', cross-checked with pyelftools' : ''}`}>
        <DescriptionList items={summary} columns={2} />
      </Card>
      <Card title="Dependencies" subtitle={`${data.dependencies.length} shared libraries`}>
        {data.dependencies.length === 0 ? (
          <p className="fp-hint">No DT_NEEDED entries (static binary, object file, or stripped dynamic section).</p>
        ) : (
          <span className="fp-tags">
            {data.dependencies.map((d) => (
              <Badge key={d} tone="information">
                {d}
              </Badge>
            ))}
          </span>
        )}
      </Card>
      <Card title="Hardening" subtitle="Derived from segments, dynamic entries and imports">
        <DescriptionList items={security} columns={2} />
      </Card>
      <Tabs value={tab} onValueChange={setTab} activation="manual">
        <TabList aria-label="ELF tables">
          <Tab value="sections" count={counts.sections}>
            Sections
          </Tab>
          <Tab value="segments" count={counts.segments}>
            Segments
          </Tab>
          <Tab value="imports" count={counts.imports}>
            Imports
          </Tab>
          <Tab value="exports" count={counts.exports}>
            Exports
          </Tab>
          <Tab value="symbols" count={counts.symbols}>
            Symbols
          </Tab>
          <Tab value="dynsym" count={counts.dynamic_symbols}>
            Dynamic symbols
          </Tab>
          <Tab value="relocations" count={counts.relocations}>
            Relocations
          </Tab>
          <Tab value="dynamic" count={data.dynamic.length}>
            Dynamic
          </Tab>
        </TabList>
        <TabPanel value="sections">
          <Table
            caption="Sections"
            responsive="stack"
            maxHeight={520}
            data={data.sections}
            getRowId={(s) => String(s.index)}
            columns={[
              { id: 'index', header: '#', accessor: 'index', sortable: true },
              { id: 'name', header: 'Name', rowHeader: true, accessor: 'name', sortable: true, cell: (s) => <span className="fp-mono">{s.name || '(none)'}</span> },
              { id: 'type', header: 'Type', cell: (s) => s.type ?? '—' },
              { id: 'address', header: 'Address', cell: (s) => <span className="fp-mono">{s.address ?? '—'}</span> },
              {
                id: 'offset',
                header: 'Offset',
                cell: (s) =>
                  s.offset != null && s.type !== 'NOBITS' && s.size ? (
                    <button type="button" className="fp-link fp-mono" onClick={() => onJump(s.offset!, Math.min(s.size!, 4096))}>
                      {formatOffset(s.offset)}
                    </button>
                  ) : (
                    <span className="fp-mono">{formatOffset(s.offset ?? null)}</span>
                  ),
              },
              { id: 'size', header: 'Size', accessor: 'size', sortable: true, align: 'end', cell: (s) => formatBytes(s.size ?? null) },
              { id: 'flags', header: 'Flags', wrap: true, cell: (s) => (s.flags ?? []).join(' ') || '—' },
              { id: 'entropy', header: 'Entropy', align: 'end', cell: (s) => (s.entropy == null ? '—' : s.entropy.toFixed(2)) },
            ]}
          />
        </TabPanel>
        <TabPanel value="segments">
          <Table
            caption="Segments"
            responsive="stack"
            data={data.segments}
            getRowId={(s) => String(s.index)}
            columns={[
              { id: 'type', header: 'Type', rowHeader: true, accessor: 'type' },
              { id: 'flags', header: 'Flags', cell: (s) => <span className="fp-mono">{s.flags}</span> },
              {
                id: 'offset',
                header: 'Offset',
                cell: (s) => (
                  <button type="button" className="fp-link fp-mono" onClick={() => onJump(s.offset, Math.min(s.file_size, 4096))}>
                    {formatOffset(s.offset)}
                  </button>
                ),
              },
              { id: 'address', header: 'Virtual address', cell: (s) => <span className="fp-mono">{s.address}</span> },
              { id: 'file', header: 'File size', align: 'end', cell: (s) => formatBytes(s.file_size) },
              { id: 'mem', header: 'Memory size', align: 'end', cell: (s) => formatBytes(s.memory_size) },
              { id: 'align', header: 'Align', align: 'end', cell: (s) => `0x${s.alignment.toString(16)}` },
            ]}
          />
        </TabPanel>
        <TabPanel value="imports">
          <FilteredTable
            caption="Imported functions"
            rows={data.imports}
            text={(i) => i.name}
            getRowId={(i, n) => `${i.name}-${n}`}
            columns={[
              { id: 'name', header: 'Function', rowHeader: true, cell: (i) => <span className="fp-mono">{i.name}</span> },
              { id: 'version', header: 'Version', cell: (i) => i.version ?? '—' },
            ]}
          />
        </TabPanel>
        <TabPanel value="exports">
          <FilteredTable
            caption="Exported symbols"
            rows={data.exports}
            text={(e) => e.name}
            getRowId={(e, n) => `${e.name}-${n}`}
            columns={[
              { id: 'name', header: 'Name', rowHeader: true, cell: (e) => <span className="fp-mono">{e.name}</span> },
              { id: 'type', header: 'Type', cell: (e) => e.type },
              { id: 'address', header: 'Address', cell: (e) => <span className="fp-mono">{e.address}</span> },
              { id: 'size', header: 'Size', align: 'end', cell: (e) => e.size.toLocaleString() },
            ]}
          />
        </TabPanel>
        <TabPanel value="symbols">
          <SymbolTable caption="Symbol table (.symtab)" rows={data.symbols} truncated={data.truncated?.symbols} empty={data.stripped ? 'Stripped: no .symtab section.' : 'No symbols.'} />
        </TabPanel>
        <TabPanel value="dynsym">
          <SymbolTable caption="Dynamic symbols (.dynsym)" rows={data.dynamic_symbols} truncated={data.truncated?.dynamic_symbols} empty="No dynamic symbols." />
        </TabPanel>
        <TabPanel value="relocations">
          {data.truncated?.relocations && <MessageStrip tone="information">Showing the first {data.relocations.length.toLocaleString()} relocations.</MessageStrip>}
          <FilteredTable
            caption="Relocations"
            rows={data.relocations}
            text={(r) => `${r.symbol ?? ''} ${r.type}`}
            getRowId={(r, n) => `${r.offset}-${n}`}
            columns={[
              { id: 'offset', header: 'Offset', rowHeader: true, cell: (r) => <span className="fp-mono">{r.offset}</span> },
              { id: 'type', header: 'Type', cell: (r) => r.type },
              { id: 'symbol', header: 'Symbol', cell: (r) => <span className="fp-mono">{r.symbol ?? '—'}</span> },
              { id: 'addend', header: 'Addend', align: 'end', cell: (r) => String(r.addend) },
              { id: 'purpose', header: 'Table', cell: (r) => r.purpose ?? '—' },
            ]}
          />
        </TabPanel>
        <TabPanel value="dynamic">
          <Table
            caption="Dynamic entries"
            responsive="stack"
            maxHeight={520}
            data={data.dynamic}
            getRowId={(d) => `${d.tag}-${d.value}-${d.text ?? ''}`}
            columns={[
              { id: 'tag', header: 'Tag', rowHeader: true, cell: (d) => d.tag },
              { id: 'value', header: 'Value', cell: (d) => <span className="fp-mono">{d.text ?? d.value}</span> },
            ]}
          />
        </TabPanel>
      </Tabs>
    </div>
  );
}

function SymbolTable({ caption, rows, truncated, empty }: { caption: string; rows: ElfSymbol[]; truncated?: boolean; empty: string }) {
  return (
    <div className="fp-stack">
      {truncated && <MessageStrip tone="information">Showing the first {rows.length.toLocaleString()} symbols.</MessageStrip>}
      <FilteredTable
        caption={caption}
        rows={rows}
        empty={empty}
        text={(s) => `${s.name} ${s.raw_name ?? ''}`}
        getRowId={(s, n) => `${s.name}-${s.value}-${n}`}
        columns={[
          { id: 'name', header: 'Name', rowHeader: true, wrap: true, cell: (s) => <span className="fp-mono">{s.name || '(unnamed)'}</span> },
          { id: 'type', header: 'Type', cell: (s) => s.type },
          { id: 'binding', header: 'Binding', cell: (s) => s.binding },
          { id: 'value', header: 'Value', cell: (s) => <span className="fp-mono">{s.value}</span> },
          { id: 'size', header: 'Size', align: 'end', cell: (s) => s.size.toLocaleString() },
          { id: 'section', header: 'Section', cell: (s) => s.section },
          { id: 'version', header: 'Version', cell: (s) => s.version ?? '' },
        ]}
      />
    </div>
  );
}

/** A table with a client-side name filter, virtualized when long. */
function FilteredTable<T>({
  caption,
  rows,
  columns,
  text,
  getRowId,
  empty,
}: {
  caption: string;
  rows: T[];
  columns: TableColumn<T & { __n: number }>[];
  text: (row: T) => string;
  getRowId: (row: T, n: number) => string;
  empty?: string;
}) {
  const [filter, setFilter] = useState('');
  const shown = useMemo(() => {
    const needle = filter.toLowerCase();
    return rows.map((r, n) => ({ ...r, __n: n })).filter((r) => !needle || text(r).toLowerCase().includes(needle));
  }, [rows, filter, text]);
  return (
    <div className="fp-stack">
      <SearchField label={`Filter ${caption.toLowerCase()}`} size="sm" value={filter} onChange={setFilter} onClear={() => setFilter('')} />
      <Table
        caption={caption}
        responsive="stack"
        maxHeight={520}
        data={shown}
        columns={columns}
        getRowId={(r) => getRowId(r, r.__n)}
        emptyState={filter ? 'Nothing matches the filter' : empty ?? 'None'}
        virtualization={shown.length > BIG_TABLE ? { rowHeight: 36, height: 520 } : undefined}
      />
    </div>
  );
}
