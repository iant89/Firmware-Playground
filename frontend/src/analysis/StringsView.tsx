import { useEffect, useState } from 'react';
import { Badge, Button, Card, MessageStrip, Pagination, SearchField, Select, StepInput, Table, type TableColumn } from '@enterprise-ui/react';
import { analysisApi, type ExtractedString, type Finding, type StringsData, type StringsPage } from '../lib/api';
import { formatOffset } from '../lib/format';
import { AnalysisGate } from './AnalysisGate';
import { useAnalysis } from './useAnalysis';

const PAGE = 100;
const ENCODING_LABELS: Record<string, string> = { ascii: 'ASCII', 'utf-8': 'UTF-8', 'utf-16le': 'UTF-16LE', 'utf-16be': 'UTF-16BE' };

interface Props {
  projectId: string;
  artifactId: string;
  onJump: (offset: number, length?: number) => void;
}

/** String analysis (spec section 19): findings first, then every string, filtered and paged by the server. */
export function StringsView({ projectId, artifactId, onJump }: Props) {
  const state = useAnalysis<StringsData>(projectId, artifactId, 'strings');
  const [minLength, setMinLength] = useState<number | null>(4);
  return (
    <AnalysisGate
      state={state}
      title="Strings"
      description="Finds ASCII, UTF-8 and UTF-16 strings and flags URLs, addresses, paths, commands, credentials, keys and versions."
      runConfig={{ min_length: minLength ?? 4 }}
      controls={<StepInput label="Minimum length" min={3} max={64} value={minLength} onChange={setMinLength} size="sm" />}
    >
      {(data, result) => <StringsResult projectId={projectId} artifactId={artifactId} data={data} resultId={result.id} onJump={onJump} />}
    </AnalysisGate>
  );
}

function StringsResult({ projectId, artifactId, data, resultId, onJump }: Props & { data: StringsData; resultId: string }) {
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<string>('');
  const [encoding, setEncoding] = useState<string>('');
  const [page, setPage] = useState(1);
  const [result, setResult] = useState<StringsPage | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    analysisApi
      .listStrings(projectId, artifactId, {
        q: query || undefined,
        category: category || undefined,
        encoding: encoding || undefined,
        offset: (page - 1) * PAGE,
        limit: PAGE,
      })
      .then((r) => live && (setResult(r), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, artifactId, resultId, query, category, encoding, page]);

  const labels = data.category_labels;
  const categoryOptions = [
    { value: '', label: 'All categories' },
    ...Object.entries(data.counts)
      .sort((a, b) => b[1] - a[1])
      .map(([key, count]) => ({ value: key, label: `${labels[key] ?? key} (${count.toLocaleString()})` })),
  ];
  const encodingOptions = [
    { value: '', label: 'All encodings' },
    ...Object.entries(data.encodings).map(([key, count]) => ({ value: key, label: `${ENCODING_LABELS[key] ?? key} (${count.toLocaleString()})` })),
  ];

  const columns: TableColumn<ExtractedString>[] = [
    {
      id: 'offset',
      header: 'Offset',
      rowHeader: true,
      minWidth: 110,
      cell: (s) => (
        <button type="button" className="fp-link fp-mono" onClick={() => onJump(s.offset, s.size)}>
          {formatOffset(s.offset)}
        </button>
      ),
    },
    { id: 'value', header: 'String', wrap: true, cell: (s) => <span className="fp-mono fp-string">{s.value}</span> },
    { id: 'encoding', header: 'Encoding', cell: (s) => ENCODING_LABELS[s.encoding] ?? s.encoding },
    { id: 'length', header: 'Length', cell: (s) => s.length.toLocaleString(), align: 'end' },
    { id: 'section', header: 'Section', cell: (s) => s.section ?? '—' },
    {
      id: 'categories',
      header: 'Categories',
      wrap: true,
      cell: (s) => (
        <span className="fp-tags">
          {s.categories.map((c) => (
            <Badge key={c}>{labels[c] ?? c}</Badge>
          ))}
        </span>
      ),
    },
  ];

  return (
    <div className="fp-stack">
      {data.truncated && (
        <MessageStrip tone="warning">
          Found {data.total.toLocaleString()} strings; the first {data.stored.toLocaleString()} are kept. Raise the minimum length to see fewer, longer strings.
        </MessageStrip>
      )}
      <FindingsCard findings={data.findings} onJump={onJump} />
      <Card title="Strings" subtitle={`${data.stored.toLocaleString()} strings of ${data.min_length}+ characters`}>
        <div className="fp-stack">
          <form
            className="fp-form-row"
            onSubmit={(e) => {
              e.preventDefault();
              setPage(1);
              setQuery(q);
            }}
          >
            <SearchField
              label="Filter"
              size="sm"
              value={q}
              onChange={setQ}
              onSearch={(v) => {
                setPage(1);
                setQuery(v);
              }}
              onClear={() => {
                setQ('');
                setQuery('');
                setPage(1);
              }}
            />
            <Select label="Category" size="sm" value={category} options={categoryOptions} onChange={(v) => (setCategory(v ?? ''), setPage(1))} />
            <Select label="Encoding" size="sm" value={encoding} options={encodingOptions} onChange={(v) => (setEncoding(v ?? ''), setPage(1))} />
            <Button type="submit" size="sm" variant="secondary">
              Apply
            </Button>
          </form>
          {error && <MessageStrip tone="error">{error}</MessageStrip>}
          <Table
            columns={columns}
            data={result?.items ?? []}
            loading={result == null}
            getRowId={(s) => `${s.offset}-${s.encoding}`}
            caption="Strings"
            responsive="stack"
            maxHeight={560}
            emptyState="No strings match these filters"
          />
          {result && result.matched > PAGE && (
            <Pagination page={page} onPageChange={setPage} totalItems={result.matched} pageSize={PAGE} showSummary />
          )}
        </div>
      </Card>
    </div>
  );
}

export function FindingsCard({ findings, onJump }: { findings: Finding[]; onJump: (offset: number, length?: number) => void }) {
  const warnings = findings.filter((f) => f.severity === 'warning').length;
  return (
    <Card title="Findings" subtitle={findings.length ? `${warnings} warning${warnings === 1 ? '' : 's'}, ${findings.length - warnings} for information` : 'Nothing notable in the strings'}>
      {findings.length > 0 && (
        <ul className="fp-findings">
          {findings.slice(0, 200).map((f) => (
            <li key={`${f.category}-${f.value}`}>
              <Badge tone={f.severity === 'warning' ? 'warning' : 'information'}>{f.severity === 'warning' ? 'Warning' : 'Information'}</Badge>{' '}
              <strong>{f.title}</strong>{' '}
              <button type="button" className="fp-link fp-mono" onClick={() => onJump(f.offset)}>
                {formatOffset(f.offset)}
              </button>
              <div className="fp-mono fp-string">{f.value}</div>
              {f.count > 1 && <span className="fp-hint">Seen {f.count} times</span>}
            </li>
          ))}
        </ul>
      )}
      {findings.length > 200 && <p className="fp-hint">Showing the first 200 of {findings.length} findings.</p>}
    </Card>
  );
}
