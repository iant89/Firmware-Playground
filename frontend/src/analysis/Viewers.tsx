import { useEffect, useState, type ReactNode } from 'react';
import { Badge, Card, MessageStrip, Select, Table } from '@enterprise-ui/react';
import { fetchContent, type SqliteCell, type SqliteData } from '../lib/api';
import { decodeText } from '../lib/artifacts';
import { imageMime, parseJson } from '../lib/binary';
import { formatBytes } from '../lib/format';
import { AnalysisGate } from './AnalysisGate';
import { useAnalysis } from './useAnalysis';

const TEXT_LIMIT = 1 << 20;
const IMAGE_LIMIT = 1 << 20;

function useBytes(projectId: string, artifactId: string, limit: number) {
  const [state, setState] = useState<{ bytes: Uint8Array; total: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    setState(null);
    setError(null);
    fetchContent(projectId, artifactId, 0, limit, controller.signal)
      .then(setState)
      .catch((e: Error) => e.name !== 'AbortError' && setError(e.message));
    return () => controller.abort();
  }, [projectId, artifactId, limit]);
  return { content: state, error };
}

function Truncated({ shown, total }: { shown: number; total: number }) {
  if (shown >= total) return null;
  return (
    <MessageStrip tone="information">
      Showing the first {formatBytes(shown)} of {formatBytes(total)}. Use the hex viewer for the rest.
    </MessageStrip>
  );
}

/** Text viewer. Content is always shown as text: markup is never rendered, scripts never run. */
export function TextViewer({ projectId, artifactId, name }: { projectId: string; artifactId: string; name: string }) {
  const { content, error } = useBytes(projectId, artifactId, TEXT_LIMIT);
  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!content) return <p>Loading…</p>;
  return (
    <div className="fp-stack">
      <Truncated shown={content.bytes.length} total={content.total} />
      <pre className="fp-preview fp-viewer fp-mono" tabIndex={0} aria-label={`${name} text`}>
        {decodeText(content.bytes)}
      </pre>
    </div>
  );
}

/** JSON viewer: a collapsible tree of the parsed document, or the parse error and raw text. */
export function JsonViewer({ projectId, artifactId, name }: { projectId: string; artifactId: string; name: string }) {
  const { content, error } = useBytes(projectId, artifactId, TEXT_LIMIT);
  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!content) return <p>Loading…</p>;
  const text = decodeText(content.bytes);
  const parsed = content.bytes.length < content.total ? { ok: false as const, error: 'the file is larger than the 1 MiB viewer limit' } : parseJson(text);
  return (
    <Card title="JSON" subtitle={parsed.ok ? 'Parsed document' : 'Not valid JSON'}>
      {parsed.ok ? (
        <div className="fp-json fp-mono" role="tree" aria-label={`${name} JSON`}>
          <JsonNode name={null} value={parsed.value} depth={0} />
        </div>
      ) : (
        <div className="fp-stack">
          <MessageStrip tone="warning">Could not parse: {parsed.error}. Showing the raw text.</MessageStrip>
          <pre className="fp-preview fp-mono">{text}</pre>
        </div>
      )}
    </Card>
  );
}

function JsonNode({ name, value, depth }: { name: string | null; value: unknown; depth: number }): ReactNode {
  const label = name == null ? null : <span className="fp-json-key">{JSON.stringify(name)}: </span>;
  if (value === null || typeof value !== 'object') {
    const kind = value === null ? 'null' : typeof value;
    return (
      <div role="treeitem" aria-selected={false}>
        {label}
        <span className={`fp-json-${kind}`}>{JSON.stringify(value)}</span>
      </div>
    );
  }
  const entries: [string, unknown][] = Array.isArray(value) ? value.map((v, i) => [String(i), v]) : Object.entries(value as Record<string, unknown>);
  const open = Array.isArray(value) ? '[' : '{';
  const close = Array.isArray(value) ? ']' : '}';
  return (
    <details open={depth < 2} role="treeitem" aria-selected={false}>
      <summary>
        {label}
        {open} <span className="fp-hint">{entries.length} {Array.isArray(value) ? 'items' : 'keys'}</span> {close}
      </summary>
      <div className="fp-json-children" role="group">
        {entries.slice(0, 2000).map(([k, v]) => (
          <JsonNode key={k} name={Array.isArray(value) ? null : k} value={v} depth={depth + 1} />
        ))}
        {entries.length > 2000 && <div className="fp-hint">…and {entries.length - 2000} more</div>}
      </div>
    </details>
  );
}

/** Image viewer. The MIME type comes from the bytes, and the image is shown through an <img> only. */
export function ImageViewer({ projectId, artifactId, name }: { projectId: string; artifactId: string; name: string }) {
  const { content, error } = useBytes(projectId, artifactId, IMAGE_LIMIT);
  const [url, setUrl] = useState<string | null>(null);
  const mime = content ? imageMime(content.bytes) : null;
  useEffect(() => {
    if (!content || !mime || content.bytes.length < content.total) return;
    const object = URL.createObjectURL(new Blob([content.bytes as BlobPart], { type: mime }));
    setUrl(object);
    return () => URL.revokeObjectURL(object);
  }, [content, mime]);
  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!content) return <p>Loading…</p>;
  if (content.bytes.length < content.total) return <MessageStrip tone="information">Images over {formatBytes(IMAGE_LIMIT)} are not previewed. Use the hex viewer.</MessageStrip>;
  if (!mime) return <MessageStrip tone="warning">The bytes are not a PNG, JPEG, GIF, BMP, ICO or WebP image, so nothing is rendered.</MessageStrip>;
  return (
    <Card title="Image" subtitle={`${mime}, ${formatBytes(content.total)}`}>
      {url && <img className="fp-image" src={url} alt={`Contents of ${name}`} />}
    </Card>
  );
}

function cellText(cell: SqliteCell): ReactNode {
  if (cell === null) return <span className="fp-hint">NULL</span>;
  if (typeof cell === 'object') return <span className="fp-mono" title={`${cell.blob} bytes`}>{`BLOB ${cell.blob} B: ${cell.hex.slice(0, 32)}${cell.blob > 16 ? '…' : ''}`}</span>;
  return String(cell);
}

/** SQLite viewer: tables, schema and the first rows, read in the sandbox from a read-only copy. */
export function SqliteViewer({ projectId, artifactId }: { projectId: string; artifactId: string }) {
  const state = useAnalysis<SqliteData>(projectId, artifactId, 'sqlite-viewer');
  return (
    <AnalysisGate state={state} title="SQLite viewer" description="Reads the tables, schema and first rows from a private read-only copy, in the analysis sandbox.">
      {(data) => <SqliteResult data={data} />}
    </AnalysisGate>
  );
}

function SqliteResult({ data }: { data: SqliteData }) {
  const [table, setTable] = useState<string>(data.tables[0]?.name ?? '');
  const current = data.tables.find((t) => t.name === table);
  const others = data.objects.filter((o) => o.type !== 'table');
  return (
    <div className="fp-stack">
      {data.integrity && data.integrity[0] !== 'ok' && <MessageStrip tone="warning">Integrity check: {data.integrity.join('; ')}</MessageStrip>}
      <Card title="Tables" subtitle={`${data.tables.length} tables${others.length ? `, ${others.length} views, indexes and triggers (listed, never run)` : ''}`}>
        {data.tables.length === 0 ? (
          <p>No tables.</p>
        ) : (
          <div className="fp-stack">
            <Select
              label="Table"
              size="sm"
              value={table}
              onChange={(v) => v && setTable(v)}
              options={data.tables.map((t) => ({ value: t.name, label: `${t.name} (${(t.row_count ?? 0).toLocaleString()} rows)` }))}
            />
            {current?.error && <MessageStrip tone="error">{current.error}</MessageStrip>}
            {current?.columns && (
              <>
                <Table
                  caption={`Rows of ${current.name}`}
                  responsive="scroll"
                  maxHeight={480}
                  data={(current.rows ?? []).map((row, i) => ({ row, i }))}
                  getRowId={(r) => String(r.i)}
                  columns={current.columns.map((c, ci) => ({
                    id: `${ci}`,
                    header: (
                      <span>
                        {c.name} {c.primary_key && <Badge>PK</Badge>}
                      </span>
                    ),
                    wrap: true,
                    cell: (r: { row: SqliteCell[] }) => cellText(r.row[ci]),
                  }))}
                />
                {current.rows_truncated && (
                  <p className="fp-hint">
                    Showing the first {data.max_rows} of {(current.row_count ?? 0).toLocaleString()} rows.
                  </p>
                )}
                <pre className="fp-preview fp-mono">{current.sql}</pre>
              </>
            )}
          </div>
        )}
      </Card>
      {others.length > 0 && (
        <Card title="Other schema objects">
          <ul className="fp-relations">
            {others.map((o) => (
              <li key={`${o.type}-${o.name}`}>
                <Badge>{o.type}</Badge> <span className="fp-mono">{o.name}</span>
                {o.sql && <pre className="fp-preview fp-mono">{o.sql}</pre>}
              </li>
            ))}
          </ul>
        </Card>
      )}
      <p className="fp-hint">Read with SQLite {data.sqlite_library}.</p>
    </div>
  );
}
