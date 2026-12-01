import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent } from 'react';
import { Badge, Button, Card, Input, MessageStrip, SegmentedButton, Select, TextArea } from '@enterprise-ui/react';
import {
  analysisApi,
  fetchContent,
  type Annotation,
  type AnnotationColor,
  type Boundary,
  type EntropyData,
  type SearchMode,
} from '../lib/api';
import {
  BYTES_PER_ROW,
  PAGE_SIZE,
  addressLabel,
  asciiChar,
  hex2,
  interpret,
  parseOffset,
  rangeAt,
  selectionRange,
} from '../lib/binary';
import { formatBytes, formatOffset } from '../lib/format';
import { EntropyStrip } from './EntropyView';

export interface HexJump {
  offset: number;
  length?: number;
  /** Changes on every request, so jumping to the same offset twice still scrolls. */
  nonce: number;
}

interface Props {
  projectId: string;
  artifactId: string;
  name: string;
  size: number;
  jump?: HexJump | null;
  entropy?: EntropyData | null;
  onOpenArtifact?: (artifactId: string) => void;
}

const ROW_HEIGHT = 22;
const VISIBLE_ROWS = 24;
const MAX_SCROLL_PX = 8_000_000;
const MAX_PAGES = 64;
const NARROW_WIDTH = 720;

const SEARCH_MODES: { value: SearchMode; label: string }[] = [
  { value: 'hex', label: 'Hex bytes' },
  { value: 'text', label: 'Text' },
  { value: 'text-i', label: 'Text, any case' },
  { value: 'utf16', label: 'UTF-16LE text' },
];

/**
 * Hex viewer (spec section 17): addresses, bytes and ASCII, selection, search, jump to offset,
 * bookmarks and annotations, a data inspector with endianness, an entropy strip and artifact
 * boundaries. Read-only: it fetches bytes in 64 KiB pages and never writes to the artifact.
 */
export function HexViewer({ projectId, artifactId, name, size, jump, entropy, onOpenArtifact }: Props) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(1024);
  const perRow = width < NARROW_WIDTH ? 8 : BYTES_PER_ROW;
  const rows = Math.max(1, Math.ceil(size / perRow));
  const maxTop = Math.max(0, rows - VISIBLE_ROWS);
  const spacer = Math.min(rows * ROW_HEIGHT, MAX_SCROLL_PX);

  const [topRow, setTopRow] = useState(0);
  const [cursor, setCursor] = useState(0);
  const [anchor, setAnchor] = useState<number | null>(null);
  const [dragging, setDragging] = useState(false);
  const [littleEndian, setLittleEndian] = useState(true);
  const [pages, setPages] = useState<Map<number, Uint8Array>>(new Map());
  const loadingPages = useRef(new Set<number>());
  const [error, setError] = useState<string | null>(null);
  const [boundaries, setBoundaries] = useState<Boundary[]>([]);
  const [annotations, setAnnotations] = useState<Annotation[]>([]);

  // Reset everything when the artifact changes.
  useEffect(() => {
    setPages(new Map());
    loadingPages.current = new Set();
    setTopRow(0);
    setCursor(0);
    setAnchor(null);
    setError(null);
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
    let live = true;
    Promise.all([analysisApi.boundaries(projectId, artifactId), analysisApi.listAnnotations(projectId, artifactId)])
      .then(([b, a]) => {
        if (!live) return;
        setBoundaries(b);
        setAnnotations(a);
      })
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, artifactId]);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver((entries) => setWidth(entries[0].contentRect.width));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const loadPage = useCallback(
    (page: number) => {
      if (page < 0 || page * PAGE_SIZE >= size || loadingPages.current.has(page)) return;
      loadingPages.current.add(page);
      fetchContent(projectId, artifactId, page * PAGE_SIZE, PAGE_SIZE)
        .then(({ bytes }) =>
          setPages((previous) => {
            const next = new Map(previous);
            next.set(page, bytes);
            while (next.size > MAX_PAGES) {
              const oldest = next.keys().next().value as number;
              next.delete(oldest);
              loadingPages.current.delete(oldest);
            }
            return next;
          }),
        )
        .catch((e: Error) => {
          loadingPages.current.delete(page);
          setError(e.message);
        });
    },
    [projectId, artifactId, size],
  );

  // Make sure the visible rows (and the bytes under the cursor) are loaded.
  useEffect(() => {
    const first = Math.floor((topRow * perRow) / PAGE_SIZE);
    const last = Math.floor(Math.min(size - 1, (topRow + VISIBLE_ROWS) * perRow) / PAGE_SIZE);
    for (let p = first; p <= last; p += 1) if (!pages.has(p)) loadPage(p);
    const cursorPage = Math.floor(cursor / PAGE_SIZE);
    if (!pages.has(cursorPage)) loadPage(cursorPage);
    if (!pages.has(Math.floor((cursor + 7) / PAGE_SIZE))) loadPage(Math.floor((cursor + 7) / PAGE_SIZE));
  }, [topRow, perRow, size, pages, cursor, loadPage]);

  const byteAt = useCallback(
    (offset: number): number | undefined => {
      const page = pages.get(Math.floor(offset / PAGE_SIZE));
      return page?.[offset % PAGE_SIZE];
    },
    [pages],
  );

  const scrollToRow = useCallback(
    (row: number) => {
      const clamped = Math.max(0, Math.min(maxTop, row));
      setTopRow(clamped);
      const el = scrollRef.current;
      if (el) el.scrollTop = maxTop ? (clamped / maxTop) * Math.max(0, spacer - el.clientHeight) : 0;
    },
    [maxTop, spacer],
  );

  const goTo = useCallback(
    (offset: number, length = 1) => {
      const target = Math.max(0, Math.min(size - 1, offset));
      setCursor(target);
      setAnchor(length > 1 ? Math.min(size - 1, target + length - 1) : null);
      scrollToRow(Math.floor(target / perRow) - 4);
    },
    [size, perRow, scrollToRow],
  );

  useEffect(() => {
    if (jump) goTo(jump.offset, jump.length);
  }, [jump, goTo]);

  const onScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    const range = Math.max(1, spacer - el.clientHeight);
    setTopRow(Math.round((el.scrollTop / range) * maxTop));
  };

  const moveCursor = (next: number, extend: boolean) => {
    const target = Math.max(0, Math.min(size - 1, next));
    if (extend && anchor == null) setAnchor(cursor);
    if (!extend) setAnchor(null);
    setCursor(target);
    const row = Math.floor(target / perRow);
    if (row < topRow) scrollToRow(row);
    else if (row >= topRow + VISIBLE_ROWS) scrollToRow(row - VISIBLE_ROWS + 1);
  };

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const steps: Record<string, number> = {
      ArrowLeft: -1,
      ArrowRight: 1,
      ArrowUp: -perRow,
      ArrowDown: perRow,
      PageUp: -perRow * VISIBLE_ROWS,
      PageDown: perRow * VISIBLE_ROWS,
    };
    if (event.key in steps) {
      moveCursor(cursor + steps[event.key], event.shiftKey);
    } else if (event.key === 'Home') {
      moveCursor(event.ctrlKey || event.metaKey ? 0 : cursor - (cursor % perRow), event.shiftKey);
    } else if (event.key === 'End') {
      moveCursor(event.ctrlKey || event.metaKey ? size - 1 : cursor - (cursor % perRow) + perRow - 1, event.shiftKey);
    } else if (event.key === 'Escape') {
      setAnchor(null);
    } else {
      return;
    }
    event.preventDefault();
  };

  const onByteDown = (offset: number, event: MouseEvent) => {
    if (event.shiftKey) {
      if (anchor == null) setAnchor(cursor);
    } else {
      setAnchor(offset);
    }
    setCursor(offset);
    setDragging(true);
  };

  const selection = selectionRange(anchor, cursor);
  const selected = (offset: number) => anchor != null && offset >= selection.start && offset <= selection.end;

  // Boundaries and annotations shade the bytes they cover. Annotations win over boundaries.
  const shade = useMemo(() => {
    const sorted = [...boundaries].sort((a, b) => b.size - a.size);
    return (offset: number): { className: string; title?: string } => {
      const note = rangeAt(
        annotations.map((a) => ({ offset: a.offset, size: a.length, a })),
        offset,
      );
      if (note >= 0) {
        const a = annotations[note];
        return { className: `fp-hex-note fp-tone-${a.color ?? 'information'}`, title: a.label };
      }
      const b = rangeAt(sorted, offset);
      if (b >= 0) return { className: `fp-hex-bound fp-hex-bound-${b % 2}`, title: `${sorted[b].label} (${sorted[b].source})` };
      return { className: '' };
    };
  }, [boundaries, annotations]);

  const inspectorBytes = useMemo(() => {
    const out: number[] = [];
    for (let i = 0; i < 8 && cursor + i < size; i += 1) {
      const b = byteAt(cursor + i);
      if (b === undefined) break;
      out.push(b);
    }
    return new Uint8Array(out);
  }, [cursor, size, byteAt]);

  const here = rangeAt(boundaries, cursor);
  const rowsToShow = [];
  for (let r = topRow; r < Math.min(rows, topRow + VISIBLE_ROWS); r += 1) rowsToShow.push(r);

  if (size === 0) return <MessageStrip tone="information">This artifact is empty.</MessageStrip>;

  return (
    <div className="fp-hex-layout">
      <div className="fp-stack fp-hex-main">
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        <GotoBar size={size} cursor={cursor} onGo={goTo} />
        {entropy && entropy.points.length > 0 && (
          <EntropyStrip data={entropy} viewport={{ start: topRow * perRow, end: (topRow + VISIBLE_ROWS) * perRow }} onSelect={(o) => goTo(o)} />
        )}
        <div
          ref={scrollRef}
          className="fp-hex-scroll"
          style={{ height: ROW_HEIGHT * VISIBLE_ROWS + 2 }}
          onScroll={onScroll}
          onKeyDown={onKeyDown}
          onMouseUp={() => setDragging(false)}
          onMouseLeave={() => setDragging(false)}
          tabIndex={0}
          role="grid"
          aria-label={`Hex view of ${name}`}
          aria-rowcount={rows}
        >
          <div style={{ height: spacer, position: 'relative' }}>
            <div className="fp-hex-rows fp-mono">
              {rowsToShow.map((row) => {
                const start = row * perRow;
                const cells = [];
                const ascii = [];
                for (let i = 0; i < perRow; i += 1) {
                  const offset = start + i;
                  if (offset >= size) {
                    cells.push(<span key={i} className="fp-hex-byte fp-hex-empty" />);
                    ascii.push(<span key={i} className="fp-hex-char fp-hex-empty" />);
                    continue;
                  }
                  const value = byteAt(offset);
                  const s = shade(offset);
                  const cls = [
                    'fp-hex-byte',
                    s.className,
                    selected(offset) ? 'fp-hex-selected' : '',
                    offset === cursor ? 'fp-hex-cursor' : '',
                    value === 0 ? 'fp-hex-zero' : '',
                    i === perRow / 2 ? 'fp-hex-gap' : '',
                  ].join(' ');
                  cells.push(
                    <span
                      key={i}
                      className={cls}
                      title={s.title}
                      role="gridcell"
                      aria-selected={offset === cursor || selected(offset)}
                      onMouseDown={(e) => onByteDown(offset, e)}
                      onMouseEnter={() => dragging && setCursor(offset)}
                    >
                      {value === undefined ? '··' : hex2(value)}
                    </span>,
                  );
                  ascii.push(
                    <span
                      key={i}
                      className={`fp-hex-char ${s.className} ${selected(offset) ? 'fp-hex-selected' : ''} ${offset === cursor ? 'fp-hex-cursor' : ''}`}
                      onMouseDown={(e) => onByteDown(offset, e)}
                      onMouseEnter={() => dragging && setCursor(offset)}
                    >
                      {value === undefined ? ' ' : asciiChar(value)}
                    </span>,
                  );
                }
                return (
                  <div key={row} className="fp-hex-row" role="row" style={{ height: ROW_HEIGHT }}>
                    <span className="fp-hex-addr">{addressLabel(start, size)}</span>
                    <span className="fp-hex-bytes">{cells}</span>
                    <span className="fp-hex-ascii">{ascii}</span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
        <p className="fp-hint" aria-live="polite">
          Cursor {formatOffset(cursor)} ({cursor.toLocaleString()})
          {anchor != null && ` · selected ${formatOffset(selection.start)}–${formatOffset(selection.end)}, ${(selection.end - selection.start + 1).toLocaleString()} bytes`}
          {here >= 0 && ` · in ${boundaries[here].label}`} · {formatBytes(size)} total. Arrow keys move, Shift extends the selection.
        </p>
        <SearchPanel projectId={projectId} artifactId={artifactId} cursor={cursor} onFound={goTo} />
      </div>

      <div className="fp-stack fp-hex-side">
        <Card title="Data inspector" subtitle={`At ${formatOffset(cursor)}`}>
          <SegmentedButton
            aria-label="Byte order"
            size="sm"
            selectionMode="single"
            value={[littleEndian ? 'le' : 'be']}
            onChange={(v) => setLittleEndian(v[0] !== 'be')}
            items={[
              { value: 'le', label: 'Little endian' },
              { value: 'be', label: 'Big endian' },
            ]}
          />
          <dl className="fp-facts fp-inspector">
            {interpret(inspectorBytes, littleEndian).map((row) => (
              <div key={row.label} className="fp-inspector-row">
                <dt>{row.label}</dt>
                <dd className="fp-mono">{row.value}</dd>
              </div>
            ))}
          </dl>
        </Card>
        <BookmarkPanel
          projectId={projectId}
          artifactId={artifactId}
          selection={anchor == null ? { start: cursor, end: cursor } : selection}
          annotations={annotations}
          onChange={setAnnotations}
          onGo={goTo}
        />
        <Card title="Boundaries" subtitle={`${boundaries.length} regions, sections and child artifacts`}>
          {boundaries.length === 0 ? (
            <p className="fp-hint">No known boundaries in this artifact.</p>
          ) : (
            <ul className="fp-boundary-list">
              {boundaries.slice(0, 300).map((b, i) => (
                <li key={`${b.source}-${b.offset}-${i}`}>
                  <button type="button" className="fp-link fp-mono" onClick={() => goTo(b.offset, Math.min(b.size, 4096))}>
                    {formatOffset(b.offset)}
                  </button>{' '}
                  {b.label} <Badge>{b.source === 'elf' ? 'section' : b.source === 'artifact' ? 'artifact' : b.kind}</Badge>
                  {b.artifact_id && onOpenArtifact && (
                    <>
                      {' '}
                      <button type="button" className="fp-link" onClick={() => onOpenArtifact(b.artifact_id!)}>
                        open
                      </button>
                    </>
                  )}
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}

function GotoBar({ size, cursor, onGo }: { size: number; cursor: number; onGo: (offset: number) => void }) {
  const [text, setText] = useState('');
  const [invalid, setInvalid] = useState<string | null>(null);
  const submit = () => {
    const value = parseOffset(text, cursor);
    if (value == null || value < 0 || value >= size) {
      setInvalid(`Enter an offset from 0 to ${formatOffset(size - 1)}. Use 0x for hex, +/- for relative.`);
      return;
    }
    setInvalid(null);
    onGo(value);
  };
  return (
    <form
      className="fp-form-row"
      onSubmit={(e) => {
        e.preventDefault();
        submit();
      }}
    >
      <Input
        label="Jump to offset"
        size="sm"
        className="fp-mono"
        value={text}
        placeholder="0x1A00, 6656 or +0x40"
        onChange={(e) => setText(e.target.value)}
        status={invalid ? 'error' : undefined}
        statusMessage={invalid ?? undefined}
      />
      <Button type="submit" size="sm" variant="secondary">
        Go
      </Button>
    </form>
  );
}

function SearchPanel({ projectId, artifactId, cursor, onFound }: { projectId: string; artifactId: string; cursor: number; onFound: (offset: number, length: number) => void }) {
  const [mode, setMode] = useState<SearchMode>('hex');
  const [pattern, setPattern] = useState('');
  const [matches, setMatches] = useState<number[] | null>(null);
  const [patternLength, setPatternLength] = useState(1);
  const [index, setIndex] = useState(0);
  const [more, setMore] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setMatches(null);
    setError(null);
  }, [artifactId]);

  const run = async (start = 0, append = false) => {
    if (!pattern) return;
    setBusy(true);
    setError(null);
    try {
      const result = await analysisApi.search(projectId, artifactId, pattern, mode, start, 500);
      const length = Math.max(1, result.pattern_hex.split(' ').length);
      setPatternLength(length);
      const all = append && matches ? [...matches, ...result.matches] : result.matches;
      setMatches(all);
      setMore(result.truncated ? result.next_start : null);
      if (!append) {
        const after = all.findIndex((m) => m >= cursor);
        const i = after >= 0 ? after : 0;
        setIndex(i);
        if (all.length) onFound(all[i], length);
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const step = (delta: number) => {
    if (!matches?.length) return;
    const i = (index + delta + matches.length) % matches.length;
    setIndex(i);
    onFound(matches[i], patternLength);
  };

  return (
    <Card title="Search" subtitle="Finds byte patterns or text anywhere in this artifact">
      <form
        className="fp-form-row"
        onSubmit={(e) => {
          e.preventDefault();
          void run();
        }}
      >
        <Select<SearchMode> label="Search for" size="sm" value={mode} onChange={(v) => v && setMode(v)} options={SEARCH_MODES} />
        <Input
          label="Pattern"
          size="sm"
          className="fp-mono"
          value={pattern}
          placeholder={mode === 'hex' ? '27 05 19 56' : 'password'}
          onChange={(e) => setPattern(e.target.value)}
        />
        <Button type="submit" size="sm" loading={busy} disabled={!pattern}>
          Find
        </Button>
      </form>
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      {matches && (
        <div className="fp-form-row">
          <span>
            {matches.length === 0
              ? 'No matches.'
              : `Match ${index + 1} of ${matches.length.toLocaleString()}${more != null ? '+' : ''} at ${formatOffset(matches[index])}`}
          </span>
          <Button size="sm" variant="secondary" onClick={() => step(-1)} disabled={!matches.length}>
            Previous
          </Button>
          <Button size="sm" variant="secondary" onClick={() => step(1)} disabled={!matches.length}>
            Next
          </Button>
          {more != null && (
            <Button size="sm" variant="tertiary" onClick={() => run(more, true)} loading={busy}>
              Load more
            </Button>
          )}
        </div>
      )}
    </Card>
  );
}

const COLORS: { value: AnnotationColor; label: string }[] = [
  { value: 'information', label: 'Blue' },
  { value: 'success', label: 'Green' },
  { value: 'warning', label: 'Amber' },
  { value: 'error', label: 'Red' },
  { value: 'neutral', label: 'Grey' },
];

function BookmarkPanel({
  projectId,
  artifactId,
  selection,
  annotations,
  onChange,
  onGo,
}: {
  projectId: string;
  artifactId: string;
  selection: { start: number; end: number };
  annotations: Annotation[];
  onChange: (list: Annotation[]) => void;
  onGo: (offset: number, length: number) => void;
}) {
  const [label, setLabel] = useState('');
  const [note, setNote] = useState('');
  const [color, setColor] = useState<AnnotationColor>('information');
  const [error, setError] = useState<string | null>(null);
  const length = selection.end - selection.start + 1;

  const add = async (kind: 'bookmark' | 'annotation') => {
    setError(null);
    try {
      const created = await analysisApi.createAnnotation(projectId, artifactId, {
        kind,
        offset: selection.start,
        length: kind === 'bookmark' ? 1 : length,
        label: label.trim() || (kind === 'bookmark' ? `Bookmark at ${formatOffset(selection.start)}` : `${length} bytes at ${formatOffset(selection.start)}`),
        note: kind === 'annotation' ? note : '',
        color,
      });
      onChange([...annotations, created].sort((a, b) => a.offset - b.offset));
      setLabel('');
      setNote('');
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const remove = async (id: string) => {
    try {
      await analysisApi.deleteAnnotation(projectId, id);
      onChange(annotations.filter((a) => a.id !== id));
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <Card title="Bookmarks and annotations" subtitle={`Selection: ${length.toLocaleString()} byte${length === 1 ? '' : 's'} at ${formatOffset(selection.start)}`}>
      <div className="fp-stack">
        <Input label="Label" size="sm" value={label} maxLength={200} onChange={(e) => setLabel(e.target.value)} />
        <TextArea label="Note (annotations)" value={note} rows={2} maxLength={10000} onChange={(e) => setNote(e.target.value)} />
        <Select<AnnotationColor> label="Colour" size="sm" value={color} onChange={(v) => v && setColor(v)} options={COLORS} />
        <div className="fp-form-row">
          <Button size="sm" variant="secondary" onClick={() => add('bookmark')}>
            Add bookmark
          </Button>
          <Button size="sm" onClick={() => add('annotation')}>
            Annotate selection
          </Button>
        </div>
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        {annotations.length === 0 ? (
          <p className="fp-hint">No bookmarks yet. They are notes only; the artifact itself is never changed.</p>
        ) : (
          <ul className="fp-boundary-list">
            {annotations.map((a) => (
              <li key={a.id}>
                <Badge tone={a.color ?? 'information'}>{a.kind}</Badge>{' '}
                <button type="button" className="fp-link fp-mono" onClick={() => onGo(a.offset, a.length)}>
                  {formatOffset(a.offset)}
                </button>{' '}
                {a.label}
                {a.length > 1 && <span className="fp-hint"> ({a.length.toLocaleString()} bytes)</span>}
                {a.note && <div className="fp-hint">{a.note}</div>}{' '}
                <button type="button" className="fp-link" onClick={() => remove(a.id)} aria-label={`Delete ${a.label}`}>
                  delete
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}
