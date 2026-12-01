import { useMemo, useState, type MouseEvent } from 'react';
import { Badge, Card, Select, Table, type TableColumn } from '@enterprise-ui/react';
import type { EntropyData, EntropyRegion } from '../lib/api';
import { ENTROPY_CLASS_LABELS, ENTROPY_CLASS_ORDER, downsampleMax } from '../lib/binary';
import { formatBytes, formatOffset } from '../lib/format';
import { AnalysisGate } from './AnalysisGate';
import { useAnalysis } from './useAnalysis';

const WINDOWS = [256, 1024, 4096, 16384, 65536].map((w) => ({ value: String(w), label: formatBytes(w) }));
const CHART_HEIGHT = 160;
const CHART_WIDTH = 800;

interface Props {
  projectId: string;
  artifactId: string;
  onJump: (offset: number, length?: number) => void;
}

/** Entropy analysis (spec section 18): windowed entropy, classified regions, click to open the hex viewer. */
export function EntropyView({ projectId, artifactId, onJump }: Props) {
  const state = useAnalysis<EntropyData>(projectId, artifactId, 'entropy');
  const current = state.detail?.result.config.window;
  const [windowSize, setWindowSize] = useState<string>(current ? String(current) : '4096');

  return (
    <AnalysisGate
      state={state}
      title="Entropy"
      description="Shannon entropy over fixed windows shows padding, code, text and compressed or encrypted regions."
      runConfig={{ window: Number(windowSize) }}
      controls={<Select label="Window size" size="sm" value={windowSize} onChange={(v) => v && setWindowSize(v)} options={WINDOWS} />}
    >
      {(data) => <EntropyResult data={data} onJump={onJump} />}
    </AnalysisGate>
  );
}

function EntropyResult({ data, onJump }: { data: EntropyData; onJump: Props['onJump'] }) {
  const columns: TableColumn<EntropyRegion>[] = [
    {
      id: 'offset',
      header: 'Offset',
      rowHeader: true,
      cell: (r) => (
        <button type="button" className="fp-link fp-mono" onClick={() => onJump(r.offset, Math.min(r.size, 4096))}>
          {formatOffset(r.offset)}
        </button>
      ),
    },
    { id: 'size', header: 'Size', cell: (r) => formatBytes(r.size), align: 'end', minWidth: 90 },
    { id: 'class', header: 'Class', cell: (r) => <Badge tone={r.class === 'random' || r.class === 'high' ? 'warning' : 'neutral'}>{ENTROPY_CLASS_LABELS[r.class] ?? r.class}</Badge> },
    { id: 'mean', header: 'Mean', cell: (r) => `${(r.mean * 8).toFixed(2)} bits/byte`, align: 'end' },
    { id: 'max', header: 'Peak', cell: (r) => `${(r.max * 8).toFixed(2)}`, align: 'end' },
  ];
  return (
    <div className="fp-stack">
      <Card
        title="Entropy"
        subtitle={`${data.points.length.toLocaleString()} windows of ${formatBytes(data.window)}${data.window !== data.requested_window ? ` (raised from ${formatBytes(data.requested_window)} to keep the chart readable)` : ''}. Overall ${data.overall.toFixed(3)} bits/byte.`}
      >
        <EntropyChart data={data} onSelect={(offset) => onJump(offset)} />
        <p className="fp-hint">
          Click the chart or a region to open that offset in the hex viewer. Near 8 bits/byte usually means compressed or encrypted data;
          near 0 means padding. {Math.round(data.stats.high_fraction * 100)}% of windows are above 7.75 bits/byte.
        </p>
      </Card>
      <Card title="Regions" subtitle={`${data.regions.length} runs of windows with the same class`}>
        <Table columns={columns} data={data.regions} getRowId={(r) => String(r.offset)} caption="Entropy regions" responsive="stack" maxHeight={420} />
      </Card>
    </div>
  );
}

/** Single-series column chart of entropy by offset. Height is the value; hover shows the window, click jumps. */
export function EntropyChart({ data, onSelect }: { data: EntropyData; onSelect: (offset: number) => void }) {
  const buckets = useMemo(() => downsampleMax(data.points, CHART_WIDTH / 2), [data.points]);
  const [hover, setHover] = useState<number | null>(null);
  const barWidth = CHART_WIDTH / Math.max(buckets.length, 1);
  const offsetOf = (bucket: number) => buckets[bucket].start * data.window;

  const pick = (event: MouseEvent<SVGSVGElement>) => {
    const box = event.currentTarget.getBoundingClientRect();
    const x = ((event.clientX - box.left) / box.width) * CHART_WIDTH;
    return Math.max(0, Math.min(buckets.length - 1, Math.floor(x / barWidth)));
  };

  const hovered = hover != null ? buckets[hover] : null;
  return (
    <div className="fp-chart">
      <svg
        viewBox={`0 0 ${CHART_WIDTH} ${CHART_HEIGHT + 18}`}
        preserveAspectRatio="none"
        className="fp-chart-svg"
        role="img"
        aria-label={`Entropy by offset, ${data.points.length} windows`}
        onMouseMove={(e) => setHover(pick(e))}
        onMouseLeave={() => setHover(null)}
        onClick={(e) => onSelect(offsetOf(pick(e)))}
      >
        {[0.25, 0.5, 0.75, 1].map((y) => (
          <line key={y} x1={0} x2={CHART_WIDTH} y1={CHART_HEIGHT * (1 - y)} y2={CHART_HEIGHT * (1 - y)} className="fp-chart-grid" />
        ))}
        {buckets.map((b, i) => (
          <rect
            key={i}
            x={i * barWidth + 0.5}
            width={Math.max(barWidth - 1, 0.5)}
            y={CHART_HEIGHT * (1 - b.value)}
            height={Math.max(CHART_HEIGHT * b.value, 0.5)}
            className={hover === i ? 'fp-chart-bar fp-chart-bar-hover' : 'fp-chart-bar'}
          />
        ))}
        <line x1={0} x2={CHART_WIDTH} y1={CHART_HEIGHT} y2={CHART_HEIGHT} className="fp-chart-axis" />
        <RegionStrip data={data} y={CHART_HEIGHT + 4} height={10} />
      </svg>
      <div className="fp-chart-axis-labels fp-mono" aria-hidden="true">
        <span>0x0</span>
        <span>{formatOffset(Math.floor(data.size / 2))}</span>
        <span>{formatOffset(data.size)}</span>
      </div>
      <div className="fp-chart-tooltip" aria-live="polite">
        {hovered
          ? `${formatOffset(hovered.start * data.window)}–${formatOffset(Math.min(data.size, hovered.end * data.window))}: ${(hovered.value * 8).toFixed(2)} bits/byte (peak in this span)`
          : 'Hover the chart to read a window; click to open it in the hex viewer.'}
      </div>
    </div>
  );
}

/** Region classes as a strip under the chart: one hue, darker for higher entropy. */
function RegionStrip({ data, y, height }: { data: EntropyData; y: number; height: number }) {
  return (
    <g>
      {data.regions.map((r) => (
        <rect
          key={r.offset}
          x={(r.offset / Math.max(data.size, 1)) * CHART_WIDTH}
          width={Math.max((r.size / Math.max(data.size, 1)) * CHART_WIDTH, 0.5)}
          y={y}
          height={height}
          className={`fp-entropy-class fp-entropy-${Math.max(0, ENTROPY_CLASS_ORDER.indexOf(r.class))}`}
        >
          <title>{`${ENTROPY_CLASS_LABELS[r.class] ?? r.class}: ${formatOffset(r.offset)}, ${formatBytes(r.size)}`}</title>
        </rect>
      ))}
    </g>
  );
}

/** A thin entropy overview for the hex viewer, with the visible rows marked. Click to jump. */
export function EntropyStrip({ data, viewport, onSelect }: { data: EntropyData; viewport: { start: number; end: number }; onSelect: (offset: number) => void }) {
  const buckets = useMemo(() => downsampleMax(data.points, 400), [data.points]);
  const width = 400;
  const barWidth = width / Math.max(buckets.length, 1);
  const total = Math.max(data.size, 1);
  return (
    <svg
      viewBox={`0 0 ${width} 24`}
      preserveAspectRatio="none"
      className="fp-entropy-strip"
      role="img"
      aria-label="Entropy overview. Click to jump to an offset."
      onClick={(e) => {
        const box = e.currentTarget.getBoundingClientRect();
        onSelect(Math.floor(((e.clientX - box.left) / box.width) * total));
      }}
    >
      {buckets.map((b, i) => (
        <rect key={i} x={i * barWidth} width={barWidth + 0.2} y={24 * (1 - b.value)} height={24 * b.value} className="fp-chart-bar" />
      ))}
      <rect
        x={(viewport.start / total) * width}
        width={Math.max(((viewport.end - viewport.start) / total) * width, 1.5)}
        y={0}
        height={24}
        className="fp-entropy-viewport"
      />
    </svg>
  );
}
