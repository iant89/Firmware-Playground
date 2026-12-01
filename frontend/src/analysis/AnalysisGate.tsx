import type { ReactNode } from 'react';
import { Badge, Button, EmptyState, MessageStrip } from '@enterprise-ui/react';
import type { AnalysisResult } from '../lib/api';
import { formatTime } from '../lib/format';
import type { AnalysisState } from './useAnalysis';

interface Props<T> {
  state: AnalysisState<T>;
  title: string;
  /** What running the analyzer produces, for the empty state. */
  description: string;
  children: (data: T, result: AnalysisResult) => ReactNode;
  /** Extra controls next to the re-run button, such as a window size. */
  controls?: ReactNode;
  runConfig?: Record<string, unknown>;
}

/** The shared shell of every analysis view: empty state, running state, failures, staleness and provenance. */
export function AnalysisGate<T>({ state, title, description, children, controls, runConfig }: Props<T>) {
  const { detail, missing, loading, error, running, run } = state;

  if (loading && !detail) return <p>Loading {title.toLowerCase()}…</p>;

  const runButton = (label: string, force = false) => (
    <Button variant={detail ? 'secondary' : 'primary'} onClick={() => run(runConfig, force)} loading={running} disabled={running}>
      {running ? 'Running…' : label}
    </Button>
  );

  if (missing || !detail) {
    return (
      <div className="fp-stack">
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        <EmptyState
          title={running ? `${title} is running` : `No ${title.toLowerCase()} yet`}
          description={running ? 'Results appear here when the job finishes. Progress shows under Analysis jobs.' : description}
          headingLevel={3}
          size="sm"
          actions={
            <div className="fp-form-row">
              {controls}
              {runButton(`Run ${title.toLowerCase()}`)}
            </div>
          }
        />
      </div>
    );
  }

  const { result, data } = detail;
  return (
    <div className="fp-stack">
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      {result.status === 'failed' && (
        <MessageStrip tone="error">
          {title} failed on this artifact: {result.error ?? 'unknown error'}. The file may be damaged or deliberately malformed.
        </MessageStrip>
      )}
      {result.stale && (
        <MessageStrip tone="warning">This result came from an older analyzer or tool version. Run it again to refresh it.</MessageStrip>
      )}
      <div className="fp-form-row fp-analysis-bar">
        {controls}
        {runButton('Run again', true)}
        <ResultProvenance result={result} />
      </div>
      {data != null && children(data, result)}
    </div>
  );
}

/** Spec section 50: what produced this result. */
export function ResultProvenance({ result }: { result: AnalysisResult }) {
  return (
    <details className="fp-provenance">
      <summary>
        <Badge tone={result.status === 'complete' ? 'success' : 'error'}>{result.status}</Badge>{' '}
        {result.cached ? 'From cache' : 'Computed'} · {formatTime(result.ended_at)}
      </summary>
      <dl className="fp-facts fp-mono">
        <dt>Analyzer</dt>
        <dd>
          {result.analyzer} {result.analyzer_version}
        </dd>
        <dt>Tools</dt>
        <dd>{result.tool_version}</dd>
        <dt>Configuration</dt>
        <dd>{JSON.stringify(result.config)}</dd>
        <dt>Input SHA-256</dt>
        <dd>{result.input_sha256}</dd>
        <dt>Output SHA-256</dt>
        <dd>{result.output_hash ?? '—'}</dd>
        <dt>Exit code</dt>
        <dd>{result.exit_code ?? '—'}</dd>
        <dt>Duration</dt>
        <dd>{Math.max(0, result.ended_at - result.started_at)} ms</dd>
      </dl>
    </details>
  );
}
