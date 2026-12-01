import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { analysisApi, ApiError, type AnalysisDetail, type Job } from '../lib/api';

interface AnalysisContextValue {
  /** Live project jobs, from the workspace's WebSocket feed. */
  jobs: Job[];
  /** Bumped whenever an analysis job settles, so views reload their results. */
  version: number;
}

const AnalysisContext = createContext<AnalysisContextValue>({ jobs: [], version: 0 });

export function AnalysisProvider({ jobs, version, children }: AnalysisContextValue & { children: ReactNode }) {
  return <AnalysisContext.Provider value={{ jobs, version }}>{children}</AnalysisContext.Provider>;
}

export function useAnalysisContext(): AnalysisContextValue {
  return useContext(AnalysisContext);
}

const ACTIVE = new Set(['queued', 'running']);

/** Is an analysis job that will produce `analyzer` for this artifact queued or running? */
export function activeJobFor(jobs: Job[], artifactId: string, analyzer: string): Job | undefined {
  return jobs.find(
    (j) =>
      ACTIVE.has(j.status) &&
      (((j.tool === 'analyze-artifact' || j.tool === 'analyze-ghidra') &&
        j.artifact_id === artifactId &&
        ((j.params?.analyzers as string[] | undefined) ?? []).includes(analyzer)) ||
        (j.tool === 'analyze-yara' && analyzer === 'yara' && (j.artifact_id === artifactId || j.params?.recursive === true)) ||
        (j.tool === 'analyze-firmware' && analyzer !== 'ghidra')),
  );
}

export interface AnalysisState<T> {
  detail: AnalysisDetail<T> | null;
  /** No result exists yet for this analyzer and artifact. */
  missing: boolean;
  loading: boolean;
  error: string | null;
  /** A job that will produce this result is queued or running. */
  running: boolean;
  run: (config?: Record<string, unknown>, force?: boolean) => Promise<void>;
}

/** Loads one analyzer's result for one artifact, reloads when analysis jobs settle, and can start a run. */
export function useAnalysis<T>(projectId: string, artifactId: string, analyzer: string): AnalysisState<T> {
  const { jobs, version } = useAnalysisContext();
  const [detail, setDetail] = useState<AnalysisDetail<T> | null>(null);
  const [missing, setMissing] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastJob, setLastJob] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    setLoading(true);
    analysisApi
      .getAnalysis<T>(projectId, artifactId, analyzer)
      .then((d) => {
        if (!live) return;
        setDetail(d);
        setMissing(false);
        setError(null);
      })
      .catch((e: Error) => {
        if (!live) return;
        if (e instanceof ApiError && e.status === 404) {
          setDetail(null);
          setMissing(true);
        } else {
          setError(e.message);
        }
      })
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [projectId, artifactId, analyzer, version]);

  // Reset when switching artifacts, so a stale result never shows under a new name.
  useEffect(() => {
    setDetail(null);
    setLastJob(null);
  }, [artifactId, analyzer]);

  const failed = lastJob ? jobs.find((j) => j.id === lastJob && j.status === 'failed') : undefined;

  const run = useCallback(
    async (config?: Record<string, unknown>, force = false) => {
      setError(null);
      try {
        const job = await analysisApi.startAnalysis(projectId, artifactId, [analyzer], config ? { [analyzer]: config } : {}, force);
        setLastJob(job.id);
      } catch (e) {
        setError((e as Error).message);
      }
    },
    [projectId, artifactId, analyzer],
  );

  return {
    detail,
    missing,
    loading,
    error: error ?? (failed ? failed.error ?? 'Analysis failed' : null),
    running:
      activeJobFor(jobs, artifactId, analyzer) !== undefined ||
      (lastJob !== null && !jobs.some((j) => j.id === lastJob && !ACTIVE.has(j.status))),
    run,
  };
}
