import { useEffect, useRef, useState } from 'react';
import { api, type Job } from './api';

/**
 * Keeps a project's jobs current. Seeds from the REST list, then applies each
 * update pushed over the WebSocket. Reconnects with a short delay if the socket drops.
 * `onSettled` runs when a job reaches a terminal state, so callers can refresh data.
 */
export function useProjectJobs(projectId: string, onSettled?: (job: Job) => void): Job[] {
  const [jobs, setJobs] = useState<Map<string, Job>>(new Map());
  const settledRef = useRef(onSettled);
  settledRef.current = onSettled;

  useEffect(() => {
    if (!projectId) return undefined;
    let closed = false;
    let socket: WebSocket | undefined;
    let retry: number | undefined;

    api
      .listJobs(projectId)
      .then((list) => {
        if (!closed) setJobs(new Map(list.map((job) => [job.id, job])));
      })
      .catch(() => undefined);

    const connect = () => {
      const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws';
      socket = new WebSocket(`${scheme}://${window.location.host}/ws/projects/${projectId}`);
      socket.onmessage = (event) => {
        const message = safeParse(event.data);
        if (!message || message.type !== 'job') return;
        const job = message.job as Job;
        setJobs((previous) => new Map(previous).set(job.id, job));
        if (job.status === 'complete' || job.status === 'failed') settledRef.current?.(job);
      };
      socket.onclose = () => {
        if (!closed) retry = window.setTimeout(connect, 1500);
      };
    };
    connect();

    return () => {
      closed = true;
      if (retry !== undefined) window.clearTimeout(retry);
      socket?.close();
    };
  }, [projectId]);

  return [...jobs.values()].sort((a, b) => b.created_at - a.created_at);
}

function safeParse(text: unknown): { type: string; job: Job } | null {
  if (typeof text !== 'string') return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}
