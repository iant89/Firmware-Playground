import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useProjectJobs } from '../lib/useJobs';
import type { Job } from '../lib/api';

class FakeSocket {
  static instances: FakeSocket[] = [];
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  closed = false;
  constructor(readonly url: string) {
    FakeSocket.instances.push(this);
  }
  close() {
    this.closed = true;
  }
  emit(data: unknown) {
    this.onmessage?.({ data: JSON.stringify(data) });
  }
}

function job(overrides: Partial<Job>): Job {
  return {
    id: 'job_1',
    project_id: 'proj_1',
    artifact_id: 'art_1',
    tool: 'hash-firmware',
    status: 'queued',
    progress: 0,
    created_at: 1,
    started_at: null,
    ended_at: null,
    output: null,
    error: null,
    logs: [],
    ...overrides,
  };
}

beforeEach(() => {
  FakeSocket.instances = [];
  vi.stubGlobal('WebSocket', FakeSocket);
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => new Response(JSON.stringify([job({})]), { status: 200 })),
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('useProjectJobs', () => {
  it('connects to the project feed and seeds from the REST list', async () => {
    const { result } = renderHook(() => useProjectJobs('proj_1'));
    await waitFor(() => expect(result.current).toHaveLength(1));
    expect(FakeSocket.instances[0].url).toMatch(/\/ws\/projects\/proj_1$/);
  });

  it('applies pushed updates to the same job rather than duplicating it', async () => {
    const { result } = renderHook(() => useProjectJobs('proj_1'));
    await waitFor(() => expect(result.current).toHaveLength(1));
    const socket = FakeSocket.instances[0];
    act(() => {
      socket.emit({ type: 'job', job: job({ status: 'running', progress: 0.5 }) });
    });
    expect(result.current).toHaveLength(1);
    expect(result.current[0]).toMatchObject({ status: 'running', progress: 0.5 });
  });

  it('ignores messages that are not job updates', async () => {
    const { result } = renderHook(() => useProjectJobs('proj_1'));
    await waitFor(() => expect(result.current).toHaveLength(1));
    act(() => {
      FakeSocket.instances[0].emit({ type: 'ping' });
    });
    expect(result.current[0].status).toBe('queued');
  });

  it('calls onSettled once a job completes or fails', async () => {
    const onSettled = vi.fn();
    const { result } = renderHook(() => useProjectJobs('proj_1', onSettled));
    await waitFor(() => expect(result.current).toHaveLength(1));
    act(() => {
      FakeSocket.instances[0].emit({ type: 'job', job: job({ status: 'running' }) });
    });
    expect(onSettled).not.toHaveBeenCalled();
    act(() => {
      FakeSocket.instances[0].emit({ type: 'job', job: job({ status: 'complete', progress: 1 }) });
    });
    expect(onSettled).toHaveBeenCalledTimes(1);
  });

  it('closes the socket on unmount', async () => {
    const { result, unmount } = renderHook(() => useProjectJobs('proj_1'));
    await waitFor(() => expect(result.current).toHaveLength(1));
    unmount();
    expect(FakeSocket.instances[0].closed).toBe(true);
  });
});
