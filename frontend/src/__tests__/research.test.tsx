import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { ThemeProvider } from '@enterprise-ui/react';
import type { ReactNode } from 'react';
import { RunDetail, WorkerStatus, parseEnv, runOutcome } from '../research/Research';
import { researchApi, type ResearchRun, type ResearchStatus } from '../lib/api';
import { tabFor } from '../lib/navigation';

const fetchMock = vi.fn();

function json(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));
}

function wrap(children: ReactNode) {
  return render(<ThemeProvider theme="dark">{children}</ThemeProvider>);
}

function run(extra: Partial<ResearchRun> = {}): ResearchRun {
  return {
    id: 'run_1', project_id: 'p', artifact_id: 'a', artifact_path: '/bin/research', rootfs_artifact_id: 'fs', job_id: 'job_1', kind: 'emulate',
    status: 'complete', title: '/bin/research', config: {}, error: null, created_at: 0, started_at: 0, ended_at: 1, worker: {},
    summary: { exit_code: 0, syscalls: 12, listening: [8080], gdb_stops: 2, target: 'aarch64' }, ...extra,
  }; // prettier-ignore
}

const status = (extra: Partial<ResearchStatus> = {}): ResearchStatus => ({
  enabled: true, online: true, isolated: true, tools: { 'qemu-user': { installed: true, version: '8.2.2', targets: ['aarch64'] } },
  isolation: { isolated: true, failing: [], checks: [{ name: 'network', ok: true, detail: 'loopback only', required: true }, { name: 'seccomp', ok: false, detail: 'mode 0', required: false }] },
  ready: { emulate: true, gdb: false }, reasons: [], ...extra,
}); // prettier-ignore

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('research helpers', () => {
  it('describes how a run ended', () => {
    expect(runOutcome(run())).toBe('exit code 0 · 12 system calls · listens on 8080 · 2 GDB stops');
    expect(runOutcome(run({ summary: { timed_out: true, syscalls: 1 } }))).toBe('stopped at the time limit · 1 system call');
    expect(runOutcome(run({ status: 'refused', error: 'not isolated' }))).toBe('not isolated');
    expect(runOutcome(run({ status: 'queued' }))).toBe('Waiting for the research worker');
  });

  it('parses KEY=VALUE environment lines', () => {
    expect(parseEnv('A=1\n\nB=x=y\n')).toEqual({ A: '1', B: 'x=y' });
    expect(() => parseEnv('nope')).toThrow('not KEY=VALUE');
  });

  it('opens research locations in the Dynamic tab', () => {
    expect(tabFor({ view: 'research', run: 'run_1' }, (t) => t === 'research')).toBe('research');
    expect(tabFor({ view: 'research' }, (t) => t === 'details')).toBe('details');
  });

  it('builds syscall filter URLs', async () => {
    fetchMock.mockReturnValueOnce(json({ total: 0, recorded: 0, all: 0, truncated: false, offset: 0, items: [] }));
    await researchApi.syscalls('p', 'run_1', { name: ['bind'], failed: true, limit: 5 });
    expect(fetchMock.mock.calls[0][0]).toBe('/api/projects/p/research/runs/run_1/syscalls?name=bind&failed=true&limit=5');
  });
});

describe('WorkerStatus', () => {
  it('shows isolation checks and tools', () => {
    wrap(<WorkerStatus status={status()} />);
    expect(screen.getByText('Isolated')).toBeTruthy();
    expect(screen.getByText('No network')).toBeTruthy();
    expect(screen.getByText('(informational)')).toBeTruthy();
    expect(screen.getByText('qemu-user')).toBeTruthy();
  });

  it('explains why the worker is not usable', () => {
    wrap(<WorkerStatus status={status({ online: false, isolated: false, isolation: null, reasons: ['The research worker is not running.'] })} />);
    expect(screen.getByText('Not running')).toBeTruthy();
    expect(screen.getByText('The research worker is not running.')).toBeTruthy();
  });
});

describe('RunDetail', () => {
  it('shows output, behaviour, GDB stops and system calls', async () => {
    const result = {
      status: 'complete', target: 'aarch64', qemu: '8.2.2', seconds: 0.2, stdout: 'research fixture v1\n', stdout_bytes: 20, stderr: '', stderr_bytes: 0,
      rootfs: { files: 3, links: 1, bytes: 2048 }, confinement: { seccomp: 'execve blocked', filesystem: 'landlock v7', network: 'none' },
      trace: {
        total: 3, truncated: false, counts: { bind: 1, execve: 1 }, errors: { execve: 1 }, files: [], missing_files: [], devices: [],
        execs: [{ seq: 2, path: '/bin/sh', argv: ['/bin/sh', '-c', 'telnetd'], ok: false, error: 'Permission denied' }],
        network: [], listening: [{ port: 8080, address: '0.0.0.0', seq: 1 }], signals: [],
      },
      gdb: { stops: [{ pc: 0x210248, address: 0x210248, function: 'unlock', registers: { pc: 0x210248 }, backtrace: ['#0 unlock'], stack: { words: [] } }],
             breakpoints: [{ spec: 'unlock', ok: true }], exited: true, errors: [], bias: 0 },
    }; // prettier-ignore
    fetchMock.mockImplementation((url: string) =>
      url.includes('/syscalls')
        ? json({ total: 1, recorded: 3, all: 3, truncated: false, offset: 0, items: [{ seq: 1, pid: 7, kind: 'syscall', name: 'bind', args: '3,{sin_port=htons(8080)}', ret: 0 }] })
        : json({ run: run(), result }),
    );
    wrap(<RunDetail projectId="p" runId="run_1" />);
    await waitFor(() => expect(screen.getByText('research fixture v1')).toBeTruthy());
    expect(screen.getByText('0.0.0.0:8080')).toBeTruthy();
    expect(screen.getByText('/bin/sh -c telnetd')).toBeTruthy();
    expect(screen.getByText('landlock v7')).toBeTruthy();
    expect(screen.getAllByText(/0x210248/).length).toBeGreaterThan(0);
    await waitFor(() => expect(screen.getByText('3,{sin_port=htons(8080)}')).toBeTruthy());
  });
});
