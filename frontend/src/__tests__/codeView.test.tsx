import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { ThemeProvider } from '@enterprise-ui/react';
import { CodeView } from '../analysis/CodeView';
import { AnalysisProvider } from '../analysis/useAnalysis';
import { parseAddress, sameAddress, type CodeFunction, type Instruction, type Listing } from '../lib/api';

const fetchMock = vi.fn();

function json(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));
}

function fn(name: string, address: string, extra: Partial<CodeFunction> = {}): CodeFunction {
  return {
    address, name, end: address, size: 16, kind: 'function', thunk_for: null, thumb: false, blocks: 2, instructions: 4, calls: 1, callers: 0,
    decompiled: false, signature: null, source: 'call', error: null, ...extra,
  }; // prettier-ignore
}

function insn(address: string, mnemonic: string, operands: string, extra: Partial<Instruction> = {}): Instruction {
  return { address, offset: parseInt(address, 16), size: 4, bytes: '00000000', mnemonic, operands, kind: null, target: null, target_label: null, label: null, block_start: false, xrefs: 0, refs: [], ...extra };
}

const MAIN = fn('main', '0x1000', { callers: 0 });
const SYSTEM = fn('system@plt', '0x2000', { kind: 'thunk', thunk_for: 'system', callers: 1 });

const result = (analyzer: string) => ({
  id: `res_${analyzer}`, artifact_id: 'art_1', job_id: null, analyzer, analyzer_version: '1.0.0', tool: analyzer, tool_version: 'capstone 5.0.9', config: {},
  input_sha256: 'a'.repeat(64), cache_key: 'b'.repeat(64), status: 'complete', error: null, exit_code: 0, output_hash: null, cached: false, started_at: 0, ended_at: 1,
  summary: {}, stale: false,
}); // prettier-ignore

function listingFor(address: string): Listing {
  if (sameAddress(address, SYSTEM.address)) {
    return { source: 'disassembly', arch: 'arm-le', thumb: false, address, function: SYSTEM, previous: MAIN, next: null, truncated: false,
      instructions: [insn('0x2000', 'ldr', 'pc, [ip, #0xa8c]!', { label: 'system@plt', kind: 'ijump', xrefs: 1 })] }; // prettier-ignore
  }
  return {
    source: 'disassembly', arch: 'arm-le', thumb: true, address, function: MAIN, previous: null, next: SYSTEM, truncated: false,
    instructions: [
      insn('0x1000', 'push', '{r4, lr}', { label: 'main', block_start: true }),
      insn('0x1004', 'ldr', 'r0, [r4]', { refs: [{ target: '0x3000', kind: 'data', label: null, string: 'telnetd -l /bin/sh' }] }),
      insn('0x1008', 'blx', '#0x2000', { kind: 'call', target: '0x2000', target_label: 'system@plt' }),
      insn('0x100c', 'pop', '{r4, pc}', { kind: 'ret' }),
    ],
  }; // prettier-ignore
}

function setup({ ghidra = false, ghidraAvailable = false }: { ghidra?: boolean; ghidraAvailable?: boolean } = {}) {
  fetchMock.mockImplementation((url: string) => {
    const u = new URL(url, 'http://x');
    const p = u.pathname;
    if (p.endsWith('/analysis/disassembly')) return json({ result: result('disassembly'), data: { counts: {} } });
    if (p.endsWith('/analysis/ghidra')) return ghidra ? json({ result: result('ghidra'), data: { counts: {} } }) : json({ detail: 'no result' }, 404);
    if (p.endsWith('/code')) {
      return json({
        source: ghidra ? 'ghidra' : 'disassembly',
        sources: [
          { analyzer: 'disassembly', title: 'Disassembly', available: true, problem: null, result: result('disassembly') },
          { analyzer: 'ghidra', title: 'Ghidra', available: ghidraAvailable, problem: ghidraAvailable ? null : 'Ghidra not found. Set FP_GHIDRA_INSTALL_DIR.', result: ghidra ? result('ghidra') : null },
        ],
        arch: 'arm-le', arch_label: 'ARM (little-endian)', entry: '0x1000', regions: [], counts: { functions: 2, xrefs: 3, decompiled: ghidra ? 1 : null }, truncated: [], warnings: [],
      }); // prettier-ignore
    }
    if (p.endsWith('/code/functions')) {
      const q = u.searchParams.get('q');
      const items = [MAIN, SYSTEM].filter((f) => !q || f.name.includes(q));
      return json({ source: 'disassembly', total: 2, matched: items.length, offset: 0, items });
    }
    if (p.endsWith('/code/listing')) return json(listingFor(u.searchParams.get('address') ?? '0x1000'));
    if (p.endsWith('/code/xrefs')) {
      const address = u.searchParams.get('address');
      const to = u.searchParams.get('direction') === 'to' && sameAddress(address, SYSTEM.address);
      return json({ address, label: to ? 'system@plt' : null, direction: u.searchParams.get('direction'), total: to ? 1 : 0,
        items: to ? [{ source: '0x1008', target: '0x2000', kind: 'call', source_function: 'main', source_function_address: '0x1000', target_label: 'system@plt', string: null }] : [] }); // prettier-ignore
    }
    if (p.endsWith('/code/function')) return json({ function: SYSTEM, blocks: [], callers: [], callees: [], strings: [], data: [] });
    if (p.endsWith('/code/decompiled')) {
      return json({ function: MAIN, code: 'int main(void)\n{\n  system("telnetd -l /bin/sh");\n  return 0;\n}\n', error: null, links: [{ name: 'system', address: '0x2000' }], ghidra: '11.4.2' });
    }
    return json({ detail: 'not found' }, 404);
  });
  return render(
    <ThemeProvider theme="dark">
      <AnalysisProvider jobs={[]} version={0}>
        <CodeView projectId="p" artifactId="art_1" onJumpHex={() => undefined} />
      </AnalysisProvider>
    </ThemeProvider>,
  );
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('addresses', () => {
  it('parses hex, bare hex and decimal input and rejects junk', () => {
    expect(parseAddress('0x401000')).toBe('0x401000');
    expect(parseAddress('401abc')).toBe('0x401abc');
    expect(parseAddress('4096')).toBe('0x1000');
    expect(parseAddress('0xffffffffffffffff')).toBe('0xffffffffffffffff');
    expect(parseAddress('0x10000000000000000')).toBeNull();
    expect(parseAddress('main')).toBeNull();
    expect(parseAddress('')).toBeNull();
    expect(sameAddress('0x00ff', '0xff')).toBe(true);
    expect(sameAddress('0xff', null)).toBe(false);
  });
});

describe('CodeView', () => {
  it('opens main, follows a call target and walks back', async () => {
    setup();
    const listing = await screen.findByRole('table', { name: 'Disassembly of main' });
    expect(listing.textContent).toContain('main:');
    expect(listing.textContent).toContain('"telnetd -l /bin/sh"');
    fireEvent.click(within(listing).getByRole('button', { name: 'system@plt' }));
    await screen.findByRole('table', { name: 'Disassembly of system@plt' });
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    await screen.findByRole('table', { name: 'Disassembly of main' });
  });

  it('shows who refers to an address', async () => {
    setup();
    const listing = await screen.findByRole('table', { name: 'Disassembly of main' });
    fireEvent.click(within(listing).getByRole('button', { name: 'system@plt' }));
    await screen.findByRole('table', { name: 'Disassembly of system@plt' });
    fireEvent.click(screen.getAllByRole('button', { name: /1 reference/ })[0]);
    await waitFor(() => expect(screen.getByText('References to system@plt')).toBeTruthy());
    expect(screen.getAllByRole('button', { name: 'main' }).length).toBeGreaterThan(0);
  });

  it('explains that decompiled code needs Ghidra when it is missing', async () => {
    setup();
    await screen.findByRole('table', { name: 'Disassembly of main' });
    fireEvent.click(screen.getByRole('tab', { name: 'Decompiled' }));
    expect(await screen.findByText('Decompiled code needs Ghidra')).toBeTruthy();
    expect(screen.getByText(/FP_GHIDRA_INSTALL_DIR/)).toBeTruthy();
  });

  it('shows Ghidra decompiled code with linked names', async () => {
    setup({ ghidra: true, ghidraAvailable: true });
    await screen.findByRole('table', { name: 'Disassembly of main' });
    fireEvent.click(screen.getByRole('tab', { name: 'Decompiled' }));
    const link = await screen.findByRole('button', { name: 'system' });
    expect(document.querySelector('.fp-code-c')?.textContent).toContain('return 0;');
    fireEvent.click(link);
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).includes('/code/decompiled?address=0x2000'))).toBe(true));
  });
});
