// Client for the Phase 6 comparison API (backend/app/api/compare.py, app/compare/schemas.py).

import { query, request, type Job, type Severity } from '../lib/api';

const enc = encodeURIComponent;

export interface ComparisonSide {
  project_id: string;
  project: string | null;
  firmware_id: string | null;
  firmware: string | null;
  firmware_sha256: string | null;
}

export interface ComparisonSummary {
  identical?: boolean;
  similarity?: number | null;
  changed_regions?: number | null;
  files_added?: number;
  files_removed?: number;
  files_modified?: number;
  files_moved?: number;
  binaries_compared?: number;
  binaries_modified?: number;
  functions_added?: number;
  functions_removed?: number;
  functions_modified?: number;
  strings_added?: number | null;
  strings_removed?: number | null;
  config_files_changed?: number;
  findings_new?: number;
  findings_resolved?: number;
  new_critical?: number;
  hardening_weakened?: number;
}

export interface Comparison {
  id: string;
  name: string;
  base: ComparisonSide;
  target: ComparisonSide;
  status: 'queued' | 'running' | 'complete' | 'failed' | string;
  job_id: string | null;
  engine_version: string;
  config: Record<string, unknown>;
  inputs_digest: string | null;
  cached: boolean;
  summary: ComparisonSummary;
  error: string | null;
  created_at: number;
  started_at: number | null;
  ended_at: number | null;
  stale: boolean;
}

export interface Page<T> {
  total: number;
  offset: number;
  items: T[];
  counts: Record<string, unknown>;
}

export type FileStatus = 'added' | 'removed' | 'modified' | 'moved' | 'metadata' | 'unchanged';
export const FILE_STATUSES: FileStatus[] = ['added', 'removed', 'modified', 'moved', 'metadata', 'unchanged'];

export interface PairInfo {
  status: string;
  functions_key?: string | null;
  binary_key?: string | null;
  counts?: FunctionCounts | null;
  error?: string | null;
}

export interface FileEntry {
  status: FileStatus;
  path: string;
  container: string;
  kind: string;
  type_a: string | null;
  type_b: string | null;
  size_a: number | null;
  size_b: number | null;
  sha256_a: string | null;
  sha256_b: string | null;
  a_id: string | null;
  b_id: string | null;
  changes: string[];
  container_entry: boolean;
  from_path?: string;
  from_container?: string;
  link_a?: string | null;
  link_b?: string | null;
  mode_a?: number | null;
  mode_b?: number | null;
  pair?: PairInfo | null;
}

export interface Region {
  op: 'equal' | 'insert' | 'delete' | 'replace';
  a_offset: number;
  a_size: number;
  b_offset: number;
  b_size: number;
}

export interface FunctionCounts {
  modified: number;
  added: number;
  removed: number;
  unchanged: number;
  a?: number;
  b?: number;
}

export interface FunctionSide {
  address: number;
  name: string;
  size: number;
  instructions: number;
  blocks: number;
  thumb: boolean;
}

export interface FunctionRow {
  status: 'modified' | 'added' | 'removed' | 'unchanged';
  match: 'name' | 'hash' | 'fuzzy' | 'callgraph' | null;
  similarity: number | null;
  relocated: boolean;
  a: FunctionSide | null;
  b: FunctionSide | null;
  changes?: {
    size: number;
    instructions: number;
    blocks: number;
    calls_added: string[];
    calls_removed: string[];
    strings_added: string[];
    strings_removed: string[];
  };
}

export interface BinaryEntry {
  path: string;
  container: string;
  a_id: string;
  b_id: string;
  status?: string;
  provider?: string | null;
  counts?: FunctionCounts | null;
  arch?: string | null;
  error?: string | null;
  on_demand?: boolean;
}

export interface FunctionsOverview {
  binaries: BinaryEntry[];
  skipped?: number;
  candidates?: number;
}

export interface TextDiff {
  lines: string[];
  truncated: boolean;
  added: number | null;
  removed: number | null;
  note: string | null;
}

export interface BinaryStats {
  equal_bytes: number;
  deleted_bytes: number;
  inserted_bytes: number;
  replaced_a_bytes: number;
  replaced_b_bytes: number;
  changed_regions: number;
  similarity: number;
}

export interface PairResult {
  a_id: string;
  b_id: string;
  status: string;
  job_id: string | null;
  error: string | null;
  provider: string | null;
  binary: {
    size_a: number;
    size_b: number;
    identical: boolean;
    stats: BinaryStats;
    chunking: Record<string, number>;
    regions: Region[];
    regions_total: number;
    truncated: boolean;
    text: TextDiff | null;
  } | null;
  functions: { counts: FunctionCounts; notes: string[]; arch: string | null } | null;
}

export interface HashRow {
  a: unknown;
  b: unknown;
  changed: boolean;
}

export interface LayoutRow {
  status: 'unchanged' | 'moved' | 'resized' | 'added' | 'removed';
  label: string;
  a: { offset: number; size: number | null; description: string } | null;
  b: { offset: number; size: number | null; description: string } | null;
}

export interface Overview {
  summary: ComparisonSummary;
  base: { project_id: string; project: string; firmware_id: string; firmware: string };
  target: { project_id: string; project: string; firmware_id: string; firmware: string };
  engine_version: string;
  config: Record<string, unknown>;
  inputs: { base_firmware_sha256: string; target_firmware_sha256: string; digest: string };
  firmware: {
    hashes: Record<string, HashRow> & { identical: boolean };
    layout: { structures: LayoutRow[]; detected_a: string[]; detected_b: string[]; architecture_a: string | null; architecture_b: string | null };
    binary: { binary_key?: string; error?: string; summary?: BinaryStats & { size_a: number; size_b: number; identical: boolean; truncated: boolean } };
  };
  filesystem: { counts: Record<FileStatus, number>; files: { added: number; removed: number; modified: number }; by_type: Record<string, Record<FileStatus, number>> };
  functions: { skipped?: number; candidates?: number };
  strings: { available: boolean; reason?: string; added_count?: number; removed_count?: number; total_a?: number; total_b?: number; categories?: Record<string, { added: number; removed: number }>; category_labels?: Record<string, string> };
  findings: {
    total_a: number;
    total_b: number;
    new_count: number;
    resolved_count: number;
    persisting: number;
    by_severity_a: Record<Severity, number>;
    by_severity_b: Record<Severity, number>;
    new_by_severity: Record<Severity, number>;
    resolved_by_severity: Record<Severity, number>;
  };
  counts: { config: number; elf: number; web: number };
  notes: string[];
}

export interface StringChange {
  value: string;
  categories: string[];
  offset: number | null;
  encoding: string | null;
}

export interface ConfigChange {
  path: string;
  container: string;
  format: string | null;
  title: string | null;
  status: 'added' | 'removed' | 'modified';
  added: { key: string; value: string }[];
  removed: { key: string; value: string }[];
  changed: { key: string; a: string; b: string }[];
  counts: { added: number; removed: number; changed: number };
}

export interface ElfProfile {
  architecture: string | null;
  type: string | null;
  interpreter: string | null;
  soname: string | null;
  stripped: boolean | null;
  security: Record<string, boolean | string | null>;
  dependencies: string[];
}

export interface ElfChange {
  path: string;
  container: string;
  status: string;
  a: ElfProfile | null;
  b: ElfProfile | null;
  properties?: { name: string; a: unknown; b: unknown }[];
  security?: { name: string; a: unknown; b: unknown }[];
  weakened?: string[];
  dependencies_added?: string[];
  dependencies_removed?: string[];
  imports_added?: string[];
  imports_removed?: string[];
  exports_added?: string[];
  exports_removed?: string[];
  unchanged_interface?: boolean;
}

export interface WebChange {
  path: string;
  container: string;
  added: { path: string; flag: string | null }[];
  removed: { path: string; flag: string | null }[];
}

export interface FindingChange {
  artifact_id: string;
  source: string;
  severity: Severity;
  category: string;
  title: string;
  value: string;
  location: Record<string, unknown>;
  path: string;
  container: string;
  side: 'a' | 'b';
}

const base = (id: string) => `/comparisons/${enc(id)}`;

export const compareApi = {
  list: (projectId?: string) => request<Comparison[]>(`/comparisons${query({ project_id: projectId })}`),
  create: (baseProjectId: string, targetProjectId: string, name?: string) =>
    request<{ comparison: Comparison; job: Job | null }>('/comparisons', {
      method: 'POST',
      body: JSON.stringify({ base_project_id: baseProjectId, target_project_id: targetProjectId, name: name || undefined }),
    }),
  get: (id: string) => request<Comparison>(base(id)),
  run: (id: string, force = false) => request<{ comparison: Comparison; job: Job | null }>(`${base(id)}/run`, { method: 'POST', body: JSON.stringify({ force }) }),
  remove: async (id: string) => {
    const response = await fetch(`/api${base(id)}`, { method: 'DELETE' });
    if (!response.ok && response.status !== 404) throw new Error(response.statusText);
  },
  overview: (id: string) => request<Overview>(`${base(id)}/overview`),
  files: (id: string, f: { status?: FileStatus[]; q?: string; type?: string; include_directories?: boolean; offset?: number; limit?: number } = {}) =>
    request<Page<FileEntry>>(
      `${base(id)}/files${query({
        status: f.status?.length ? f.status.join(',') : undefined,
        q: f.q || undefined,
        type: f.type || undefined,
        include_directories: f.include_directories === undefined ? undefined : String(f.include_directories),
        offset: f.offset,
        limit: f.limit,
      })}`,
    ),
  regions: (id: string, offset = 0, limit = 2000) => request<Page<Region>>(`${base(id)}/regions${query({ offset, limit })}`),
  functions: (id: string) => request<FunctionsOverview>(`${base(id)}/functions`),
  functionDiff: (id: string, a: string, b: string, f: { status?: string[]; q?: string; offset?: number; limit?: number } = {}) =>
    request<Page<FunctionRow>>(
      `${base(id)}/functions/diff${query({ a, b, status: f.status?.length ? f.status.join(',') : undefined, q: f.q || undefined, offset: f.offset, limit: f.limit })}`,
    ),
  strings: (id: string, change: 'added' | 'removed', f: { q?: string; category?: string; offset?: number; limit?: number } = {}) =>
    request<Page<StringChange>>(`${base(id)}/strings${query({ change, q: f.q || undefined, category: f.category || undefined, offset: f.offset, limit: f.limit })}`),
  analysis: (id: string) => request<{ config: ConfigChange[]; elf: ElfChange[]; web: WebChange[] }>(`${base(id)}/analysis`),
  findings: (id: string, change: 'new' | 'resolved', f: { severity?: Severity[]; offset?: number; limit?: number } = {}) =>
    request<Page<FindingChange>>(
      `${base(id)}/findings${query({ change, severity: f.severity?.length ? f.severity.join(',') : undefined, offset: f.offset, limit: f.limit })}`,
    ),
  comparePair: (id: string, aId: string, bId: string, force = false) =>
    request<PairResult>(`${base(id)}/pairs`, { method: 'POST', body: JSON.stringify({ a_id: aId, b_id: bId, force }) }),
  pair: (id: string, aId: string, bId: string) => request<PairResult>(`${base(id)}/pairs/${enc(aId)}/${enc(bId)}`),
  job: (jobId: string) => request<Job>(`/jobs/${enc(jobId)}`),
};

export const STATUS_LABELS: Record<FileStatus, string> = {
  added: 'Added',
  removed: 'Removed',
  modified: 'Modified',
  moved: 'Moved',
  metadata: 'Metadata',
  unchanged: 'Unchanged',
};

/** The `+ - ~` markers of spec section 23, plus moved and metadata-only changes. */
export const STATUS_MARKS: Record<string, string> = { added: '+', removed: '−', modified: '~', moved: '→', metadata: '•', unchanged: '=' };

export function statusTone(status: string): 'success' | 'error' | 'warning' | 'information' | 'neutral' {
  return status === 'added' ? 'success' : status === 'removed' ? 'error' : status === 'modified' ? 'warning' : status === 'moved' || status === 'metadata' ? 'information' : 'neutral';
}

export function percent(value: number | null | undefined, digits = 1): string {
  return value == null ? '—' : `${(value * 100).toFixed(digits)}%`;
}

export function signed(n: number | null | undefined): string {
  if (n == null) return '—';
  return n > 0 ? `+${n.toLocaleString()}` : n.toLocaleString();
}
