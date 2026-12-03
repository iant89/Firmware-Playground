// Typed client for the Firmware Playground API. Mirrors backend/app/schemas.py.

export interface Hashes {
  md5: string;
  sha1: string;
  sha256: string;
}

export interface Project {
  id: string;
  name: string;
  description: string;
  created_at: number;
  firmware_artifact_id: string | null;
}

/** Role in the artifact tree. */
export type ArtifactKind =
  | 'firmware'
  | 'carved'
  | 'stream'
  | 'payload'
  | 'file'
  | 'directory'
  | 'symlink'
  | 'hardlink'
  | 'device'
  | 'fifo'
  | 'socket'
  | 'other';

export interface LayoutRegion {
  offset: number;
  size: number;
  kind: 'structure' | 'padding' | 'unknown';
  signature?: string;
  label?: string;
  category?: string;
  description?: string;
  size_known?: boolean;
}

export interface DiscoverySummary {
  artifacts: number;
  extractions: number;
  bytes_stored: number;
  by_type: Record<string, number>;
  status: string;
  max_depth: number;
  binwalk: string | null;
}

/** Free-form facts recorded during discovery. Known keys are typed; anything else may appear. */
export interface ArtifactDetails {
  layout?: { size: number; regions: LayoutRegion[]; detected: string[]; architecture: string | null };
  detected?: string[];
  summary?: DiscoverySummary;
  warnings?: string[];
  link_target?: string;
  link_resolved_id?: string;
  mode?: number;
  uid?: number;
  gid?: number;
  mtime?: number;
  device?: string;
  path_sanitized?: boolean;
  original_path?: string;
  truncated?: boolean;
  depth_limited?: boolean;
  duplicate_of?: string;
  recursion_stopped?: string;
  extraction?: string;
  size_estimated?: boolean;
  not_extracted?: string;
  [key: string]: unknown;
}

export interface Artifact {
  id: string;
  project_id: string;
  parent_id: string | null;
  kind: ArtifactKind | string;
  file_type: string | null;
  name: string;
  path: string;
  offset: number | null;
  source_size: number | null;
  size: number | null;
  depth: number;
  has_content: boolean;
  extraction_id: string | null;
  mime: string | null;
  entropy: number | null;
  hashes: Hashes | null;
  architecture: string | null;
  detection: string | null;
  details: ArtifactDetails;
  created_at: number;
  analysis_status: string;
  child_count?: number | null;
}

export interface ArtifactRef {
  id: string;
  name: string;
  kind: string;
  path: string;
}

export interface Extraction {
  id: string;
  project_id: string;
  job_id: string | null;
  parent_artifact_id: string;
  format: string;
  tool: string;
  tool_version: string | null;
  status: 'complete' | 'partial' | 'failed' | 'unsupported' | string;
  error: string | null;
  source_offset: number | null;
  source_size: number | null;
  depth: number;
  generated_count: number;
  started_at: number;
  ended_at: number | null;
  details: Record<string, unknown>;
}

export interface Relationship {
  id: number;
  kind: string;
  source: ArtifactRef;
  target: ArtifactRef;
  details: Record<string, unknown>;
}

export interface ArtifactDetail {
  artifact: Artifact;
  ancestors: ArtifactRef[];
  extraction: Extraction | null;
  relationships: Relationship[];
  relationships_truncated: boolean;
}

export interface SignatureHit {
  id: number;
  artifact_id: string;
  offset: number;
  size: number | null;
  signature: string;
  label: string;
  category: string;
  description: string;
  confidence: string;
  provider: string;
  details: Record<string, unknown>;
}

export interface Tool {
  id: string;
  name: string;
  kind: string;
  installed: boolean;
  version: string | null;
  required: boolean;
  capabilities: string[];
  note: string | null;
}

export type JobStatus = 'queued' | 'running' | 'complete' | 'failed';

export interface Job {
  id: string;
  project_id: string;
  artifact_id: string;
  tool: string;
  status: JobStatus;
  progress: number;
  created_at: number;
  started_at: number | null;
  ended_at: number | null;
  output: string | null;
  error: string | null;
  logs: string[];
  params?: Record<string, unknown>;
}

export interface UploadResponse {
  artifact: Artifact;
  job: Job;
}

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = 'ApiError';
  }
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`/api${path}`, {
    ...init,
    headers: { 'content-type': 'application/json', ...init?.headers },
  });
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as unknown;
    throw new ApiError(errorMessage(body) ?? response.statusText, response.status);
  }
  return (await response.json()) as T;
}

/** FastAPI sends `{detail: string}` or `{detail: [{msg}]}`; older handlers sent `{error}`. */
export function errorMessage(body: unknown): string | null {
  if (!body || typeof body !== 'object') return null;
  const { detail, error } = body as { detail?: unknown; error?: unknown };
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail) && detail.length > 0) {
    const first = detail[0] as { msg?: unknown };
    if (typeof first?.msg === 'string') return first.msg;
  }
  return typeof error === 'string' ? error : null;
}

export function query(params: Record<string, string | number | readonly (string | number)[] | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (Array.isArray(value)) for (const item of value) search.append(key, String(item));
    else if (value !== undefined) search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : '';
}

const enc = encodeURIComponent;

export interface ArtifactFilter {
  parent_id?: string;
  file_type?: string;
  kind?: string;
  limit?: number;
  offset?: number;
}

/** Raw bytes of an artifact, at most 1 MiB per call. `total` is the artifact's full size. */
export async function fetchContent(
  projectId: string,
  artifactId: string,
  offset = 0,
  length = 4096,
  signal?: AbortSignal,
): Promise<{ bytes: Uint8Array; total: number }> {
  const response = await fetch(
    `/api/projects/${enc(projectId)}/artifacts/${enc(artifactId)}/content${query({ offset, length })}`,
    { signal },
  );
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as unknown;
    throw new ApiError(errorMessage(body) ?? response.statusText, response.status);
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  const total = Number(response.headers.get('x-total-size') ?? bytes.length);
  return { bytes, total };
}

export const api = {
  listProjects: () => request<Project[]>('/projects'),
  createProject: (name: string, description = '') =>
    request<Project>('/projects', { method: 'POST', body: JSON.stringify({ name, description }) }),
  getProject: (id: string) => request<Project>(`/projects/${enc(id)}`),
  listArtifacts: (projectId: string, filter: ArtifactFilter = {}) =>
    request<Artifact[]>(`/projects/${enc(projectId)}/artifacts${query({ ...filter })}`),
  listJobs: (projectId: string) => request<Job[]>(`/projects/${enc(projectId)}/jobs`),
  getArtifact: (projectId: string, artifactId: string) =>
    request<ArtifactDetail>(`/projects/${enc(projectId)}/artifacts/${enc(artifactId)}`),
  listChildren: (projectId: string, artifactId: string) =>
    request<Artifact[]>(`/projects/${enc(projectId)}/artifacts/${enc(artifactId)}/children`),
  listFilesystems: (projectId: string) => request<Artifact[]>(`/projects/${enc(projectId)}/filesystem`),
  listExtractions: (projectId: string, parentArtifactId?: string) =>
    request<Extraction[]>(`/projects/${enc(projectId)}/extractions${query({ parent_artifact_id: parentArtifactId })}`),
  listSignatureHits: (projectId: string, artifactId?: string) =>
    request<SignatureHit[]>(`/projects/${enc(projectId)}/signatures${query({ artifact_id: artifactId })}`),
  startDiscovery: (projectId: string, maxDepth?: number) =>
    request<Job>(`/projects/${enc(projectId)}/discovery`, {
      method: 'POST',
      body: JSON.stringify(maxDepth === undefined ? {} : { max_depth: maxDepth }),
    }),
  listTools: () => request<Tool[]>('/tools'),
};

interface UploadOptions {
  signal?: AbortSignal;
  onProgress?: (fraction: number) => void;
}

/**
 * Uploads a firmware image as a raw body. XMLHttpRequest is used instead of
 * fetch because fetch cannot report upload progress.
 */
export function uploadFirmware(projectId: string, file: File, { signal, onProgress }: UploadOptions = {}): Promise<UploadResponse> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const url = `/api/projects/${enc(projectId)}/firmware?name=${enc(file.name)}`;
    xhr.open('POST', url);
    xhr.setRequestHeader('content-type', 'application/octet-stream');
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) onProgress?.(event.loaded / event.total);
    };
    xhr.onload = () => {
      const body = safeJson(xhr.responseText);
      if (xhr.status >= 200 && xhr.status < 300) {
        onProgress?.(1);
        resolve(body as UploadResponse);
      } else {
        reject(new ApiError(errorMessage(body) ?? xhr.statusText, xhr.status));
      }
    };
    xhr.onerror = () => reject(new ApiError('Network error during upload', 0));
    xhr.onabort = () => reject(new DOMException('Upload cancelled', 'AbortError'));
    signal?.addEventListener('abort', () => xhr.abort(), { once: true });
    xhr.send(file);
  });
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

// --- Phase 3: binary analysis -------------------------------------------------------------

export interface AnalyzerConfigField {
  name: string;
  kind: 'int' | 'choice-list' | string;
  default: unknown;
  minimum: number | null;
  maximum: number | null;
  choices: string[];
  description: string;
}

export interface Analyzer {
  name: string;
  title: string;
  version: string;
  description: string;
  supports: string[] | null;
  produces: string[];
  tool_version: string;
  available: boolean;
  automatic: string;
  config: AnalyzerConfigField[];
}

export interface AnalysisResult {
  id: string;
  artifact_id: string;
  job_id: string | null;
  analyzer: string;
  analyzer_version: string;
  tool: string;
  tool_version: string;
  config: Record<string, unknown>;
  input_sha256: string;
  cache_key: string;
  status: 'complete' | 'failed' | string;
  error: string | null;
  exit_code: number | null;
  output_hash: string | null;
  cached: boolean;
  started_at: number;
  ended_at: number;
  summary: Record<string, unknown>;
  stale: boolean;
}

export interface ArtifactAnalysis {
  applicable: Analyzer[];
  results: AnalysisResult[];
}

export interface AnalysisDetail<T> {
  result: AnalysisResult;
  data: T | null;
}

export interface EntropyRegion {
  offset: number;
  size: number;
  class: 'empty' | 'low' | 'code' | 'high' | 'random' | string;
  mean: number;
  max: number;
}

export interface EntropyData {
  size: number;
  window: number;
  requested_window: number;
  overall: number;
  points: number[];
  regions: EntropyRegion[];
  classes: string[];
  stats: { min: number; max: number; mean: number; high_fraction: number };
}

export interface Finding {
  category: string;
  title: string;
  severity: 'warning' | 'information' | string;
  value: string;
  offset: number;
  count: number;
}

export interface StringsData {
  size: number;
  min_length: number;
  total: number;
  stored: number;
  truncated: boolean;
  counts: Record<string, number>;
  encodings: Record<string, number>;
  category_labels: Record<string, string>;
  findings: Finding[];
}

export interface ExtractedString {
  offset: number;
  encoding: string;
  length: number;
  size: number;
  value: string;
  categories: string[];
  section: string | null;
}

export interface StringsPage {
  total: number;
  stored: number;
  truncated: boolean;
  matched: number;
  offset: number;
  items: ExtractedString[];
  counts: Record<string, number>;
  encodings: Record<string, number>;
  category_labels: Record<string, string>;
  min_length: number;
}

export interface ElfSymbol {
  name: string;
  raw_name?: string;
  type: string;
  binding: string;
  visibility: string;
  value: string;
  size: number;
  section: string;
  version?: string;
}

export interface ElfData {
  format: 'ELF';
  parser: string;
  architecture: string;
  machine: string;
  bits: number;
  endianness: 'little' | 'big';
  type: string;
  kind?: string;
  entry_point: string;
  abi: { name?: string; os_abi: string; abi_version: number; flags: string; float?: string; isa?: string; [key: string]: unknown };
  interpreter?: string | null;
  soname?: string | null;
  rpath?: string | null;
  runpath?: string | null;
  build_id?: string | null;
  stripped: boolean;
  has_debug_info: boolean;
  dependencies: string[];
  imports: { name: string; version?: string }[];
  exports: { name: string; type: string; address: string; size: number }[];
  sections: { index: number; name: string; type?: string; flags?: string[]; address?: string; offset?: number; size?: number; entropy?: number | null }[];
  segments: { index: number; type: string; flags: string; offset: number; address: string; file_size: number; memory_size: number; alignment: number }[];
  symbols: ElfSymbol[];
  dynamic_symbols: ElfSymbol[];
  relocations: { offset: string; type: string; symbol: string | null; addend: number; purpose: string | null }[];
  dynamic: { tag: string; value: string; text?: string }[];
  notes?: { name: string; type: string; size: number }[];
  security: { nx?: boolean | null; pie?: boolean; relro?: string; canary?: boolean; fortify?: boolean; rpath?: string | null; runpath?: string | null };
  counts: Record<string, number>;
  truncated?: Record<string, boolean>;
  warnings: string[];
  cross_check: Record<string, boolean>;
}

export interface ArchitectureGuess {
  architecture: string | null;
  endianness: string | null;
  bits: number | null;
  method: string;
  confidence: 'high' | 'medium' | 'low' | 'none' | string;
  note?: string;
  candidates: { architecture: string; score: number; matches: number }[];
}

export interface MetadataData {
  size: number;
  magic: string;
  identified: { signature?: string; label?: string; category?: string; description?: string; size?: number | null; error?: string } | null;
  architecture: ArchitectureGuess;
  bytes: { entropy: number; zero_fraction: number; ff_fraction: number; printable_fraction: number; distinct_bytes: number };
  image?: { format: string; width?: number; height?: number; [key: string]: unknown };
  sqlite?: { page_size: number; pages: number; text_encoding: string; sqlite_version: string };
  pe?: { machine: string; timestamp: number; subsystem: string; sections: string[]; imports: string[]; entry_point: string };
}

export type SqliteCell = null | number | string | { blob: number; hex: string; base64: string };

export interface SqliteData {
  objects: { type: string; name: string; table: string; sql: string }[];
  tables: {
    name: string;
    sql: string;
    columns?: { name: string; type: string; not_null: boolean; primary_key: boolean }[];
    row_count?: number;
    rows?: SqliteCell[][];
    rows_truncated?: boolean;
    error?: string;
  }[];
  tables_truncated: boolean;
  max_rows: number;
  integrity: string[] | null;
  sqlite_library: string;
}

export interface SearchResult {
  pattern_hex: string;
  matches: number[];
  truncated: boolean;
  next_start: number | null;
}

export type SearchMode = 'hex' | 'text' | 'text-i' | 'utf16';

export interface Boundary {
  offset: number;
  size: number;
  label: string;
  kind: string;
  source: 'layout' | 'artifact' | 'elf' | string;
  artifact_id?: string | null;
}

export type AnnotationColor = 'neutral' | 'information' | 'success' | 'warning' | 'error';

export interface Annotation {
  id: string;
  artifact_id: string;
  kind: 'bookmark' | 'annotation';
  offset: number;
  length: number;
  label: string;
  note: string;
  color: AnnotationColor | null;
  created_at: number;
  updated_at: number;
}

export interface ProjectAnalysisRow {
  artifact: ArtifactRef;
  file_type: string | null;
  size: number | null;
  result: AnalysisResult;
}

export interface StringsQuery {
  q?: string;
  category?: string;
  encoding?: string;
  section?: string;
  offset?: number;
  limit?: number;
}

const artifactBase = (projectId: string, artifactId: string) => `/projects/${enc(projectId)}/artifacts/${enc(artifactId)}`;

export const analysisApi = {
  listAnalyzers: () => request<Analyzer[]>('/analyzers'),
  getArtifactAnalysis: (projectId: string, artifactId: string) => request<ArtifactAnalysis>(`${artifactBase(projectId, artifactId)}/analysis`),
  startAnalysis: (
    projectId: string,
    artifactId: string,
    analyzers: string[],
    config: Record<string, Record<string, unknown>> = {},
    force = false,
  ) =>
    request<Job>(`${artifactBase(projectId, artifactId)}/analysis`, {
      method: 'POST',
      body: JSON.stringify({ analyzers, config, force }),
    }),
  getAnalysis: <T>(projectId: string, artifactId: string, analyzer: string) =>
    request<AnalysisDetail<T>>(`${artifactBase(projectId, artifactId)}/analysis/${enc(analyzer)}`),
  listProjectAnalysis: (projectId: string, analyzer = 'elf-analyzer') =>
    request<ProjectAnalysisRow[]>(`/projects/${enc(projectId)}/analysis${query({ analyzer })}`),
  listStrings: (projectId: string, artifactId: string, filter: StringsQuery = {}) =>
    request<StringsPage>(`${artifactBase(projectId, artifactId)}/strings${query({ ...filter })}`),
  search: (projectId: string, artifactId: string, pattern: string, mode: SearchMode, start = 0, limit = 200) =>
    request<SearchResult>(`${artifactBase(projectId, artifactId)}/search${query({ pattern, mode, start, limit })}`),
  boundaries: (projectId: string, artifactId: string) => request<Boundary[]>(`${artifactBase(projectId, artifactId)}/boundaries`),
  listAnnotations: (projectId: string, artifactId: string) => request<Annotation[]>(`${artifactBase(projectId, artifactId)}/annotations`),
  createAnnotation: (
    projectId: string,
    artifactId: string,
    body: { kind: 'bookmark' | 'annotation'; offset: number; length: number; label: string; note?: string; color?: AnnotationColor | null },
  ) => request<Annotation>(`${artifactBase(projectId, artifactId)}/annotations`, { method: 'POST', body: JSON.stringify(body) }),
  updateAnnotation: (projectId: string, annotationId: string, body: Partial<Pick<Annotation, 'label' | 'note' | 'color' | 'length'>>) =>
    request<Annotation>(`/projects/${enc(projectId)}/annotations/${enc(annotationId)}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteAnnotation: async (projectId: string, annotationId: string) => {
    const response = await fetch(`/api/projects/${enc(projectId)}/annotations/${enc(annotationId)}`, { method: 'DELETE' });
    if (!response.ok) {
      const body = (await response.json().catch(() => null)) as unknown;
      throw new ApiError(errorMessage(body) ?? response.statusText, response.status);
    }
  },
};

// --- Phase 4: reverse engineering --------------------------------------------------------
// Addresses are hex strings ("0x401000"): JavaScript numbers cannot hold every 64-bit address.

export type CodeSourceName = 'disassembly' | 'ghidra';
export type CodeSourceParam = 'auto' | CodeSourceName;

export interface CodeSource {
  analyzer: CodeSourceName;
  title: string;
  available: boolean;
  problem: string | null;
  result: AnalysisResult | null;
}

export interface CodeRegion {
  name: string;
  start: string;
  end: string;
  offset: number;
  executable: boolean;
}

export interface CodeOverview {
  source: CodeSourceName | null;
  sources: CodeSource[];
  arch?: string | null;
  arch_label?: string | null;
  bits?: number | null;
  endianness?: string | null;
  entry?: string | null;
  image_base?: string | null;
  language?: string | null;
  regions: CodeRegion[];
  counts: Record<string, number | null>;
  truncated: string[];
  warnings: string[];
}

export interface CodeFunction {
  address: string;
  name: string;
  end: string;
  size: number;
  kind: 'function' | 'thunk' | string;
  thunk_for: string | null;
  thumb: boolean;
  blocks: number;
  instructions: number | null;
  calls: number;
  callers: number;
  decompiled: boolean;
  signature: string | null;
  source: string | null;
  error: string | null;
}

export interface FunctionPage {
  source: CodeSourceName;
  total: number;
  matched: number;
  offset: number;
  items: CodeFunction[];
}

export interface CodeSymbol {
  name: string;
  address: string | null;
  size: number | null;
  type: string;
  binding: string | null;
  section: string | null;
  source: string;
  is_function: boolean;
}

export interface SymbolPage {
  source: CodeSourceName;
  total: number;
  matched: number;
  offset: number;
  types: Record<string, number>;
  items: CodeSymbol[];
}

export interface Xref {
  source: string;
  target: string;
  kind: 'call' | 'jump' | 'data' | string;
  source_function: string | null;
  source_function_address: string | null;
  target_label: string | null;
  string: string | null;
}

export interface XrefPage {
  address: string;
  label: string | null;
  direction: 'to' | 'from';
  total: number;
  items: Xref[];
}

export interface FunctionDetail {
  function: CodeFunction;
  blocks: { start: string; end: string; successors: string[] }[];
  callers: Xref[];
  callees: Xref[];
  strings: Xref[];
  data: Xref[];
}

export interface Instruction {
  address: string;
  offset: number | null;
  size: number;
  bytes: string;
  mnemonic: string;
  operands: string;
  kind: 'call' | 'jump' | 'cjump' | 'ret' | 'ijump' | 'icall' | null;
  target: string | null;
  target_label: string | null;
  label: string | null;
  block_start: boolean;
  xrefs: number;
  refs: { target: string; kind: string; label: string | null; string: string | null }[];
}

export interface Listing {
  source: CodeSourceName;
  arch: string;
  thumb: boolean;
  address: string;
  function: CodeFunction | null;
  previous: CodeFunction | null;
  next: CodeFunction | null;
  instructions: Instruction[];
  truncated: boolean;
}

export interface Decompiled {
  function: CodeFunction;
  code: string | null;
  error: string | null;
  links: { name: string; address: string }[];
  ghidra: string | null;
}

const codeBase = (projectId: string, artifactId: string) => `${artifactBase(projectId, artifactId)}/code`;

export const codeApi = {
  overview: (projectId: string, artifactId: string) => request<CodeOverview>(codeBase(projectId, artifactId)),
  functions: (
    projectId: string,
    artifactId: string,
    filter: { source?: CodeSourceParam; q?: string; kind?: string; sort?: 'address' | 'name' | 'size' | 'callers'; offset?: number; limit?: number } = {},
  ) => request<FunctionPage>(`${codeBase(projectId, artifactId)}/functions${query({ ...filter })}`),
  function: (projectId: string, artifactId: string, address: string, source: CodeSourceParam = 'auto') =>
    request<FunctionDetail>(`${codeBase(projectId, artifactId)}/function${query({ address, source })}`),
  symbols: (projectId: string, artifactId: string, filter: { source?: CodeSourceParam; q?: string; type?: string; offset?: number; limit?: number } = {}) =>
    request<SymbolPage>(`${codeBase(projectId, artifactId)}/symbols${query({ ...filter })}`),
  xrefs: (projectId: string, artifactId: string, address: string, direction: 'to' | 'from' = 'to', source: CodeSourceParam = 'auto') =>
    request<XrefPage>(`${codeBase(projectId, artifactId)}/xrefs${query({ address, direction, source })}`),
  listing: (projectId: string, artifactId: string, address: string, source: CodeSourceParam = 'auto') =>
    request<Listing>(`${codeBase(projectId, artifactId)}/listing${query({ address, source })}`),
  decompiled: (projectId: string, artifactId: string, address: string) =>
    request<Decompiled>(`${codeBase(projectId, artifactId)}/decompiled${query({ address })}`),
};

/** Normalizes user input ("401000", "0x401000", "4198400") to a hex address string, or null. */
export function parseAddress(text: string): string | null {
  const t = text.trim().toLowerCase().replace(/_/g, '');
  if (!t) return null;
  try {
    const value = /^0x[0-9a-f]+$/.test(t) ? BigInt(t) : /^[0-9a-f]+$/.test(t) && /[a-f]/.test(t) ? BigInt(`0x${t}`) : /^\d+$/.test(t) ? BigInt(t) : null;
    if (value === null || value < 0n || value >= 1n << 64n) return null;
    return `0x${value.toString(16)}`;
  } catch {
    return null;
  }
}

/** True when two hex address strings name the same address. */
export function sameAddress(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false;
  try {
    return BigInt(a) === BigInt(b);
  } catch {
    return false;
  }
}

// --- Phase 5: findings, YARA, configuration, web applications, search, graph -------------------

export type Severity = 'CRITICAL' | 'WARNING' | 'NOTICE' | 'INFORMATION';
export const SEVERITIES: Severity[] = ['CRITICAL', 'WARNING', 'NOTICE', 'INFORMATION'];

/** Where a finding or search hit shows in an artifact's views. Addresses are numbers here (from the index). */
export interface ViewLocation {
  view?: 'details' | 'hex' | 'strings' | 'config' | 'web' | 'yara' | 'code' | 'elf' | string;
  offset?: number | null;
  length?: number | null;
  address?: number | null;
  mode?: 'decompiled' | string;
  line?: number;
  endpoint?: string;
  rule?: string;
  finding?: number;
  category?: string;
  /** Research runs (Phase 7): the run and the syscall it points at. */
  run?: string;
  seq?: number | null;
}

export interface ProjectFinding {
  id: number;
  artifact: ArtifactRef;
  source: string;
  severity: Severity;
  category: string;
  title: string;
  description: string;
  value: string;
  offset: number | null;
  length: number | null;
  location: ViewLocation;
  details: Record<string, unknown>;
  created_at: number;
}

export interface FindingsPage {
  total: number;
  offset: number;
  items: ProjectFinding[];
  by_severity: Partial<Record<Severity, number>>;
  by_source: Record<string, number>;
}

export interface FindingsQuery {
  severity?: Severity[];
  source?: string[];
  artifact_id?: string;
  /** Category prefixes, such as `dynamic:` for behaviour seen while emulating. */
  category_prefix?: string[];
  q?: string;
  offset?: number;
  limit?: number;
}

export interface YaraRule {
  id: string;
  name: string;
  builtin: boolean;
  enabled: boolean;
  rule_names: string[];
  sha256: string;
  source: string | null;
  created_at: number | null;
  updated_at: number | null;
}

export interface YaraStatus {
  available: boolean;
  version: string | null;
  ruleset: string | null;
  rules: YaraRule[];
}

export interface YaraMatchString {
  identifier: string;
  count: number;
  instances: { offset: number; length: number; hex: string; text: string }[];
}

export interface YaraMatch {
  rule: string;
  namespace: string;
  tags: string[];
  meta: Record<string, string | number | boolean>;
  offset: number | null;
  strings: YaraMatchString[];
}

export interface YaraData {
  ruleset: string;
  rules: number;
  matches: YaraMatch[];
  truncated: boolean;
}

export interface ConfigFinding {
  severity: Severity;
  category: string;
  title: string;
  description: string;
  value: string;
  line?: number;
  offset?: number;
}

export interface ConfigData {
  format: string;
  title: string;
  columns: string[];
  records: Record<string, string | number | null>[];
  findings: ConfigFinding[];
  notes: string[];
  truncated: boolean;
  blocks?: { kind: string; offset: number; size: number; variables: number; redundant?: boolean }[];
}

export interface WebEndpoint {
  path: string;
  kinds: string[];
  methods: string[];
  sources: string[];
  flag?: string;
}

export interface WebData {
  roots: string[];
  counts: Record<string, number>;
  files: Record<string, string[]>;
  endpoints: WebEndpoint[];
  servers: { file: string; server: string; settings: Record<string, string[]>; endpoints_in_binary?: number }[];
  findings: (ConfigFinding & { sources?: string[] })[];
  notes: string[];
  truncated: boolean;
}

export interface SearchHit {
  kind: string;
  text: string;
  context: string;
  artifact: ArtifactRef;
  location: ViewLocation;
  severity: Severity | null;
}

export interface SearchGroup {
  kind: string;
  label: string;
  total: number;
  hits: SearchHit[];
}

export interface GlobalSearch {
  query: string;
  groups: SearchGroup[];
}

export interface GraphNode {
  id: string;
  kind: 'artifact' | 'function' | 'rule';
  label: string;
  artifact_id: string | null;
  artifact_kind: string | null;
  file_type: string | null;
  path: string | null;
  address: number | null;
  findings: number;
  severity: Severity | null;
  expandable: boolean;
  collapsed: number;
}

export interface GraphEdge {
  source: string;
  target: string;
  kind: string;
  label: string | null;
}

export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  focus: string | null;
  truncated: boolean;
  kinds: string[];
}

export const intelApi = {
  findings: (projectId: string, filter: FindingsQuery = {}) => request<FindingsPage>(`/projects/${enc(projectId)}/findings${query({ ...filter })}`),
  yara: () => request<YaraStatus>('/yara'),
  importRule: (body: { name: string; source: string; enabled?: boolean }) =>
    request<YaraRule>('/yara/rules', { method: 'POST', body: JSON.stringify(body) }),
  updateRule: (id: string, body: { enabled?: boolean; source?: string }) =>
    request<YaraRule>(`/yara/rules/${enc(id)}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteRule: async (id: string) => {
    const response = await fetch(`/api/yara/rules/${enc(id)}`, { method: 'DELETE' });
    if (!response.ok) {
      const body = (await response.json().catch(() => null)) as unknown;
      throw new ApiError(errorMessage(body) ?? response.statusText, response.status);
    }
  },
  scanYara: (projectId: string, artifactId: string, body: { recursive?: boolean; force?: boolean; timeout?: number } = {}) =>
    request<Job>(`${artifactBase(projectId, artifactId)}/yara`, { method: 'POST', body: JSON.stringify(body) }),
  yaraExportUrl: (projectId: string) => `/api/projects/${enc(projectId)}/yara/matches?download=true`,
  search: (projectId: string, q: string, kind?: string[], limit = 10) =>
    request<GlobalSearch>(`/projects/${enc(projectId)}/search${query({ q, kind, limit })}`),
  graph: (projectId: string, focus?: string | null, limit?: number) => request<Graph>(`/projects/${enc(projectId)}/graph${query({ focus: focus ?? undefined, limit })}`),
};

/** Badge tone for a finding severity. */
export function severityTone(severity: string | null | undefined): 'error' | 'warning' | 'information' | 'neutral' {
  return severity === 'CRITICAL' ? 'error' : severity === 'WARNING' ? 'warning' : severity === 'NOTICE' ? 'information' : 'neutral';
}

export const SEVERITY_LABELS: Record<Severity, string> = { CRITICAL: 'Critical', WARNING: 'Warning', NOTICE: 'Notice', INFORMATION: 'Information' };

// --- Phase 7: research worker, emulation, syscall traces, GDB ---------------------------------

export interface IsolationCheck {
  name: string;
  ok: boolean;
  detail: string;
  required: boolean;
}

export interface ResearchTool {
  installed: boolean;
  version?: string | null;
  targets?: string[];
  note?: string | null;
}

export interface ResearchStatus {
  enabled: boolean;
  online: boolean;
  isolated: boolean;
  age_s?: number | null;
  worker?: { worker_id?: string; version?: string; started?: number; busy?: string | null; boundary?: string } | null;
  isolation: { isolated: boolean; failing: string[]; checks: IsolationCheck[] } | null;
  tools: Record<string, ResearchTool>;
  ready: { emulate: boolean; gdb: boolean };
  reasons: string[];
}

export interface ResearchContext {
  rootfs: { id: string; name: string; path: string } | null;
  guest_path: string;
  runnable: boolean;
  status: ResearchStatus;
}

export type RunStatus = 'queued' | 'running' | 'complete' | 'failed' | 'refused' | 'cancelled';

export interface EmulationSummary {
  target?: string | null;
  exit_code?: number | null;
  signal?: string | null;
  timed_out?: boolean;
  seconds?: number;
  syscalls?: number;
  top_syscalls?: Record<string, number>;
  listening?: number[];
  execs?: number;
  missing_files?: number;
  gdb_stops?: number | null;
  stdout_bytes?: number | null;
  confinement?: { seccomp?: string; filesystem?: string; network?: string } | null;
  qemu?: string | null;
}

export interface ResearchRun {
  id: string;
  project_id: string;
  artifact_id: string;
  artifact_path: string | null;
  rootfs_artifact_id: string | null;
  job_id: string | null;
  kind: 'emulate';
  status: RunStatus;
  title: string;
  config: { args?: string[]; env?: Record<string, string>; stdin_bytes?: number; timeout_s?: number; strace?: boolean; gdb?: GdbConfig | null };
  summary: EmulationSummary;
  worker: { id?: string; version?: string; isolation?: ResearchStatus['isolation']; tools?: Record<string, ResearchTool> };
  error: string | null;
  created_at: number;
  started_at: number | null;
  ended_at: number | null;
}

export interface GdbConfig {
  breakpoints: string[];
  max_stops?: number;
  stack_words?: number;
}

export interface EmulateRequest {
  args?: string[];
  env?: Record<string, string>;
  stdin?: string;
  stdin_hex?: string;
  timeout_s?: number;
  strace?: boolean;
  gdb?: GdbConfig | null;
  use_rootfs?: boolean;
}

export interface SyscallEvent {
  seq: number;
  pid: number | null;
  kind: 'syscall' | 'signal';
  name: string;
  args: string;
  ret?: number | null;
  errno?: number | null;
  error?: string | null;
  path?: string;
}

export interface TraceFile {
  path: string;
  calls: Record<string, number>;
  ok: number;
  failed: number;
  write: boolean;
  first_seq: number;
}

export interface Trace {
  total: number;
  truncated: boolean;
  counts: Record<string, number>;
  errors: Record<string, number>;
  files: TraceFile[];
  missing_files: { path: string; count: number }[];
  devices: string[];
  execs: { seq: number; path: string | null; argv: string[]; ok: boolean; error: string | null }[];
  network: { seq: number; call: string; ok: boolean; family?: string; port?: number; address?: string; error?: string | null }[];
  listening: { port: number; address: string | null; seq: number }[];
  signals: { seq: number; signal: string; info: string }[];
}

export interface GdbStop {
  pc: number | null;
  address: number | null;
  function: string | null;
  registers: Record<string, number>;
  backtrace: string[];
  stack: { words: number[]; error?: string };
}

export interface EmulationResult {
  status: string;
  error?: string | null;
  target?: string;
  guest_path?: string;
  command?: string[];
  exit_code?: number | null;
  signal?: string | null;
  timed_out?: boolean;
  seconds?: number;
  stdout?: string;
  stdout_bytes?: number;
  stderr?: string;
  stderr_bytes?: number;
  trace?: Trace | null;
  gdb?: { stops: GdbStop[]; breakpoints: { spec: string; ok: boolean; error?: string }[]; exited: boolean; errors: string[]; bias: number } | null;
  rootfs?: { files: number; links: number; bytes: number };
  confinement?: EmulationSummary['confinement'];
  qemu?: string | null;
}

export interface SyscallPage {
  total: number;
  recorded: number;
  all: number;
  truncated: boolean;
  offset: number;
  items: SyscallEvent[];
}

const researchBase = (projectId: string) => `/projects/${enc(projectId)}/research`;

export const researchApi = {
  status: () => request<ResearchStatus>('/research/status'),
  context: (projectId: string, artifactId: string) => request<ResearchContext>(`${artifactBase(projectId, artifactId)}/research/context`),
  emulate: (projectId: string, artifactId: string, body: EmulateRequest) =>
    request<ResearchRun>(`${artifactBase(projectId, artifactId)}/research/emulate`, { method: 'POST', body: JSON.stringify(body) }),
  runs: (projectId: string, filter: { artifact_id?: string; offset?: number; limit?: number } = {}) =>
    request<{ total: number; items: ResearchRun[] }>(`${researchBase(projectId)}/runs${query({ ...filter })}`),
  run: (projectId: string, runId: string) => request<{ run: ResearchRun; result: EmulationResult | null }>(`${researchBase(projectId)}/runs/${enc(runId)}`),
  syscalls: (projectId: string, runId: string, filter: { name?: string[]; q?: string; failed?: boolean; offset?: number; limit?: number } = {}) =>
    request<SyscallPage>(
      `${researchBase(projectId)}/runs/${enc(runId)}/syscalls${query({ name: filter.name, q: filter.q, failed: filter.failed ? 'true' : undefined, offset: filter.offset, limit: filter.limit })}`,
    ),
  cancel: (projectId: string, runId: string) => request<ResearchRun>(`${researchBase(projectId)}/runs/${enc(runId)}/cancel`, { method: 'POST' }),
};
