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

async function request<T>(path: string, init?: RequestInit): Promise<T> {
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

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) search.set(key, String(value));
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
