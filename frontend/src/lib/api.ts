// Typed client for the Firmware Playground API. Mirrors server/src/model.rs.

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

export interface Artifact {
  id: string;
  project_id: string;
  parent_id: string | null;
  kind: string;
  name: string;
  path: string;
  offset: number | null;
  size: number | null;
  mime: string | null;
  entropy: number | null;
  hashes: Hashes | null;
  architecture: string | null;
  detection: string | null;
  created_at: number;
  analysis_status: string;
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
    const body = (await response.json().catch(() => null)) as { error?: string } | null;
    throw new ApiError(body?.error ?? response.statusText, response.status);
  }
  return (await response.json()) as T;
}

export const api = {
  listProjects: () => request<Project[]>('/projects'),
  createProject: (name: string, description = '') =>
    request<Project>('/projects', { method: 'POST', body: JSON.stringify({ name, description }) }),
  getProject: (id: string) => request<Project>(`/projects/${id}`),
  listArtifacts: (projectId: string) => request<Artifact[]>(`/projects/${projectId}/artifacts`),
  listJobs: (projectId: string) => request<Job[]>(`/projects/${projectId}/jobs`),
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
    const url = `/api/projects/${projectId}/firmware?name=${encodeURIComponent(file.name)}`;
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
        reject(new ApiError((body as { error?: string } | null)?.error ?? xhr.statusText, xhr.status));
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
