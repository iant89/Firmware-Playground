// Phase 9 client: components, SBOMs, vulnerability feeds and matches, reports and exports.
// Mirrors backend/app/api/sbom.py and backend/app/api/exports.py.

import { ApiError, errorMessage, query, request, type Job } from './api';

const enc = encodeURIComponent;

export type ComponentKind = 'application' | 'library' | 'operating-system' | 'firmware';
export type CvssSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE' | 'UNKNOWN';
export const CVSS_SEVERITIES: CvssSeverity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export interface Inventory {
  built_at: number | null;
  matched_at: number | null;
  digest: string | null;
  summary: {
    components?: number;
    with_cpe?: number;
    scanned?: number;
    scan_failed?: number;
    vulnerabilities?: number;
    matches?: number;
    feeds?: number;
    by_kind?: Record<string, number>;
  };
  job: Job | null;
  feeds: number;
}

export interface Component {
  id: string;
  name: string;
  version: string;
  product: string | null;
  kind: ComponentKind | string;
  confidence: 'high' | 'medium' | 'low' | string;
  cpe: string | null;
  purl: string;
  licenses: string[];
  primary_artifact_id: string | null;
  methods: string[];
  paths: string[];
  vulnerabilities: number;
  max_severity: string | null;
}

export interface ComponentPage {
  total: number;
  items: Component[];
}

export interface Evidence {
  method: string;
  artifact_id: string | null;
  path: string | null;
  detail: string | null;
  offset: number | null;
}

export interface Vulnerability {
  cve: string;
  summary: string;
  severity: string | null;
  score: number | null;
  vector: string | null;
  published: string | null;
  modified: string | null;
  cwes: string[];
  references: string[];
  feed_id: string;
}

export interface Match {
  component_id: string;
  component: string;
  version: string;
  primary_artifact_id: string | null;
  range: string;
  criteria: string;
  vulnerability: Vulnerability;
}

export interface MatchPage {
  total: number;
  by_severity: Record<string, number>;
  items: Match[];
}

export interface ComponentDetail {
  component: Component;
  evidence: Evidence[];
  evidence_total: number;
  hashes: string[];
  packages: string[];
  matches: Match[];
}

export interface Feed {
  id: string;
  name: string;
  format: string;
  sha256: string;
  total: number;
  kept: number;
  stored: number;
  imported_at: number;
  details: { without_cpe?: number; rejected?: number };
}

export type ExportKind = 'tree' | 'binaries' | 'project';

export interface ExportItem {
  job: Job;
  kind: ExportKind | string;
  artifact_id: string;
  artifact_path: string | null;
  size: number | null;
  available: boolean;
}

export type ReportFormat = 'html' | 'pdf' | 'markdown' | 'json';
export type SbomFormat = 'cyclonedx' | 'spdx';

export const REPORT_SECTIONS: { id: string; label: string }[] = [
  { id: 'firmware', label: 'Firmware metadata and hashes' },
  { id: 'structures', label: 'Detected structures' },
  { id: 'filesystems', label: 'Filesystems' },
  { id: 'files', label: 'Files' },
  { id: 'executables', label: 'Executables' },
  { id: 'architectures', label: 'Architectures' },
  { id: 'dependencies', label: 'Dependencies' },
  { id: 'strings', label: 'Strings' },
  { id: 'findings', label: 'Findings' },
  { id: 'yara', label: 'YARA matches' },
  { id: 'entropy', label: 'Entropy regions' },
  { id: 'components', label: 'Software components' },
  { id: 'vulnerabilities', label: 'Vulnerabilities' },
  { id: 'jobs', label: 'Analysis jobs' },
  { id: 'tools', label: 'Tool versions' },
];

export const METHOD_LABELS: Record<string, string> = {
  'version-string': 'Version string',
  'file-name': 'File name',
  'package-database': 'Package database',
  'release-file': 'Release file',
};

export const phase9Api = {
  inventory: (projectId: string) => request<Inventory>(`/projects/${enc(projectId)}/inventory`),
  buildInventory: (projectId: string, force = false) =>
    request<Job>(`/projects/${enc(projectId)}/inventory`, { method: 'POST', body: JSON.stringify({ force }) }),
  components: (projectId: string, params: { q?: string; kind?: string; vulnerable?: boolean; limit?: number; offset?: number } = {}) =>
    request<ComponentPage>(
      `/projects/${enc(projectId)}/components${query({ ...params, vulnerable: params.vulnerable ? 'true' : undefined })}`,
    ),
  component: (projectId: string, componentId: string) =>
    request<ComponentDetail>(`/projects/${enc(projectId)}/components/${enc(componentId)}`),
  matches: (projectId: string, params: { severity?: string; q?: string; limit?: number; offset?: number } = {}) =>
    request<MatchPage>(`/projects/${enc(projectId)}/vulnerabilities${query(params)}`),
  feeds: () => request<Feed[]>('/vulnerabilities/feeds'),
  deleteFeed: async (feedId: string) => {
    const response = await fetch(`/api/vulnerabilities/feeds/${enc(feedId)}`, { method: 'DELETE' });
    if (!response.ok) {
      const body = (await response.json().catch(() => null)) as unknown;
      throw new ApiError(errorMessage(body) ?? response.statusText, response.status);
    }
  },
  /** Sends a feed file as the raw body. Gzip-compressed files are accepted as they are. */
  importFeed: async (file: Blob, name: string, signal?: AbortSignal) => {
    const response = await fetch(`/api/vulnerabilities/feeds${query({ name })}`, {
      method: 'POST',
      body: file,
      headers: { 'content-type': 'application/octet-stream' },
      signal,
    });
    const body = (await response.json().catch(() => null)) as unknown;
    if (!response.ok) throw new ApiError(errorMessage(body) ?? response.statusText, response.status);
    return body as Feed;
  },
  exports: (projectId: string) => request<ExportItem[]>(`/projects/${enc(projectId)}/exports`),
  startExport: (projectId: string, kind: ExportKind, artifactId?: string) =>
    request<Job>(`/projects/${enc(projectId)}/exports`, { method: 'POST', body: JSON.stringify({ kind, artifact_id: artifactId ?? null }) }),
};

/** Download links. Each is served as an attachment, except the HTML report opened for reading. */
export const phase9Urls = {
  report: (projectId: string, format: ReportFormat, sections?: string[], download = true) =>
    `/api/projects/${enc(projectId)}/report${query({ format, sections: sections && sections.length ? sections.join(',') : undefined, download: download ? undefined : 'false' })}`,
  sbom: (projectId: string, format: SbomFormat) => `/api/projects/${enc(projectId)}/sbom${query({ format })}`,
  exportDownload: (projectId: string, jobId: string) => `/api/projects/${enc(projectId)}/exports/${enc(jobId)}/download`,
  artifactFile: (projectId: string, artifactId: string) => `/api/projects/${enc(projectId)}/artifacts/${enc(artifactId)}/download`,
  artifactAnalysis: (projectId: string, artifactId: string) => `/api/projects/${enc(projectId)}/artifacts/${enc(artifactId)}/export/analysis`,
  artifactDisassembly: (projectId: string, artifactId: string) => `/api/projects/${enc(projectId)}/artifacts/${enc(artifactId)}/export/disassembly`,
  artifactDecompiled: (projectId: string, artifactId: string) => `/api/projects/${enc(projectId)}/artifacts/${enc(artifactId)}/export/decompiled`,
};

export function cvssTone(severity: string | null | undefined): 'error' | 'warning' | 'information' | 'neutral' {
  switch ((severity ?? '').toUpperCase()) {
    case 'CRITICAL':
    case 'HIGH':
      return 'error';
    case 'MEDIUM':
      return 'warning';
    case 'LOW':
      return 'information';
    default:
      return 'neutral';
  }
}

export function nvdUrl(cve: string): string {
  return `https://nvd.nist.gov/vuln/detail/${enc(cve)}`;
}
