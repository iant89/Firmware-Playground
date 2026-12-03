import { useEffect, useState } from 'react';
import { Badge, Button, Card, DescriptionList, MessageStrip, type DescriptionListItem } from '@enterprise-ui/react';
import { api, fetchContent, type Artifact, type ArtifactDetail, type ViewLocation } from '../lib/api';
import { decodeText, extractionTone, hexDump, isTextual, modeString } from '../lib/artifacts';
import { formatBytes, formatOffset, formatTime } from '../lib/format';
import { ArtifactAnalysis } from '../analysis/ArtifactAnalysis';
import { useAnalysisContext } from '../analysis/useAnalysis';
import { phase9Api, phase9Urls } from '../lib/phase9Api';

const PREVIEW_BYTES = 4096;

interface Props {
  projectId: string;
  artifactId: string;
  onNavigate: (artifactId: string) => void;
  location?: ViewLocation | null;
  locationNonce?: number;
}

/**
 * Metadata (spec section 25), provenance (section 11), relationships and a content preview for one artifact,
 * plus the Phase 3 views (viewer, hex, ELF, strings, entropy, metadata) in tabs.
 */
export function ArtifactPanel({ projectId, artifactId, onNavigate, location, locationNonce }: Props) {
  const [detail, setDetail] = useState<ArtifactDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Analysis can fill in fields such as the architecture; reload quietly when a job settles.
  const { version } = useAnalysisContext();

  useEffect(() => {
    setDetail(null);
  }, [projectId, artifactId]);

  useEffect(() => {
    let live = true;
    setError(null);
    api
      .getArtifact(projectId, artifactId)
      .then((d) => live && setDetail(d))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, artifactId, version]);

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!detail) return <p>Loading artifact…</p>;

  const { artifact, extraction } = detail;
  return (
    <div className="fp-stack">
      <nav aria-label="Artifact location" className="fp-breadcrumbs">
        {detail.ancestors.map((a) => (
          <span key={a.id}>
            <button type="button" className="fp-link" onClick={() => onNavigate(a.id)}>
              {a.name}
            </button>
            <span aria-hidden="true"> / </span>
          </span>
        ))}
        <strong>{artifact.name}</strong>
      </nav>

      <ArtifactAnalysis
        projectId={projectId}
        artifact={artifact}
        onOpenArtifact={onNavigate}
        location={location}
        locationNonce={locationNonce}
        details={
          <div className="fp-stack">
            <Card title={artifact.name} subtitle={artifact.detection ?? artifact.file_type ?? artifact.kind}>
              <Notices artifact={artifact} />
              <DescriptionList items={metadataItems(artifact)} columns={2} />
            </Card>

            {extraction && (
              <Card title="Provenance" subtitle="How this artifact was produced">
                <DescriptionList
                  columns={2}
                  items={[
                    { term: 'Operation', description: extraction.format === 'carve' ? 'Carved from parent' : `${extraction.format} extraction` },
                    {
                      term: 'Status',
                      description: <Badge tone={extractionTone(extraction.status)}>{extraction.status}</Badge>,
                    },
                    { term: 'Tool', description: `${extraction.tool}${extraction.tool_version ? ` (${extraction.tool_version})` : ''}` },
                    {
                      term: 'Parent artifact',
                      description: (
                        <button type="button" className="fp-link" onClick={() => onNavigate(extraction.parent_artifact_id)}>
                          {detail.ancestors.find((a) => a.id === extraction.parent_artifact_id)?.name ?? extraction.parent_artifact_id}
                        </button>
                      ),
                    },
                    { term: 'Source offset', description: <span className="fp-mono">{formatOffset(extraction.source_offset)}</span> },
                    { term: 'Source size', description: formatBytes(extraction.source_size) },
                    { term: 'Generated artifacts', description: extraction.generated_count.toLocaleString() },
                    { term: 'Finished', description: extraction.ended_at ? formatTime(extraction.ended_at) : '—' },
                    ...(extraction.error ? [{ term: 'Message', description: extraction.error, span: 'full' as const }] : []),
                  ]}
                />
              </Card>
            )}

            <Card title="Relationships" subtitle={`${detail.relationships.length}${detail.relationships_truncated ? '+' : ''} links to other artifacts`}>
              {detail.relationships.length === 0 ? (
                <p>No relationships.</p>
              ) : (
                <ul className="fp-relations">
                  {detail.relationships.map((r) => {
                    const outgoing = r.source.id === artifact.id;
                    const other = outgoing ? r.target : r.source;
                    return (
                      <li key={r.id}>
                        <Badge>{outgoing ? r.kind : `${r.kind} (from)`}</Badge>{' '}
                        <button type="button" className="fp-link fp-mono" onClick={() => onNavigate(other.id)}>
                          {other.path}
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </Card>

            <ExportCard projectId={projectId} artifact={artifact} />

            {artifact.has_content && <Preview projectId={projectId} artifact={artifact} />}
          </div>
        }
      />
    </div>
  );
}

/** Phase 9 exports of one artifact (spec section 44). Archives run as jobs and appear under Reports & export. */
function ExportCard({ projectId, artifact }: { projectId: string; artifact: Artifact }) {
  const [state, setState] = useState<'idle' | 'busy' | 'queued'>('idle');
  const [error, setError] = useState<string | null>(null);
  const archive = async () => {
    setState('busy');
    setError(null);
    try {
      await phase9Api.startExport(projectId, 'tree', artifact.id);
      setState('queued');
    } catch (e) {
      setError((e as Error).message);
      setState('idle');
    }
  };
  const isElf = artifact.file_type === 'ELF';
  return (
    <Card title="Export" subtitle="Downloads keep the artifact's metadata: archives carry a manifest, single files carry their hashes">
      <div className="fp-stack">
        <div className="fp-form-row">
          {artifact.has_content && (
            <a className="fp-link" href={phase9Urls.artifactFile(projectId, artifact.id)} download>
              Download file
            </a>
          )}
          <a className="fp-link" href={phase9Urls.artifactAnalysis(projectId, artifact.id)} download>
            Analysis results (JSON)
          </a>
          {isElf && (
            <a className="fp-link" href={phase9Urls.artifactDisassembly(projectId, artifact.id)} download>
              Disassembly listing
            </a>
          )}
          {isElf && (
            <a className="fp-link" href={phase9Urls.artifactDecompiled(projectId, artifact.id)} download>
              Decompiled C (Ghidra)
            </a>
          )}
          <Button size="sm" variant="secondary" loading={state === 'busy'} disabled={state === 'queued'} onClick={archive}>
            {state === 'queued' ? 'Archive queued' : artifact.kind === 'directory' || artifact.file_type === 'FILESYSTEM' || artifact.file_type === 'ARCHIVE' ? 'Export folder as archive' : 'Export as archive'}
          </Button>
        </div>
        {state === 'queued' && <p className="fp-hint">The archive is being written. Download it from Reports &amp; export when it is ready.</p>}
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
      </div>
    </Card>
  );
}

function Notices({ artifact }: { artifact: Artifact }) {
  const d = artifact.details;
  const notes: string[] = [];
  if (d.path_sanitized) notes.push(`The archive named this "${d.original_path}". The path was cleaned because it tried to leave the archive.`);
  if (d.truncated) notes.push('Content was cut off at the per-file size limit.');
  if (d.depth_limited) notes.push('Not expanded: the extraction depth limit was reached. Re-run discovery with a larger depth to go further.');
  if (d.duplicate_of) notes.push('Not expanded again: identical content was already expanded elsewhere.');
  if (d.recursion_stopped) notes.push(`Not expanded: ${d.recursion_stopped}.`);
  if (d.extraction === 'unsupported') notes.push('Detected, but no installed extractor handles this format. Installing Binwalk may help.');
  if (d.extraction === 'failed') notes.push('Extraction failed. See the provenance record of its children or the job log.');
  if (d.not_extracted) notes.push(`Not extracted: ${d.not_extracted}.`);
  if (notes.length === 0) return null;
  return (
    <div className="fp-stack">
      {notes.map((note) => (
        <MessageStrip key={note} tone="warning">
          {note}
        </MessageStrip>
      ))}
    </div>
  );
}

function metadataItems(a: Artifact): DescriptionListItem[] {
  const d = a.details;
  const items: DescriptionListItem[] = [
    { term: 'Artifact ID', description: <span className="fp-mono">{a.id}</span> },
    { term: 'Type', description: a.file_type ?? '—' },
    { term: 'Kind', description: a.kind },
    { term: 'Path', description: <span className="fp-mono">{a.path}</span> },
    { term: 'Original offset', description: <span className="fp-mono">{formatOffset(a.offset)}</span> },
    { term: 'Original size', description: formatBytes(a.source_size) },
    { term: 'Extracted size', description: formatBytes(a.size) },
    { term: 'Depth', description: String(a.depth) },
    { term: 'Architecture', description: a.architecture ?? '—' },
    { term: 'MIME type', description: a.mime ?? '—' },
    { term: 'Entropy', description: a.entropy == null ? '—' : `${a.entropy.toFixed(3)} bits/byte` },
    { term: 'Analysis', description: a.analysis_status },
  ];
  if (d.mode != null) items.push({ term: 'Mode', description: <span className="fp-mono">{modeString(d.mode, a.kind)}</span> });
  if (d.uid != null) items.push({ term: 'Owner', description: `${d.uid}:${d.gid ?? '?'}` });
  if (d.link_target) items.push({ term: 'Link target', description: <span className="fp-mono">{d.link_target}</span> });
  if (d.device) items.push({ term: 'Device', description: d.device });
  if (a.hashes) {
    items.push({ term: 'SHA-256', description: <span className="fp-mono">{a.hashes.sha256}</span>, span: 'full' });
    items.push({ term: 'SHA-1', description: <span className="fp-mono">{a.hashes.sha1}</span>, span: 'full' });
    items.push({ term: 'MD5', description: <span className="fp-mono">{a.hashes.md5}</span>, span: 'full' });
  }
  items.push({ term: 'Created', description: formatTime(a.created_at) });
  return items;
}

function Preview({ projectId, artifact }: { projectId: string; artifact: Artifact }) {
  const [content, setContent] = useState<{ bytes: Uint8Array; total: number } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setContent(null);
    setError(null);
    fetchContent(projectId, artifact.id, 0, PREVIEW_BYTES, controller.signal)
      .then(setContent)
      .catch((e: Error) => {
        if (e.name !== 'AbortError') setError(e.message);
      });
    return () => controller.abort();
  }, [projectId, artifact.id]);

  const textual = isTextual(artifact.file_type);
  const subtitle = content
    ? `First ${formatBytes(content.bytes.length)} of ${formatBytes(content.total)}, shown as ${textual ? 'text' : 'hex'}`
    : 'Loading…';
  return (
    <Card title="Preview" subtitle={subtitle}>
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      {content && (
        <pre className="fp-preview fp-mono" tabIndex={0} aria-label={`${artifact.name} preview`}>
          {textual ? decodeText(content.bytes) : hexDump(content.bytes).join('\n')}
        </pre>
      )}
    </Card>
  );
}
