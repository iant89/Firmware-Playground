import { useCallback, useEffect, useState } from 'react';
import {
  Card,
  FileUploader,
  MessageStrip,
  ProgressBar,
  Table,
  type TableColumn,
  type UploadContext,
} from '@enterprise-ui/react';
import { api, uploadFirmware, type Artifact, type Job, type Project } from '../lib/api';
import { formatBytes, formatOffset, formatTime } from '../lib/format';
import { useProjectJobs } from '../lib/useJobs';

interface Props {
  projectId: string;
}

export function ProjectWorkspace({ projectId }: Props) {
  const [project, setProject] = useState<Project | null>(null);
  const [artifacts, setArtifacts] = useState<Artifact[]>([]);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [p, a] = await Promise.all([api.getProject(projectId), api.listArtifacts(projectId)]);
      setProject(p);
      setArtifacts(a);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [projectId]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  // A finished job may have created artifacts, so reload the list.
  const jobs = useProjectJobs(projectId, () => {
    void refresh();
  });

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!project) return <p>Loading project…</p>;

  const firmware = artifacts.find((a) => a.id === project.firmware_artifact_id) ?? null;

  return (
    <div className="fp-stack">
      <Card title={project.name} subtitle={project.description || 'Firmware project'}>
        <p>Created {formatTime(project.created_at)}</p>
      </Card>

      {firmware ? (
        <FirmwareSummary firmware={firmware} />
      ) : (
        <Card title="Upload firmware" subtitle="The original image is stored read-only and is never modified.">
          <FileUploader
            label="Firmware image"
            multiple={false}
            maxFileSize={512 * 1024 * 1024}
            upload={(file: File, context: UploadContext) =>
              uploadFirmware(projectId, file, context).then(() => refresh())
            }
          />
        </Card>
      )}

      <JobsPanel jobs={jobs} />

      <Card title="Artifacts" subtitle={`${artifacts.length} artifacts in this project`}>
        <ArtifactTable artifacts={artifacts} />
      </Card>
    </div>
  );
}

function FirmwareSummary({ firmware }: { firmware: Artifact }) {
  return (
    <Card title={firmware.name} subtitle="Firmware image">
      {firmware.hashes == null && <MessageStrip tone="information">Hashing is in progress. Digests appear when the job completes.</MessageStrip>}
      <dl className="fp-facts">
        <dt>Size</dt>
        <dd>{formatBytes(firmware.size)}</dd>
        <dt>MIME type</dt>
        <dd>{firmware.mime ?? '—'}</dd>
        <dt>Entropy</dt>
        <dd>{firmware.entropy == null ? '—' : `${firmware.entropy.toFixed(3)} bits/byte`}</dd>
        <dt>MD5</dt>
        <dd className="fp-mono">{firmware.hashes?.md5 ?? '—'}</dd>
        <dt>SHA-1</dt>
        <dd className="fp-mono">{firmware.hashes?.sha1 ?? '—'}</dd>
        <dt>SHA-256</dt>
        <dd className="fp-mono">{firmware.hashes?.sha256 ?? '—'}</dd>
        <dt>Analysis</dt>
        <dd>{firmware.analysis_status}</dd>
      </dl>
    </Card>
  );
}

function JobsPanel({ jobs }: { jobs: Job[] }) {
  return (
    <Card
      title="Analysis jobs"
      subtitle="Live progress over WebSocket"
    >
      {jobs.length === 0 ? (
        <p>No jobs yet.</p>
      ) : (
        <ul className="fp-job-list">
          {jobs.map((job) => (
            <li key={job.id}>
              <strong>
                {job.tool} · {job.status}
              </strong>
              <ProgressBar
                value={Math.round(job.progress * 100)}
                max={100}
                label={job.status === 'failed' ? 'Failed' : 'Progress'}
                aria-label={`${job.tool} progress`}
              />
              {job.output && <span>{job.output}</span>}
              {job.error && <MessageStrip tone="error">{job.error}</MessageStrip>}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function ArtifactTable({ artifacts }: { artifacts: Artifact[] }) {
  if (artifacts.length === 0) return <p>No artifacts yet. Upload firmware to start.</p>;

  const columns: TableColumn<Artifact>[] = [
    { id: 'name', header: 'Name', rowHeader: true, accessor: 'name', sortable: true, cell: (a) => <span className="fp-mono">{a.name}</span> },
    { id: 'kind', header: 'Type', accessor: 'kind', sortable: true },
    { id: 'offset', header: 'Offset', cell: (a) => formatOffset(a.offset), accessor: 'offset', sortable: true },
    { id: 'size', header: 'Size', cell: (a) => formatBytes(a.size), align: 'end' },
    { id: 'arch', header: 'Architecture', cell: (a) => a.architecture ?? '—' },
    { id: 'detection', header: 'Detected by', cell: (a) => a.detection ?? '—' },
    { id: 'status', header: 'Status', accessor: 'analysis_status' },
  ];

  return <Table columns={columns} data={artifacts} getRowId={(a) => a.id} caption="Artifacts" />;
}
