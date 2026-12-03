import { useCallback, useEffect, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  FileUploader,
  MessageStrip,
  ProgressBar,
  StepInput,
  Tab,
  TabList,
  TabPanel,
  Table,
  Tabs,
  type TableColumn,
  type UploadContext,
} from '@enterprise-ui/react';
import { api, uploadFirmware, type Artifact, type Job, type Project, type Tool, type ViewLocation } from '../lib/api';
import type { OpenRequest } from '../lib/navigation';
import { ConfigWebView, FindingsView, SearchView, YaraRulesView } from '../intel/ProjectIntel';
import { GraphView } from '../intel/GraphView';
import { formatBytes, formatOffset, formatTime } from '../lib/format';
import { useProjectJobs } from '../lib/useJobs';
import { FilesystemExplorer } from '../discovery/FilesystemExplorer';
import { StructureView } from '../discovery/StructureView';
import { ArtifactAnalysis } from '../analysis/ArtifactAnalysis';
import { BinariesView } from '../analysis/BinariesView';
import { AnalysisProvider } from '../analysis/useAnalysis';
import { compareApi, type Comparison } from '../compare/compareApi';
import { comparisonHref } from '../compare/ComparisonsPage';
import { ComponentsView } from '../sbom/ComponentsView';
import { ReportsView } from '../sbom/ReportsView';

interface Props {
  projectId: string;
}

const DEFAULT_DEPTH = 8;

export function ProjectWorkspace({ projectId }: Props) {
  const [project, setProject] = useState<Project | null>(null);
  const [firmware, setFirmware] = useState<Artifact | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState('overview');
  // Bumped when hashing or discovery finishes, so views that cache discovery results reload.
  const [version, setVersion] = useState(0);
  // Bumped when an analysis job finishes, so analysis views reload without resetting the file tree.
  const [analysisVersion, setAnalysisVersion] = useState(0);
  const [focus, setFocus] = useState<OpenRequest | null>(null);
  const [componentFocus, setComponentFocus] = useState<{ componentId: string; nonce: number } | null>(null);

  const refresh = useCallback(async () => {
    try {
      const p = await api.getProject(projectId);
      setProject(p);
      setFirmware(p.firmware_artifact_id ? (await api.getArtifact(projectId, p.firmware_artifact_id)).artifact : null);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [projectId]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const jobs = useProjectJobs(projectId, (job) => {
    void refresh();
    if (job.tool.startsWith('analyze-') || job.tool === 'build-inventory') setAnalysisVersion((v) => v + 1);
    else if (!job.tool.startsWith('compare-') && job.tool !== 'export-archive') setVersion((v) => v + 1);
  });

  // Every "open this artifact" link (findings, search, graph, binaries) lands in the Files tab, at the view the link names.
  const openInFiles = useCallback((artifactId: string, location?: ViewLocation | null) => {
    // Vulnerability findings point at a component, not at a place in the file.
    if (location?.view === 'components' && location.component_id) {
      setComponentFocus({ componentId: location.component_id, nonce: Date.now() });
      setTab('components');
      return;
    }
    setFocus({ id: artifactId, nonce: Date.now(), location: location ?? null });
    setTab('files');
  }, []);

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!project) return <p>Loading project…</p>;

  const discovering = jobs.some((j) => j.tool === 'discover-firmware' && (j.status === 'queued' || j.status === 'running'));

  return (
    <AnalysisProvider jobs={jobs} version={analysisVersion}>
    <div className="fp-stack">
      <Card title={project.name} subtitle={project.description || 'Firmware project'}>
        <p>Created {formatTime(project.created_at)}</p>
      </Card>

      {!firmware ? (
        <>
          <Card title="Upload firmware" subtitle="The original image is stored read-only and is never modified.">
            <FileUploader
              label="Firmware image"
              multiple={false}
              maxFileSize={512 * 1024 * 1024}
              upload={(file: File, context: UploadContext) => uploadFirmware(projectId, file, context).then(() => refresh())}
            />
          </Card>
          <JobsPanel jobs={jobs} />
        </>
      ) : (
        <Tabs value={tab} onValueChange={setTab} activation="manual">
          <TabList aria-label="Project views">
            <Tab value="overview">Overview</Tab>
            <Tab value="structure">Structure</Tab>
            <Tab value="files" count={firmware.details.summary?.artifacts}>
              Files
            </Tab>
            <Tab value="binary">Binary analysis</Tab>
            <Tab value="binaries">Binaries</Tab>
            <Tab value="findings">Findings</Tab>
            <Tab value="search">Search</Tab>
            <Tab value="graph">Graph</Tab>
            <Tab value="configweb">Config &amp; web</Tab>
            <Tab value="yara">YARA</Tab>
            <Tab value="components">Components &amp; CVEs</Tab>
            <Tab value="reports">Reports &amp; export</Tab>
            <Tab value="artifacts">Artifacts</Tab>
          </TabList>
          <TabPanel value="overview">
            <div className="fp-stack">
              <FirmwareSummary firmware={firmware} />
              <DiscoveryControls projectId={projectId} firmware={firmware} running={discovering} />
              <CompareCard projectId={projectId} />
              <JobsPanel jobs={jobs} />
            </div>
          </TabPanel>
          <TabPanel value="structure">
            <StructureView projectId={projectId} firmware={firmware} version={version} />
          </TabPanel>
          <TabPanel value="files">
            <FilesystemExplorer projectId={projectId} firmware={firmware} version={version} focus={focus} />
          </TabPanel>
          <TabPanel value="binary">
            {tab === 'binary' && (
              <ArtifactAnalysis
                projectId={projectId}
                artifact={firmware}
                detailsLabel="Summary"
                onOpenArtifact={openInFiles}
                details={<FirmwareSummary firmware={firmware} />}
              />
            )}
          </TabPanel>
          <TabPanel value="binaries">
            {tab === 'binaries' && <BinariesView projectId={projectId} onOpen={openInFiles} />}
          </TabPanel>
          <TabPanel value="findings">{tab === 'findings' && <FindingsView projectId={projectId} onOpen={openInFiles} />}</TabPanel>
          <TabPanel value="search">
            <SearchView projectId={projectId} onOpen={openInFiles} />
          </TabPanel>
          <TabPanel value="graph">{tab === 'graph' && <GraphView projectId={projectId} onOpen={openInFiles} />}</TabPanel>
          <TabPanel value="configweb">{tab === 'configweb' && <ConfigWebView projectId={projectId} onOpen={openInFiles} />}</TabPanel>
          <TabPanel value="yara">{tab === 'yara' && <YaraRulesView projectId={projectId} firmwareId={firmware.id} />}</TabPanel>
          <TabPanel value="components">
            {tab === 'components' && <ComponentsView projectId={projectId} onOpen={openInFiles} focus={componentFocus} />}
          </TabPanel>
          <TabPanel value="reports">{tab === 'reports' && <ReportsView projectId={projectId} />}</TabPanel>
          <TabPanel value="artifacts">
            <ArtifactsTab projectId={projectId} version={version} />
          </TabPanel>
        </Tabs>
      )}
    </div>
    </AnalysisProvider>
  );
}

/** Firmware diff (spec section 23): comparisons this project is part of, and a link to start one. */
function CompareCard({ projectId }: { projectId: string }) {
  const [items, setItems] = useState<Comparison[] | null>(null);
  useEffect(() => {
    compareApi.list(projectId).then(setItems, () => setItems([]));
  }, [projectId]);
  return (
    <Card title="Compare" subtitle="Diff this firmware against another version: files, functions, binary regions, strings, configuration and findings">
      <div className="fp-stack">
        {items && items.length > 0 && (
          <ul className="fp-change-list">
            {items.slice(0, 5).map((c) => (
              <li key={c.id}>
                <a className="fp-link" href={comparisonHref(c.id)}>
                  {c.name}
                </a>{' '}
                <span className="fp-hint">{c.status === 'complete' ? `+${c.summary.files_added ?? 0} −${c.summary.files_removed ?? 0} ~${c.summary.files_modified ?? 0} files` : c.status}</span>
              </li>
            ))}
          </ul>
        )}
        <div>
          <Button size="sm" variant="secondary" onClick={() => (window.location.hash = `#/compare?base=${encodeURIComponent(projectId)}`)}>
            Compare with another version
          </Button>
        </div>
      </div>
    </Card>
  );
}

function FirmwareSummary({ firmware }: { firmware: Artifact }) {
  const summary = firmware.details.summary;
  const detected = firmware.details.detected ?? [];
  const warnings = firmware.details.warnings ?? [];
  return (
    <Card title={firmware.name} subtitle="Firmware image">
      {firmware.hashes == null && <MessageStrip tone="information">Hashing is in progress. Digests appear when the job completes.</MessageStrip>}
      <dl className="fp-facts">
        <dt>Size</dt>
        <dd>{formatBytes(firmware.size)}</dd>
        <dt>Detected</dt>
        <dd>
          {detected.length === 0 ? (
            summary ? 'No known structures' : '—'
          ) : (
            <span className="fp-tags">
              {detected.map((label) => (
                <Badge key={label} tone="information">
                  {label}
                </Badge>
              ))}
            </span>
          )}
        </dd>
        <dt>Architecture</dt>
        <dd>{firmware.architecture ?? '—'}</dd>
        <dt>Artifacts</dt>
        <dd>
          {summary
            ? `${summary.artifacts.toLocaleString()} from ${summary.extractions.toLocaleString()} extractions (${formatBytes(summary.bytes_stored)} stored, depth limit ${summary.max_depth})`
            : '—'}
        </dd>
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
      {warnings.length > 0 && (
        <MessageStrip tone="warning">
          Discovery stopped short in places: {warnings.slice(0, 3).join('; ')}
          {warnings.length > 3 ? ` (and ${warnings.length - 3} more)` : ''}
        </MessageStrip>
      )}
    </Card>
  );
}

function DiscoveryControls({ projectId, firmware, running }: { projectId: string; firmware: Artifact; running: boolean }) {
  const [depth, setDepth] = useState<number | null>(firmware.details.summary?.max_depth ?? DEFAULT_DEPTH);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tools, setTools] = useState<Tool[]>([]);

  useEffect(() => {
    api.listTools().then(setTools).catch(() => setTools([]));
  }, []);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.startDiscovery(projectId, depth ?? DEFAULT_DEPTH);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Discovery" subtitle="Signature scan, structure detection and recursive extraction">
      <div className="fp-stack">
        <div className="fp-form-row">
          <StepInput label="Maximum extraction depth" min={0} max={32} value={depth} onChange={setDepth} />
          <Button variant="primary" onClick={run} loading={busy} disabled={running || firmware.hashes == null}>
            {running ? 'Discovery running…' : firmware.details.summary ? 'Run discovery again' : 'Run discovery'}
          </Button>
        </div>
        <p className="fp-hint">Running again replaces the earlier results. The original image is never modified.</p>
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        {tools.length > 0 && (
          <ul className="fp-tools" aria-label="Analysis tools">
            {tools.map((tool) => (
              <li key={tool.id}>
                <Badge tone={tool.installed ? 'success' : 'neutral'}>{tool.installed ? 'Installed' : 'Not found'}</Badge>{' '}
                <strong>{tool.name}</strong>
                {tool.version ? ` ${tool.version}` : ''}
                {tool.note && !tool.installed ? <span className="fp-hint"> {tool.note}</span> : null}
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}

function JobsPanel({ jobs }: { jobs: Job[] }) {
  return (
    <Card title="Analysis jobs" subtitle="Live progress over WebSocket">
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
              {(job.tool === 'discover-firmware' || job.tool.startsWith('analyze-')) && job.logs.length > 1 && (
                <details>
                  <summary>Log ({job.logs.length} lines)</summary>
                  <pre className="fp-log fp-mono">{job.logs.join('\n')}</pre>
                </details>
              )}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

const ARTIFACT_LIMIT = 1000;

function ArtifactsTab({ projectId, version }: { projectId: string; version: number }) {
  const [artifacts, setArtifacts] = useState<Artifact[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    api
      .listArtifacts(projectId, { limit: ARTIFACT_LIMIT })
      .then((list) => live && setArtifacts(list))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, version]);

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;

  const columns: TableColumn<Artifact>[] = [
    { id: 'path', header: 'Path', rowHeader: true, accessor: 'path', sortable: true, cell: (a) => <span className="fp-mono">{a.path}</span> },
    { id: 'type', header: 'Type', accessor: 'file_type', sortable: true, cell: (a) => a.file_type ?? '—' },
    { id: 'kind', header: 'Kind', accessor: 'kind', sortable: true },
    { id: 'offset', header: 'Offset', accessor: 'offset', sortable: true, cell: (a) => formatOffset(a.offset) },
    { id: 'size', header: 'Size', accessor: 'size', sortable: true, cell: (a) => formatBytes(a.size), align: 'end' },
    { id: 'depth', header: 'Depth', accessor: 'depth', sortable: true },
    { id: 'arch', header: 'Architecture', cell: (a) => a.architecture ?? '—' },
    { id: 'detection', header: 'Detected as', wrap: true, cell: (a) => a.detection ?? '—' },
  ];

  return (
    <Card
      title="Artifacts"
      subtitle={
        artifacts == null
          ? 'Loading…'
          : artifacts.length >= ARTIFACT_LIMIT
            ? `First ${ARTIFACT_LIMIT.toLocaleString()} artifacts. Use the Files tab to browse everything.`
            : `${artifacts.length} artifacts in this project`
      }
    >
      <Table
        columns={columns}
        data={artifacts ?? []}
        loading={artifacts == null}
        getRowId={(a) => a.id}
        caption="Artifacts"
        responsive="stack"
        maxHeight={640}
        virtualization={artifacts && artifacts.length > 200 ? { rowHeight: 40, height: 640 } : undefined}
      />
    </Card>
  );
}
