import { useCallback, useEffect, useState } from 'react';
import {
  Badge,
  Button,
  Card,
  DescriptionList,
  EmptyState,
  FileUploader,
  MessageStrip,
  SearchField,
  SegmentedButton,
  Switch,
  Table,
  type TableColumn,
  type UploadContext,
} from '@enterprise-ui/react';
import { formatTime } from '../lib/format';
import type { OpenArtifact } from '../lib/navigation';
import { useAnalysisContext } from '../analysis/useAnalysis';
import {
  CVSS_SEVERITIES,
  METHOD_LABELS,
  cvssTone,
  nvdUrl,
  phase9Api,
  phase9Urls,
  type Component,
  type ComponentDetail,
  type ComponentPage,
  type Feed,
  type Inventory,
  type Match,
  type MatchPage,
} from '../lib/phase9Api';

interface Props {
  projectId: string;
  onOpen: OpenArtifact;
  /** A component to show, from a vulnerability finding. */
  focus?: { componentId: string; nonce: number } | null;
}

const MAX_FEED_BYTES = 1024 * 1024 * 1024;

export function CvssBadge({ severity, score }: { severity: string | null; score?: number | null }) {
  if (!severity && score == null) return <Badge tone="neutral">No score</Badge>;
  const label = `${severity ? severity.charAt(0) + severity.slice(1).toLowerCase() : 'Score'}${score != null ? ` ${score.toFixed(1)}` : ''}`;
  return <Badge tone={cvssTone(severity)}>{label}</Badge>;
}

/**
 * Phase 9: the software components found in the firmware, the SBOM downloads, the imported vulnerability feeds
 * and the CVEs matched to components.
 */
export function ComponentsView({ projectId, onOpen, focus }: Props) {
  const { version, jobs } = useAnalysisContext();
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const [feeds, setFeeds] = useState<Feed[] | null>(null);
  const [reload, setReload] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(focus?.componentId ?? null);

  useEffect(() => {
    if (focus) setSelected(focus.componentId);
  }, [focus]);

  const building = jobs.some((j) => j.tool === 'build-inventory' && (j.status === 'queued' || j.status === 'running'));
  const inventoryDone = jobs.filter((j) => j.tool === 'build-inventory' && j.status === 'complete').length;

  useEffect(() => {
    let live = true;
    Promise.all([phase9Api.inventory(projectId), phase9Api.feeds()])
      .then(([inv, f]) => live && (setInventory(inv), setFeeds(f), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, version, inventoryDone, reload]);

  const refresh = useCallback(() => setReload((n) => n + 1), []);

  const build = async () => {
    setError(null);
    try {
      await phase9Api.buildInventory(projectId);
      refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <div className="fp-stack">
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      <InventoryCard projectId={projectId} inventory={inventory} building={building || !!inventory?.job} onBuild={build} />
      {inventory?.built_at ? (
        <>
          <MatchesCard projectId={projectId} inventory={inventory} reload={reload + inventoryDone} onSelect={setSelected} />
          <ComponentsCard projectId={projectId} reload={reload + inventoryDone} selected={selected} onSelect={setSelected} />
          {selected && <ComponentPanel projectId={projectId} componentId={selected} reload={reload + inventoryDone} onOpen={onOpen} onClose={() => setSelected(null)} />}
        </>
      ) : null}
      <FeedsCard feeds={feeds} onChange={refresh} />
    </div>
  );
}

function InventoryCard({ projectId, inventory, building, onBuild }: { projectId: string; inventory: Inventory | null; building: boolean; onBuild: () => void }) {
  const s = inventory?.summary ?? {};
  return (
    <Card title="Software components" subtitle="Programs and libraries found from version strings, file names, package databases and release files">
      <div className="fp-stack">
        {inventory == null ? (
          <p>Loading…</p>
        ) : inventory.built_at ? (
          <DescriptionList
            columns={3}
            items={[
              { term: 'Components', description: (s.components ?? 0).toLocaleString() },
              { term: 'With a CPE name', description: (s.with_cpe ?? 0).toLocaleString() },
              { term: 'Files scanned', description: `${(s.scanned ?? 0).toLocaleString()}${s.scan_failed ? ` (${s.scan_failed} failed)` : ''}` },
              { term: 'Vulnerabilities', description: inventory.feeds ? `${(s.vulnerabilities ?? 0).toLocaleString()} CVEs, ${(s.matches ?? 0).toLocaleString()} matches` : 'No feed imported' },
              { term: 'Built', description: formatTime(inventory.built_at) },
              { term: 'Matched', description: inventory.matched_at ? formatTime(inventory.matched_at) : '—' },
            ]}
          />
        ) : (
          <MessageStrip tone="information">The inventory is built after analysis finishes. You can also build it now.</MessageStrip>
        )}
        <div className="fp-form-row">
          <Button variant="primary" size="sm" onClick={onBuild} loading={building} disabled={building}>
            {building ? 'Building inventory…' : inventory?.built_at ? 'Rebuild inventory' : 'Build inventory'}
          </Button>
          {inventory?.built_at ? (
            <>
              <a className="fp-link" href={phase9Urls.sbom(projectId, 'cyclonedx')} download>
                Download CycloneDX SBOM
              </a>
              <a className="fp-link" href={phase9Urls.sbom(projectId, 'spdx')} download>
                Download SPDX SBOM
              </a>
            </>
          ) : null}
        </div>
      </div>
    </Card>
  );
}

function MatchesCard({ projectId, inventory, reload, onSelect }: { projectId: string; inventory: Inventory; reload: number; onSelect: (id: string) => void }) {
  const [severity, setSeverity] = useState<string[]>([]);
  const [data, setData] = useState<MatchPage | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!inventory.feeds) return;
    let live = true;
    phase9Api
      .matches(projectId, { severity: severity.length === 1 ? severity[0] : undefined, limit: 1000 })
      .then((d) => live && (setData(d), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, severity, reload, inventory.feeds]);

  if (!inventory.feeds) {
    return (
      <Card title="Vulnerabilities" subtitle="CVEs matched to components by CPE name and version">
        <MessageStrip tone="information">Import an NVD JSON feed below to match these components against known CVEs. Matching runs offline.</MessageStrip>
      </Card>
    );
  }
  const items = (data?.items ?? []).filter((m) => severity.length <= 1 || severity.includes((m.vulnerability.severity ?? 'UNKNOWN').toUpperCase()));
  const columns: TableColumn<Match>[] = [
    {
      id: 'cve',
      header: 'CVE',
      rowHeader: true,
      cell: (m) => (
        <a className="fp-link fp-mono" href={nvdUrl(m.vulnerability.cve)} target="_blank" rel="noreferrer noopener">
          {m.vulnerability.cve}
        </a>
      ),
    },
    { id: 'severity', header: 'Severity', cell: (m) => <CvssBadge severity={m.vulnerability.severity} score={m.vulnerability.score} /> },
    {
      id: 'component',
      header: 'Component',
      cell: (m) => (
        <button type="button" className="fp-link" onClick={() => onSelect(m.component_id)}>
          {m.component} {m.version}
        </button>
      ),
    },
    { id: 'range', header: 'Affected versions', cell: (m) => <span className="fp-mono">{m.range}</span> },
    { id: 'summary', header: 'Summary', wrap: true, cell: (m) => m.vulnerability.summary },
  ];
  const counts = data?.by_severity ?? {};
  return (
    <Card title="Vulnerabilities" subtitle={data ? `${data.total.toLocaleString()} matches. A match means the version is in an affected range; check the advisory before acting.` : 'Loading…'}>
      <div className="fp-stack">
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        <SegmentedButton
          aria-label="Severity"
          size="sm"
          selectionMode="multiple"
          value={severity}
          onChange={(v) => setSeverity(v as string[])}
          items={CVSS_SEVERITIES.map((s) => ({ value: s, label: `${s.charAt(0) + s.slice(1).toLowerCase()} (${(counts[s] ?? 0).toLocaleString()})` }))}
        />
        {data && data.total === 0 ? (
          <EmptyState title="No matches" description="No component version is in an affected range of the imported feeds." headingLevel={3} size="sm" />
        ) : (
          <Table columns={columns} data={items} loading={data == null} getRowId={(m) => `${m.component_id}:${m.vulnerability.cve}`} caption="Vulnerability matches" responsive="stack" maxHeight={480} />
        )}
      </div>
    </Card>
  );
}

function ComponentsCard({ projectId, reload, selected, onSelect }: { projectId: string; reload: number; selected: string | null; onSelect: (id: string) => void }) {
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [vulnerable, setVulnerable] = useState(false);
  const [data, setData] = useState<ComponentPage | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    phase9Api
      .components(projectId, { q: query || undefined, vulnerable, limit: 2000 })
      .then((d) => live && (setData(d), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, query, vulnerable, reload]);

  const columns: TableColumn<Component>[] = [
    {
      id: 'name',
      header: 'Component',
      rowHeader: true,
      sortable: true,
      accessor: 'name',
      cell: (c) => (
        <button type="button" className="fp-link" aria-current={c.id === selected ? 'true' : undefined} onClick={() => onSelect(c.id)}>
          {c.name}
        </button>
      ),
    },
    { id: 'version', header: 'Version', accessor: 'version', cell: (c) => <span className="fp-mono">{c.version || '—'}</span> },
    { id: 'kind', header: 'Type', accessor: 'kind', sortable: true },
    {
      id: 'cves',
      header: 'CVEs',
      accessor: 'vulnerabilities',
      sortable: true,
      cell: (c) => (c.vulnerabilities ? <Badge tone={cvssTone(c.max_severity)}>{c.vulnerabilities}</Badge> : '—'),
    },
    { id: 'confidence', header: 'Confidence', accessor: 'confidence' },
    { id: 'found', header: 'Found by', wrap: true, cell: (c) => c.methods.map((m) => METHOD_LABELS[m] ?? m).join(', ') },
    { id: 'licenses', header: 'Licences', wrap: true, cell: (c) => c.licenses.join(', ') || '—' },
  ];
  return (
    <Card title="Components" subtitle={data ? `${data.total.toLocaleString()} components` : 'Loading…'}>
      <div className="fp-stack">
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        <div className="fp-form-row">
          <SearchField label="Search components" size="sm" value={q} onChange={setQ} onSearch={(v) => setQuery(v.trim())} onClear={() => (setQ(''), setQuery(''))} />
          <Switch label="Only with CVEs" checked={vulnerable} onChange={setVulnerable} />
        </div>
        {data && data.total === 0 ? (
          <EmptyState title="No components" description="Nothing with a known version was found, or nothing matches the search." headingLevel={3} size="sm" />
        ) : (
          <Table columns={columns} data={data?.items ?? []} loading={data == null} getRowId={(c) => c.id} caption="Components" responsive="stack" maxHeight={560} />
        )}
      </div>
    </Card>
  );
}

function ComponentPanel({ projectId, componentId, reload, onOpen, onClose }: { projectId: string; componentId: string; reload: number; onOpen: OpenArtifact; onClose: () => void }) {
  const [detail, setDetail] = useState<ComponentDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    setDetail(null);
    phase9Api
      .component(projectId, componentId)
      .then((d) => live && (setDetail(d), setError(null)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, componentId, reload]);

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;
  if (!detail) return <p>Loading component…</p>;
  const c = detail.component;
  return (
    <Card title={`${c.name} ${c.version}`.trim()} subtitle={`${c.kind}, ${c.confidence} confidence`}>
      <div className="fp-stack">
        <DescriptionList
          columns={2}
          items={[
            { term: 'CPE', description: <span className="fp-mono">{c.cpe ?? 'None (no known CPE product)'}</span>, span: 'full' },
            { term: 'Package URL', description: <span className="fp-mono">{c.purl}</span>, span: 'full' },
            { term: 'Licences', description: c.licenses.join(', ') || '—' },
            { term: 'Packages', description: detail.packages.join(', ') || '—' },
            ...(detail.hashes.length ? [{ term: 'File SHA-256', description: <span className="fp-mono">{detail.hashes.join(' ')}</span>, span: 'full' as const }] : []),
          ]}
        />
        <section aria-label="Evidence">
          <h3 className="fp-subheading">Evidence ({detail.evidence_total.toLocaleString()})</h3>
          <ul className="fp-relations">
            {detail.evidence.map((e, i) => (
              <li key={`${e.artifact_id}:${i}`}>
                <Badge>{METHOD_LABELS[e.method] ?? e.method}</Badge>{' '}
                {e.artifact_id ? (
                  <button
                    type="button"
                    className="fp-link fp-mono"
                    onClick={() => onOpen(e.artifact_id!, e.offset != null ? { view: 'hex', offset: e.offset, length: (e.detail ?? '').length || 1 } : { view: 'details' })}
                  >
                    {e.path}
                  </button>
                ) : (
                  <span className="fp-mono">{e.path}</span>
                )}{' '}
                <span className="fp-hint fp-mono">{e.detail}</span>
              </li>
            ))}
          </ul>
        </section>
        <section aria-label="Vulnerabilities">
          <h3 className="fp-subheading">Vulnerabilities ({detail.matches.length})</h3>
          {detail.matches.length === 0 ? (
            <p>No CVE in the imported feeds covers this version.</p>
          ) : (
            <ul className="fp-relations">
              {detail.matches.map((m) => (
                <li key={m.vulnerability.cve}>
                  <CvssBadge severity={m.vulnerability.severity} score={m.vulnerability.score} />{' '}
                  <a className="fp-link fp-mono" href={nvdUrl(m.vulnerability.cve)} target="_blank" rel="noreferrer noopener">
                    {m.vulnerability.cve}
                  </a>{' '}
                  <span className="fp-hint">({m.range})</span> {m.vulnerability.summary}
                </li>
              ))}
            </ul>
          )}
        </section>
        <div>
          <Button size="sm" variant="secondary" onClick={onClose}>
            Close
          </Button>
        </div>
      </div>
    </Card>
  );
}

function FeedsCard({ feeds, onChange }: { feeds: Feed[] | null; onChange: () => void }) {
  const [error, setError] = useState<string | null>(null);
  const remove = async (feed: Feed) => {
    setError(null);
    try {
      await phase9Api.deleteFeed(feed.id);
      onChange();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  return (
    <Card title="Vulnerability feeds" subtitle="NVD JSON feeds (CVE API 2.0 or the 1.1 data feeds, plain or gzip). Shared by every project.">
      <div className="fp-stack">
        {error && <MessageStrip tone="error">{error}</MessageStrip>}
        {feeds && feeds.length > 0 ? (
          <ul className="fp-relations">
            {feeds.map((f) => (
              <li key={f.id}>
                <strong>{f.name}</strong> <span className="fp-hint">{f.format}, imported {formatTime(f.imported_at)}: {f.stored.toLocaleString()} CVEs with CPE data ({f.total.toLocaleString()} entries in the file)</span>{' '}
                <Button size="sm" variant="tertiary" onClick={() => remove(f)}>
                  Remove
                </Button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="fp-hint">
            No feed yet. Download CVE data from the NVD (the CVE API, or the yearly JSON feeds) on a machine with internet access, then import the files here. A newer entry for the same CVE replaces the older one.
          </p>
        )}
        <FileUploader
          label="Import an NVD JSON feed"
          multiple
          maxFileSize={MAX_FEED_BYTES}
          upload={(file: File, context: UploadContext) =>
            phase9Api.importFeed(file, file.name, context.signal).then(() => {
              context.onProgress?.(1);
              onChange();
            })
          }
        />
      </div>
    </Card>
  );
}
