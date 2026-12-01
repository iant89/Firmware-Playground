import { useEffect, useState } from 'react';
import { Badge, Card, MessageStrip, ProportionBar, Table, type TableColumn } from '@enterprise-ui/react';
import { api, type Artifact, type Extraction, type LayoutRegion, type SignatureHit } from '../lib/api';
import { extractionTone } from '../lib/artifacts';
import { formatBytes, formatOffset } from '../lib/format';

interface Props {
  projectId: string;
  firmware: Artifact;
  version: number;
}

/** Firmware structure detection: the layout of the image, every signature hit, and the extraction log. */
export function StructureView({ projectId, firmware, version }: Props) {
  const [hits, setHits] = useState<SignatureHit[]>([]);
  const [extractions, setExtractions] = useState<Extraction[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    Promise.all([api.listSignatureHits(projectId), api.listExtractions(projectId)])
      .then(([h, e]) => {
        if (!live) return;
        setHits(h);
        setExtractions(e);
      })
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, version]);

  const layout = firmware.details.layout;
  const regions = layout?.regions ?? [];

  const regionColumns: TableColumn<LayoutRegion>[] = [
    { id: 'offset', header: 'Offset', rowHeader: true, cell: (r) => <span className="fp-mono">{formatOffset(r.offset)}</span> },
    { id: 'end', header: 'End', cell: (r) => <span className="fp-mono">{formatOffset(r.offset + r.size)}</span> },
    { id: 'size', header: 'Size', cell: (r) => formatBytes(r.size), align: 'end', minWidth: 90 },
    { id: 'kind', header: 'Region', cell: (r) => <Badge tone={r.kind === 'structure' ? 'information' : 'neutral'}>{r.kind}</Badge> },
    {
      id: 'what',
      header: 'Contents',
      wrap: true,
      cell: (r) => (r.kind === 'structure' ? `${r.description}${r.size_known === false ? ' (size estimated)' : ''}` : r.kind === 'padding' ? 'Erased flash or zero fill' : 'Unidentified data'),
    },
  ];

  const hitColumns: TableColumn<SignatureHit>[] = [
    { id: 'offset', header: 'Offset', rowHeader: true, accessor: 'offset', sortable: true, cell: (h) => <span className="fp-mono">{formatOffset(h.offset)}</span> },
    { id: 'label', header: 'Signature', accessor: 'label', sortable: true },
    { id: 'description', header: 'Description', wrap: true, accessor: 'description' },
    { id: 'size', header: 'Size', cell: (h) => formatBytes(h.size), align: 'end', minWidth: 90 },
    { id: 'confidence', header: 'Confidence', accessor: 'confidence' },
    { id: 'provider', header: 'Source', accessor: 'provider', sortable: true },
  ];

  const extractionColumns: TableColumn<Extraction>[] = [
    { id: 'format', header: 'Operation', rowHeader: true, cell: (e) => (e.format === 'carve' ? 'carve' : e.format) },
    { id: 'tool', header: 'Tool', cell: (e) => `${e.tool}${e.tool_version ? ` ${e.tool_version}` : ''}`, wrap: true },
    { id: 'offset', header: 'Source offset', cell: (e) => <span className="fp-mono">{formatOffset(e.source_offset)}</span> },
    { id: 'size', header: 'Source size', cell: (e) => formatBytes(e.source_size), align: 'end', minWidth: 90 },
    { id: 'depth', header: 'Depth', accessor: 'depth', sortable: true },
    { id: 'count', header: 'Artifacts', accessor: 'generated_count', sortable: true, align: 'end' },
    { id: 'status', header: 'Status', cell: (e) => <Badge tone={extractionTone(e.status)}>{e.status}</Badge> },
    { id: 'error', header: 'Message', wrap: true, cell: (e) => e.error ?? '' },
  ];

  if (error) return <MessageStrip tone="error">{error}</MessageStrip>;

  return (
    <div className="fp-stack">
      <Card title="Firmware layout" subtitle={layout ? `${regions.length} regions over ${formatBytes(layout.size)}` : 'Not analysed yet'}>
        {regions.length > 0 && (
          <ProportionBar
            label="Firmware layout by region"
            showLegend={false}
            segments={regions.map((r) => ({
              label: `${formatOffset(r.offset)} ${r.label ?? r.kind}`,
              value: Math.max(r.size, 1),
              tone: r.kind === 'structure' ? 'information' : r.kind === 'unknown' ? 'warning' : 'neutral',
            }))}
            formatValue={(v) => formatBytes(v)}
          />
        )}
        <Table columns={regionColumns} data={regions} getRowId={(r) => String(r.offset)} caption="Regions" responsive="stack" emptyState="No regions" />
      </Card>

      <Card title="Signature hits" subtitle="Validated signatures in the firmware image, from the built-in engine and Binwalk when installed">
        <Table columns={hitColumns} data={hits} getRowId={(h) => String(h.id)} caption="Signature hits" responsive="stack" maxHeight={480} emptyState="No signatures found" />
      </Card>

      <Card title="Extractions" subtitle="Every carve and extraction, with the tool and version that ran it">
        <Table columns={extractionColumns} data={extractions} getRowId={(e) => e.id} caption="Extractions" responsive="stack" maxHeight={480} emptyState="No extractions yet" />
      </Card>
    </div>
  );
}
