import { Badge, Card, DescriptionList, Table, type DescriptionListItem } from '@enterprise-ui/react';
import type { MetadataData } from '../lib/api';
import { formatBytes } from '../lib/format';
import { AnalysisGate } from './AnalysisGate';
import { useAnalysis } from './useAnalysis';

const CONFIDENCE_TONE = { high: 'success', medium: 'information', low: 'warning', none: 'neutral' } as const;

/** Binary metadata: what the file is, which CPU it targets and how sure that is, plus byte statistics. */
export function MetadataView({ projectId, artifactId }: { projectId: string; artifactId: string }) {
  const state = useAnalysis<MetadataData>(projectId, artifactId, 'binary-metadata');
  return (
    <AnalysisGate state={state} title="Binary metadata" description="Identifies the format, detects the CPU architecture from headers or code, and measures the bytes.">
      {(data) => <MetadataResult data={data} />}
    </AnalysisGate>
  );
}

function pct(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

function MetadataResult({ data }: { data: MetadataData }) {
  const arch = data.architecture;
  const items: DescriptionListItem[] = [
    { term: 'Identified as', description: data.identified?.description ?? data.identified?.error ?? 'No known format at offset 0', span: 'full' },
    { term: 'Size', description: formatBytes(data.size) },
    { term: 'Magic bytes', description: <span className="fp-mono">{data.magic || '—'}</span> },
    { term: 'Architecture', description: arch.architecture ?? 'Unknown' },
    {
      term: 'Confidence',
      description: (
        <>
          <Badge tone={CONFIDENCE_TONE[arch.confidence as keyof typeof CONFIDENCE_TONE] ?? 'neutral'}>{arch.confidence}</Badge> from {arch.method}
        </>
      ),
    },
    { term: 'Endianness', description: arch.endianness ?? '—' },
    { term: 'Bits', description: arch.bits ? String(arch.bits) : '—' },
    { term: 'Entropy', description: `${data.bytes.entropy.toFixed(3)} bits/byte` },
    { term: 'Distinct byte values', description: String(data.bytes.distinct_bytes) },
    { term: 'Printable', description: pct(data.bytes.printable_fraction) },
    { term: 'Zero bytes', description: pct(data.bytes.zero_fraction) },
    { term: '0xFF bytes', description: pct(data.bytes.ff_fraction) },
  ];
  if (arch.note) items.push({ term: 'Note', description: arch.note, span: 'full' });
  if (data.image) {
    items.push({ term: 'Image', description: `${data.image.format}${data.image.width ? `, ${data.image.width} × ${data.image.height} px` : ''}` });
  }
  if (data.sqlite) {
    items.push({ term: 'SQLite', description: `${data.sqlite.pages} pages of ${data.sqlite.page_size} bytes, ${data.sqlite.text_encoding}, written by ${data.sqlite.sqlite_version}` });
  }
  if (data.pe) {
    items.push({ term: 'PE machine', description: data.pe.machine });
    items.push({ term: 'PE subsystem', description: data.pe.subsystem });
    items.push({ term: 'PE entry point', description: <span className="fp-mono">{data.pe.entry_point}</span> });
    items.push({ term: 'PE timestamp', description: new Date(data.pe.timestamp * 1000).toISOString() });
    items.push({ term: 'PE imports', description: data.pe.imports.join(', ') || '—', span: 'full' });
  }
  return (
    <div className="fp-stack">
      <Card title="Binary metadata">
        <DescriptionList items={items} columns={2} />
      </Card>
      {arch.candidates.length > 0 && (
        <Card title="Architecture candidates" subtitle="Instruction idioms per 64 KiB of code. The leader must be well ahead to count.">
          <Table
            caption="Architecture candidates"
            responsive="stack"
            data={arch.candidates}
            getRowId={(c) => c.architecture}
            columns={[
              { id: 'arch', header: 'Architecture', rowHeader: true, cell: (c) => c.architecture },
              { id: 'score', header: 'Score', align: 'end', cell: (c) => c.score.toFixed(1) },
              { id: 'matches', header: 'Matches', align: 'end', cell: (c) => c.matches.toLocaleString() },
            ]}
          />
        </Card>
      )}
    </div>
  );
}
