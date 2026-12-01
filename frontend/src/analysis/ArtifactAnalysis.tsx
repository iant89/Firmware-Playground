import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { Tab, TabList, TabPanel, Tabs } from '@enterprise-ui/react';
import type { Artifact, EntropyData } from '../lib/api';
import { viewerFor } from '../lib/binary';
import { CodeView } from './CodeView';
import { ElfView } from './ElfView';
import { EntropyView } from './EntropyView';
import { HexViewer, type HexJump } from './HexViewer';
import { MetadataView } from './MetadataView';
import { StringsView } from './StringsView';
import { useAnalysis } from './useAnalysis';
import { ImageViewer, JsonViewer, SqliteViewer, TextViewer } from './Viewers';

interface Props {
  projectId: string;
  artifact: Artifact;
  /** Content of the first tab (metadata, provenance, relationships). */
  details: ReactNode;
  detailsLabel?: string;
  onOpenArtifact?: (artifactId: string) => void;
}

const VIEWER_LABELS = { json: 'JSON', image: 'Image', sqlite: 'Database', text: 'Text' } as const;
/** File types the code analyzers (Capstone, Ghidra) accept. */
const CODE_TYPES = new Set(['ELF', 'BINARY', 'FIRMWARE']);

/**
 * Every view of one artifact (spec sections 12, 14 to 19, 55): details, a dedicated viewer where one
 * fits, hex, ELF, code (disassembly, decompiled code, functions, symbols, references), strings, entropy and
 * binary metadata. Offsets anywhere open the hex viewer.
 */
export function ArtifactAnalysis({ projectId, artifact, details, detailsLabel = 'Details', onOpenArtifact }: Props) {
  const [tab, setTab] = useState('details');
  const [jump, setJump] = useState<HexJump | null>(null);
  const entropy = useAnalysis<EntropyData>(projectId, artifact.id, 'entropy');

  useEffect(() => {
    setTab('details');
    setJump(null);
  }, [artifact.id]);

  const openHex = useCallback((offset: number, length?: number) => {
    setJump({ offset, length, nonce: Date.now() + Math.random() });
    setTab('hex');
  }, []);

  if (!artifact.has_content) return <>{details}</>;

  const viewer = viewerFor(artifact.file_type, artifact.name);
  const isElf = artifact.file_type === 'ELF';
  const hasCode = CODE_TYPES.has(artifact.file_type ?? '');
  const size = artifact.size ?? 0;

  return (
    <Tabs value={tab} onValueChange={setTab} activation="manual">
      <TabList aria-label={`Views of ${artifact.name}`}>
        <Tab value="details">{detailsLabel}</Tab>
        {viewer && <Tab value="view">{VIEWER_LABELS[viewer]}</Tab>}
        <Tab value="hex">Hex</Tab>
        {isElf && <Tab value="elf">ELF</Tab>}
        {hasCode && <Tab value="code">Code</Tab>}
        <Tab value="strings">Strings</Tab>
        <Tab value="entropy">Entropy</Tab>
        <Tab value="metadata">Metadata</Tab>
      </TabList>
      <TabPanel value="details">{details}</TabPanel>
      {viewer && (
        <TabPanel value="view">
          {tab === 'view' && viewer === 'json' && <JsonViewer projectId={projectId} artifactId={artifact.id} name={artifact.name} />}
          {tab === 'view' && viewer === 'image' && <ImageViewer projectId={projectId} artifactId={artifact.id} name={artifact.name} />}
          {tab === 'view' && viewer === 'sqlite' && <SqliteViewer projectId={projectId} artifactId={artifact.id} />}
          {tab === 'view' && viewer === 'text' && <TextViewer projectId={projectId} artifactId={artifact.id} name={artifact.name} />}
        </TabPanel>
      )}
      <TabPanel value="hex">
        {tab === 'hex' && (
          <HexViewer
            projectId={projectId}
            artifactId={artifact.id}
            name={artifact.name}
            size={size}
            jump={jump}
            entropy={entropy.detail?.data ?? null}
            onOpenArtifact={onOpenArtifact}
          />
        )}
      </TabPanel>
      {isElf && <TabPanel value="elf">{tab === 'elf' && <ElfView projectId={projectId} artifactId={artifact.id} onJump={openHex} />}</TabPanel>}
      {hasCode && <TabPanel value="code">{tab === 'code' && <CodeView projectId={projectId} artifactId={artifact.id} onJumpHex={openHex} />}</TabPanel>}
      <TabPanel value="strings">{tab === 'strings' && <StringsView projectId={projectId} artifactId={artifact.id} onJump={openHex} />}</TabPanel>
      <TabPanel value="entropy">{tab === 'entropy' && <EntropyView projectId={projectId} artifactId={artifact.id} onJump={openHex} />}</TabPanel>
      <TabPanel value="metadata">{tab === 'metadata' && <MetadataView projectId={projectId} artifactId={artifact.id} />}</TabPanel>
    </Tabs>
  );
}
