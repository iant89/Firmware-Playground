import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { Tab, TabList, TabPanel, Tabs } from '@enterprise-ui/react';
import type { Artifact, EntropyData, ViewLocation } from '../lib/api';
import { viewerFor } from '../lib/binary';
import { hexAddress, tabFor } from '../lib/navigation';
import { ArtifactFindings, ConfigView, WebView, YaraMatches } from '../intel/ArtifactIntel';
import { CodeView, type CodeJump } from './CodeView';
import { ElfView } from './ElfView';
import { EntropyView } from './EntropyView';
import { HexViewer, type HexJump } from './HexViewer';
import { MetadataView } from './MetadataView';
import { StringsView } from './StringsView';
import { useAnalysis } from './useAnalysis';
import { ImageViewer, JsonViewer, SqliteViewer, TextViewer } from './Viewers';
import { ArtifactResearch } from '../research/Research';

interface Props {
  projectId: string;
  artifact: Artifact;
  /** Content of the first tab (metadata, provenance, relationships). */
  details: ReactNode;
  detailsLabel?: string;
  onOpenArtifact?: (artifactId: string) => void;
  /** Open at a place in one of the views (from findings, search or the graph). Changes with `locationNonce`. */
  location?: ViewLocation | null;
  locationNonce?: number;
}

const VIEWER_LABELS = { json: 'JSON', image: 'Image', sqlite: 'Database', text: 'Text' } as const;
/** File types the code analyzers (Capstone, Ghidra) accept. */
const CODE_TYPES = new Set(['ELF', 'BINARY', 'FIRMWARE']);

/**
 * Every view of one artifact (spec sections 12, 14 to 19, 55): details, a dedicated viewer where one
 * fits, hex, ELF, code (disassembly, decompiled code, functions, symbols, references), strings, entropy and
 * binary metadata. Offsets anywhere open the hex viewer.
 */
export function ArtifactAnalysis({ projectId, artifact, details, detailsLabel = 'Details', onOpenArtifact, location, locationNonce }: Props) {
  const [tab, setTab] = useState('details');
  const [jump, setJump] = useState<HexJump | null>(null);
  const [codeJump, setCodeJump] = useState<CodeJump | null>(null);
  const entropy = useAnalysis<EntropyData>(projectId, artifact.id, 'entropy');

  const viewer = viewerFor(artifact.file_type, artifact.name);
  const isElf = artifact.file_type === 'ELF';
  const hasCode = CODE_TYPES.has(artifact.file_type ?? '');
  const size = artifact.size ?? 0;
  const content = artifact.has_content;
  // Web roots are directories; filesystems hold whole web applications.
  const webCapable = artifact.kind === 'directory' || artifact.file_type === 'FILESYSTEM';
  const container = !artifact.parent_id || artifact.file_type === 'FILESYSTEM' || artifact.file_type === 'ARCHIVE' || artifact.kind === 'carved';
  const tabs = new Set(['details', 'findings']);
  if (content) for (const t of ['hex', 'strings', 'entropy', 'metadata', 'config', 'yara']) tabs.add(t);
  if (content && viewer) tabs.add('view');
  if (content && isElf) tabs.add('elf');
  if (content && isElf) tabs.add('research');
  if (content && hasCode) tabs.add('code');
  if (webCapable) tabs.add('web');

  const openHex = useCallback((offset: number, length?: number) => {
    setJump({ offset, length, nonce: Date.now() + Math.random() });
    setTab('hex');
  }, []);

  const openLocation = useCallback(
    (loc: ViewLocation | null | undefined) => {
      const next = tabFor(loc, (t) => tabs.has(t));
      if (next === 'hex' && loc?.offset != null) setJump({ offset: loc.offset, length: loc.length ?? undefined, nonce: Date.now() + Math.random() });
      const address = hexAddress(loc?.address);
      if (next === 'code' && address) setCodeJump({ address, view: loc?.mode === 'decompiled' ? 'decompiled' : 'listing', nonce: Date.now() + Math.random() });
      setTab(next);
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [artifact.id, content, isElf, hasCode, webCapable, viewer],
  );

  useEffect(() => {
    setJump(null);
    setCodeJump(null);
    if (location) openLocation(location);
    else setTab('details');
    // A new artifact or a new location request moves the view.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [artifact.id, locationNonce]);

  if (!content && !webCapable) {
    return (
      <Tabs value={tab} onValueChange={setTab} activation="manual">
        <TabList aria-label={`Views of ${artifact.name}`}>
          <Tab value="details">{detailsLabel}</Tab>
          <Tab value="findings">Findings</Tab>
        </TabList>
        <TabPanel value="details">{details}</TabPanel>
        <TabPanel value="findings">{tab === 'findings' && <ArtifactFindings projectId={projectId} artifactId={artifact.id} onOpen={openLocation} />}</TabPanel>
      </Tabs>
    );
  }

  return (
    <Tabs value={tab} onValueChange={setTab} activation="manual">
      <TabList aria-label={`Views of ${artifact.name}`}>
        <Tab value="details">{detailsLabel}</Tab>
        {tabs.has('view') && viewer && <Tab value="view">{VIEWER_LABELS[viewer]}</Tab>}
        {tabs.has('web') && <Tab value="web">Web app</Tab>}
        {content && <Tab value="hex">Hex</Tab>}
        {tabs.has('elf') && <Tab value="elf">ELF</Tab>}
        {tabs.has('code') && <Tab value="code">Code</Tab>}
        {tabs.has('research') && <Tab value="research">Dynamic</Tab>}
        {content && <Tab value="strings">Strings</Tab>}
        <Tab value="findings">Findings</Tab>
        {content && <Tab value="config">Config</Tab>}
        {content && <Tab value="yara">YARA</Tab>}
        {content && <Tab value="entropy">Entropy</Tab>}
        {content && <Tab value="metadata">Metadata</Tab>}
      </TabList>
      <TabPanel value="details">{details}</TabPanel>
      {tabs.has('view') && viewer && (
        <TabPanel value="view">
          {tab === 'view' && viewer === 'json' && <JsonViewer projectId={projectId} artifactId={artifact.id} name={artifact.name} />}
          {tab === 'view' && viewer === 'image' && <ImageViewer projectId={projectId} artifactId={artifact.id} name={artifact.name} />}
          {tab === 'view' && viewer === 'sqlite' && <SqliteViewer projectId={projectId} artifactId={artifact.id} />}
          {tab === 'view' && viewer === 'text' && <TextViewer projectId={projectId} artifactId={artifact.id} name={artifact.name} />}
        </TabPanel>
      )}
      {tabs.has('web') && (
        <TabPanel value="web">{tab === 'web' && <WebView projectId={projectId} artifactId={artifact.id} endpoint={location?.view === 'web' ? location.endpoint : null} />}</TabPanel>
      )}
      {content && (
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
      )}
      {tabs.has('elf') && <TabPanel value="elf">{tab === 'elf' && <ElfView projectId={projectId} artifactId={artifact.id} onJump={openHex} />}</TabPanel>}
      {tabs.has('code') && (
        <TabPanel value="code">{tab === 'code' && <CodeView projectId={projectId} artifactId={artifact.id} onJumpHex={openHex} initial={codeJump} />}</TabPanel>
      )}
      {tabs.has('research') && (
        <TabPanel value="research">
          {tab === 'research' && <ArtifactResearch projectId={projectId} artifact={artifact} runId={location?.view === 'research' ? (location.run ?? null) : null} />}
        </TabPanel>
      )}
      {content && <TabPanel value="strings">{tab === 'strings' && <StringsView projectId={projectId} artifactId={artifact.id} onJump={openHex} />}</TabPanel>}
      <TabPanel value="findings">{tab === 'findings' && <ArtifactFindings projectId={projectId} artifactId={artifact.id} onOpen={openLocation} />}</TabPanel>
      {content && (
        <TabPanel value="config">
          {tab === 'config' && <ConfigView projectId={projectId} artifactId={artifact.id} line={location?.view === 'config' ? location.line : null} onJump={openHex} />}
        </TabPanel>
      )}
      {content && (
        <TabPanel value="yara">{tab === 'yara' && <YaraMatches projectId={projectId} artifactId={artifact.id} container={container} onJump={openHex} />}</TabPanel>
      )}
      {content && <TabPanel value="entropy">{tab === 'entropy' && <EntropyView projectId={projectId} artifactId={artifact.id} onJump={openHex} />}</TabPanel>}
      {content && <TabPanel value="metadata">{tab === 'metadata' && <MetadataView projectId={projectId} artifactId={artifact.id} />}</TabPanel>}
    </Tabs>
  );
}
