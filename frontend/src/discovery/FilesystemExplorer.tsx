import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Badge, EmptyState, MessageStrip, SplitView, Tree } from '@enterprise-ui/react';
import { api, type Artifact } from '../lib/api';
import { buildTree, newlyExpanded } from '../lib/artifacts';
import type { OpenRequest } from '../lib/navigation';
import { ArtifactPanel } from './ArtifactPanel';

interface Props {
  projectId: string;
  firmware: Artifact;
  /** Changes when discovery results change, so the tree reloads. */
  version: number;
  /** An artifact to reveal and select, from another view. `nonce` changes on every request. */
  focus?: OpenRequest | null;
}

/**
 * The artifact tree (spec section 12): firmware, carved regions, extracted filesystems and their
 * files. Children load when a node is expanded. Opens on the first extracted filesystem.
 */
export function FilesystemExplorer({ projectId, firmware, version, focus }: Props) {
  const [children, setChildren] = useState<Map<string, Artifact[]>>(new Map());
  const [expanded, setExpanded] = useState<string[]>([]);
  const [selected, setSelected] = useState<string | null>(firmware.id);
  const [error, setError] = useState<string | null>(null);
  // A focus request wins over the default "open at the first filesystem" selection.
  const focusRef = useRef(focus);
  focusRef.current = focus;

  const load = useCallback(
    async (ids: string[]) => {
      const results = await Promise.all(ids.map((id) => api.listChildren(projectId, id).then((list) => [id, list] as const)));
      setChildren((previous) => {
        const next = new Map(previous);
        for (const [id, list] of results) next.set(id, list);
        return next;
      });
    },
    [projectId],
  );

  // Start over whenever discovery results change, opened at the first filesystem.
  useEffect(() => {
    let live = true;
    setChildren(new Map());
    setExpanded([]);
    setSelected(firmware.id);
    setError(null);
    (async () => {
      const roots = await api.listFilesystems(projectId);
      const first = roots[0];
      if (!first) {
        await load([firmware.id]);
        if (live) setExpanded([firmware.id]);
        return;
      }
      const detail = await api.getArtifact(projectId, first.id);
      const path = [...detail.ancestors.map((a) => a.id), first.id];
      await load(path);
      if (live) {
        setExpanded((previous) => Array.from(new Set([...previous, ...path])));
        if (!focusRef.current) setSelected(first.id);
      }
    })().catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [projectId, firmware.id, version, load]);

  const onExpandedChange = (ids: string[]) => {
    const fresh = newlyExpanded(expanded, ids).filter((id) => !children.has(id));
    setExpanded(ids);
    if (fresh.length) load(fresh).catch((e: Error) => setError(e.message));
  };

  // Navigating from the details panel: load and expand the path to the target.
  const navigate = useCallback(
    async (artifactId: string) => {
      setSelected(artifactId);
      try {
        const detail = await api.getArtifact(projectId, artifactId);
        const path = detail.ancestors.map((a) => a.id);
        await load(path.filter((id) => !children.has(id)));
        setExpanded((previous) => Array.from(new Set([...previous, ...path])));
      } catch (e) {
        setError((e as Error).message);
      }
    },
    [projectId, load, children],
  );

  useEffect(() => {
    if (focus) void navigate(focus.id);
    // Only a new focus request should navigate, not a changed callback.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focus]);

  const nodes = useMemo(
    () =>
      buildTree([{ ...firmware, child_count: firmware.child_count ?? 1 }], children, (a) =>
        a.file_type && a.kind !== 'directory' ? <Badge>{a.file_type}</Badge> : undefined,
      ),
    [firmware, children],
  );

  if (firmware.details.summary == null) {
    return (
      <EmptyState
        title="No discovery results yet"
        description="Discovery runs after the firmware is hashed. Its progress shows under Analysis jobs on the Overview tab."
        headingLevel={3}
      />
    );
  }

  return (
    <div className="fp-stack">
      {error && <MessageStrip tone="error">{error}</MessageStrip>}
      <SplitView
        className="fp-explorer"
        startSize={340}
        resizable
        minStartSize={220}
        maxStartSize={640}
        collapseBelow={800}
        bordered
        startLabel="Artifact tree"
        endLabel="Artifact details"
        start={
          <div className="fp-tree">
            <Tree
              aria-label="Artifacts"
              nodes={nodes}
              expandedIds={expanded}
              onExpandedChange={onExpandedChange}
              selectedId={selected}
              onSelect={(id) => id && !id.endsWith('::loading') && setSelected(id)}
            />
          </div>
        }
        end={
          <div className="fp-detail">
            {selected ? (
              <ArtifactPanel
                projectId={projectId}
                artifactId={selected}
                onNavigate={navigate}
                location={focus && focus.id === selected ? focus.location : null}
                locationNonce={focus && focus.id === selected ? focus.nonce : undefined}
              />
            ) : (
              <EmptyState title="Select an artifact" headingLevel={3} size="sm" />
            )}
          </div>
        }
      />
    </div>
  );
}
