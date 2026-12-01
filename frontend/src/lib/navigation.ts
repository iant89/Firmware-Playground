import type { ViewLocation } from './api';

/** A request to open an artifact, optionally at a place in one of its views. `nonce` changes on every request. */
export interface OpenRequest {
  id: string;
  nonce: number;
  location?: ViewLocation | null;
}

export type OpenArtifact = (artifactId: string, location?: ViewLocation | null) => void;

/** The artifact tab a location opens, given which tabs the artifact has. */
export function tabFor(location: ViewLocation | null | undefined, has: (tab: string) => boolean): string {
  const view = location?.view;
  if (!view || view === 'details') return 'details';
  // Strings and YARA hits carry a file offset: the hex viewer shows exactly where.
  if ((view === 'strings' || view === 'hex') && location?.offset != null && has('hex')) return 'hex';
  if (view === 'code' && has('code')) return 'code';
  if (view === 'code' && has('elf')) return 'elf';
  if (has(view)) return view;
  if (location?.offset != null && has('hex')) return 'hex';
  return 'details';
}

/** Hex address string ("0x401000") for an address the index stored as a number. */
export function hexAddress(value: number | null | undefined): string | null {
  return value == null ? null : `0x${value.toString(16)}`;
}

/** `1 finding`, `2 findings`. */
export function plural(n: number, word: string): string {
  return `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;
}
