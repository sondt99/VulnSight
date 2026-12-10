// The bug-class / CWE finder: the whole MITRE catalog is fetched once and
// searched in memory, so typing never costs a round trip. Pure: tests import
// it directly.

import type { BugClass, CatalogEntry } from './types.ts';

export const COMBO_LIMIT = 40;

/** Everything a class can be matched on, computed once per class. */
export function classHaystack(c: BugClass): string {
  return `${c.key} ${c.code} ${c.label} ${c.description || ''} ${c.group} ${(c.terms || []).join(' ')}`
    .toLowerCase();
}

export function classCwes(c: BugClass): string[] {
  return (c.core || []).concat(c.extended || []);
}

export interface MatchGroup {
  kind: CatalogEntry['kind'];
  entries: CatalogEntry[];
}

/** Matches split into bug classes and CWEs, each group in score order and
 * the groups in the order of their best match: the first row is still the
 * best match, so Enter still adds it, and an exact CWE number still leads. */
export function groupByKind(matches: CatalogEntry[]): MatchGroup[] {
  const groups: MatchGroup[] = [];
  for (const entry of matches) {
    let group = groups.find((g) => g.kind === entry.kind);
    if (!group) groups.push(group = { kind: entry.kind, entries: [] });
    group.entries.push(entry);
  }
  return groups;
}

export class Catalog {
  readonly classes: BugClass[];
  readonly classHay: Record<string, string> = {};
  /** CWE id -> the curated classes that already cover it. */
  readonly classByCwe: Record<string, BugClass[]> = {};
  entries: CatalogEntry[];
  /** Set when the catalog request failed, so "no matches" can say why. */
  error = '';

  constructor(classes: BugClass[]) {
    this.classes = classes;
    for (const c of classes) {
      this.classHay[c.key] = classHaystack(c);
      for (const id of classCwes(c)) (this.classByCwe[id] ??= []).push(c);
    }
    // Curated classes are searchable before the catalog arrives, and stay
    // searchable if it never does.
    this.entries = this.classEntries();
  }

  classEntries(): CatalogEntry[] {
    return this.classes.map((c) => ({
      kind: 'class' as const,
      key: c.key,
      code: c.code || c.key.toUpperCase(),
      label: c.label,
      note: `${classCwes(c).length} CWEs`,
      // Not capped: these are matched on. Capping them once made whether a
      // class outranked its own CWE depend on the order of KEYWORDS.
      aliases: c.terms || [],
      hay: this.classHay[c.key] ?? '',
    }));
  }

  /** Rows from /api/cwes: [id, name, "alias|alias", level]. */
  setRows(rows: unknown): void {
    const list = Array.isArray(rows) ? rows : [];
    this.entries = this.classEntries().concat(list.filter(Array.isArray).map((row) => {
      const [id = '', label = '', aliasText = '', level = ''] = (row as unknown[]).map((v) => String(v ?? ''));
      return {
        kind: 'cwe' as const,
        key: `cwe:${id}`,
        id,
        code: `CWE-${id}`,
        label: label ?? '',
        note: level ?? '',
        aliases: aliasText ? aliasText.split('|') : [],
        hay: `${id} ${label} ${aliasText}`.toLowerCase(),
      };
    }));
  }

  hasCwes(): boolean {
    return this.entries.some((e) => e.kind === 'cwe');
  }

  cwe(id: string): CatalogEntry | undefined {
    return this.entries.find((e) => e.kind === 'cwe' && e.id === id);
  }

  /** Higher is better: exact id, id prefix, exact/prefix name or alias,
   * word boundary, every word, substring. */
  score(entry: CatalogEntry, q: string, idQuery: string, tokens: string[], boundary: RegExp): number {
    let score = 0;
    if (entry.kind === 'cwe' && idQuery && entry.id) {
      if (entry.id === idQuery) return 2000;
      if (entry.id.startsWith(idQuery)) score = 1200 - entry.id.length;
    }
    const label = entry.label.toLowerCase();
    const aliases = entry.aliases.map((a) => a.toLowerCase());
    let text = 0;
    if (label === q || aliases.includes(q)) text = 900;
    else if (label.startsWith(q) || aliases.some((a) => a.startsWith(q))) text = 800;
    else if (boundary.test(entry.hay)) text = 700;
    else if (tokens.length > 1 && tokens.every((t) => entry.hay.includes(t))) text = 600;
    else if (entry.hay.includes(q)) text = 500;
    score = Math.max(score, text);
    if (!score) return 0;
    // A curated class beats a lone CWE, and a CWE a class already covers
    // beats an unrelated one: both are the likelier intent.
    if (entry.kind === 'class') score += 60;
    else if (entry.id && this.classByCwe[entry.id]) score += 30;
    return score;
  }

  search(raw: string): CatalogEntry[] {
    const q = raw.trim().toLowerCase();
    if (!q) return [];
    const idQuery = /^(cwe[-\s]?)?\d+$/.test(q) ? q.replace(/^cwe[-\s]?/, '') : '';
    const tokens = q.split(/\s+/).filter(Boolean);
    const boundary = new RegExp(`\\b${q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`);
    const scored: [number, CatalogEntry][] = [];
    for (const entry of this.entries) {
      const s = this.score(entry, q, idQuery, tokens, boundary);
      if (s > 0) scored.push([s, entry]);
    }
    scored.sort((a, b) => b[0] - a[0]
      || (a[1].kind === 'cwe' && b[1].kind === 'cwe' ? Number(a[1].id) - Number(b[1].id) : 0)
      || a[1].label.localeCompare(b[1].label));
    return scored.slice(0, COMBO_LIMIT).map((pair) => pair[1]);
  }
}
