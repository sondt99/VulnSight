// Recent searches, kept per account in localStorage. Pure apart from the
// Storage passed in, so tests run it against a fake.

import type { BugClass, HistoryEntry, SearchState } from './types.ts';
import { shortClassLabel } from './text.ts';

export const HISTORY_MAX = 12;
/** The pre-accounts global key. It has no owner to hand it to, so it is
 * dropped rather than shown to whichever account loads the page first. */
export const LEGACY_HISTORY_KEY = 'vulnsight_history';

export function historyKey(scope: string): string {
  return `vulnsight_history:${scope}`;
}

/** localStorage is user-writable, so a restored query is re-validated here
 * rather than trusted straight into the API. */
export function sanitizeCategories(values: unknown, classKeys: Set<string>): string[] {
  if (!Array.isArray(values)) return [];
  return values.filter((v): v is string => typeof v === 'string'
    && (classKeys.has(v) || /^cwe:[1-9][0-9]{0,6}$/.test(v)));
}

export function stateSignature(state: SearchState): string {
  return JSON.stringify([
    state.categories.slice().sort(), state.include_extended, state.ecosystem,
    state.severity, state.affects, state.published, state.max_results,
    state.sort, state.direction, state.type, state.sources.slice().sort(),
  ]);
}

const QUERY_STRINGS = ['ecosystem', 'severity', 'affects', 'published', 'sort', 'direction', 'type'] as const;

/** A stored query the page can label and replay without throwing. Checking
 * only that one category survived let a numeric `sort` or a string `sources`
 * through, and renderHistory() runs before the rest of the page starts. */
function isQuery(value: unknown, classKeys: Set<string>): value is SearchState {
  if (!value || typeof value !== 'object') return false;
  const q = value as Record<string, unknown>;
  const categories = q['categories'];
  const sources = q['sources'];
  return Array.isArray(categories) && categories.every((c) => typeof c === 'string')
    && sanitizeCategories(categories, classKeys).length > 0
    && Array.isArray(sources) && sources.every((s) => typeof s === 'string')
    && QUERY_STRINGS.every((k) => q[k] === undefined || typeof q[k] === 'string');
}

export function loadHistory(storage: Storage | null, key: string, classKeys: Set<string>): HistoryEntry[] {
  try {
    const raw: unknown = JSON.parse(storage?.getItem(key) || '[]');
    if (!Array.isArray(raw)) return [];
    return raw.filter((e): e is HistoryEntry => Boolean(e) && typeof e.sig === 'string'
      && isQuery(e.query, classKeys));
  } catch {
    return [];
  }
}

export function saveHistory(storage: Storage | null, key: string, list: HistoryEntry[]): void {
  try {
    storage?.setItem(key, JSON.stringify(list.slice(0, HISTORY_MAX)));
  } catch {
    // Quota or private mode: history is a convenience, never required state.
  }
}

export function categoryName(key: string, classes: BugClass[]): string {
  if (key.startsWith('cwe:')) return `CWE-${key.slice(4)}`;
  const cls = classes.find((c) => c.key === key);
  return cls ? shortClassLabel(cls.label) : key;
}

/** What the entry searched for, in the words a person would use. */
export function historyLabel(state: SearchState, classes: BugClass[],
  publishedLabels: Record<string, string>): string[] {
  const names = state.categories.map((key) => categoryName(key, classes));
  const head = names.slice(0, 2).join(' + ') + (names.length > 2 ? ` +${names.length - 2}` : '');
  const parts = [head || 'no target', state.ecosystem];
  if (state.severity && state.severity !== 'any') parts.push(state.severity);
  if (state.affects) parts.push(state.affects.split(':').pop() ?? state.affects);
  if (state.published && state.published !== 'any') {
    parts.push(publishedLabels[state.published] ?? state.published);
  }
  return parts;
}

/** The settings two otherwise identical-looking entries can differ by. */
export function historyDetail(state: SearchState): string[] {
  const parts = [(state.sources || []).map((s) => s.toUpperCase()).join(' + ') || 'no source'];
  parts.push(`max ${state.max_results || 100}`);
  if (state.sort && state.sort !== 'risk') parts.push(`sorted by ${state.sort.replace(/_/g, ' ')}`);
  if (state.direction === 'asc') parts.push('ascending');
  if (state.type && state.type !== 'reviewed') parts.push(state.type);
  if (state.include_extended === false) parts.push('core CWEs only');
  return parts;
}

export function recordSearch(list: HistoryEntry[], state: SearchState, count: number,
  now: number = Date.now()): HistoryEntry[] {
  const sig = stateSignature(state);
  return [{ sig, at: now, count, query: state }, ...list.filter((e) => e.sig !== sig)];
}
