// The result set and its verdicts: ordering, filtering, staleness, export.
// Pure, so tests import it directly.

import type { Advisory, Verdict } from './types.ts';
import { severityRank } from './text.ts';

export type Verdicts = Record<string, Verdict>;

export function verdictFor(a: Advisory, verdicts: Verdicts): Verdict | undefined {
  return verdicts[a.advisory_id] ?? a.ai ?? undefined;
}

/** A verdict confirms the current question only if it scored every
 * category in it; a half-rescored queue degrades per row, not globally. */
export function confirms(v: Verdict | undefined, categories: string[]): boolean {
  if (!v || v.is_match !== true) return false;
  const scored = v.scored_categories ?? [];
  return categories.every((c) => scored.includes(c));
}

export interface QueueOptions {
  onlyMatches: boolean;
  categories: string[];
  sort: string;
  direction: string;
}

/** The rows on screen: AI-confirmed first, then the chosen order. */
export function currentItems(items: Advisory[], verdicts: Verdicts, opts: QueueOptions): Advisory[] {
  let rows = items.slice();
  if (opts.onlyMatches) rows = rows.filter((a) => confirms(verdictFor(a, verdicts), opts.categories));
  const dir = opts.direction === 'asc' ? 1 : -1;
  const key = (a: Advisory): number => {
    const v = verdictFor(a, verdicts);
    return v && v.is_match ? (v.confidence ?? 0) + 1 : 0;
  };
  rows.sort((x, y) => {
    const mx = key(x);
    const my = key(y);
    if (my !== mx) return my - mx;
    let cmp = 0;
    if (opts.sort === 'risk') {
      // The server already ordered by risk; keep its order within a tier.
      return 0;
    } else if (opts.sort === 'cve_id') {
      // Numeric: CVE-2026-9 sorts below CVE-2026-100, as on the server.
      cmp = (x.cve_id ?? '').localeCompare(y.cve_id ?? '', undefined, { numeric: true });
    } else if (opts.sort === 'updated') {
      cmp = (x.updated_at ?? '').localeCompare(y.updated_at ?? '');
    } else if (opts.sort === 'epss_percentage') {
      cmp = (Number(x.epss_percentage) || 0) - (Number(y.epss_percentage) || 0);
    } else if (opts.sort === 'epss_percentile') {
      cmp = (Number(x.epss_percentile) || 0) - (Number(y.epss_percentile) || 0);
    } else {
      cmp = (x.published_at ?? '').localeCompare(y.published_at ?? '');
    }
    if (cmp) return cmp * dir;
    return severityRank(y.severity) - severityRank(x.severity);
  });
  return rows;
}

/** Rows that still need an AI pass: an error, or a partial score that did
 * not resolve to a match. A partial that already matched is done. */
export function failedIds(items: Advisory[], verdicts: Verdicts): string[] {
  return items.map((a) => a.advisory_id).filter((id) => {
    const v = verdicts[id];
    return Boolean(v && (v.error || (v.has_errors && v.is_match !== true)));
  });
}

/** Rows not yet scored for every category in the current question. */
export function unscoredCount(items: Advisory[], verdicts: Verdicts, categories: string[]): number {
  return items.filter((a) => {
    const v = verdictFor(a, verdicts);
    if (!v) return true;
    const scored = v.scored_categories ?? [];
    return categories.some((c) => !scored.includes(c));
  }).length;
}

/** The categories some verdict on screen was scored for, when that is not
 * the current question -- or null. Asked of every verdict, not one global
 * flag: rescoring a subset must not un-stale the rest. */
export function staleCategories(verdicts: Verdicts, categories: string[]): string[] | null {
  if (!categories.length) return null;
  for (const v of Object.values(verdicts)) {
    const scored = v?.scored_categories;
    if (!scored || !scored.length) continue;
    if (categories.some((c) => !scored.includes(c))) return scored;
  }
  return null;
}

/** Model calls an AI pass will make: one per advisory per category. */
export function aiCallEstimate(count: number, categories: number): number {
  return count * Math.max(1, categories);
}

/** Order words that fit the sort field. "Newest first" means nothing for a
 * CVE id and the opposite of the truth for EPSS. */
export const DIRECTION_WORDS: Record<string, [string, string]> = {
  risk: ['most urgent first', 'least urgent first'],
  published: ['newest first', 'oldest first'],
  updated: ['most recently updated first', 'least recently updated first'],
  cve_id: ['highest CVE ID first', 'lowest CVE ID first'],
  epss_percentage: ['most likely exploited first', 'least likely exploited first'],
  epss_percentile: ['highest EPSS percentile first', 'lowest EPSS percentile first'],
};

export function orderWords(sort: string, direction: string): string {
  const words = (Object.hasOwn(DIRECTION_WORDS, sort) ? DIRECTION_WORDS[sort] : undefined)
    ?? DIRECTION_WORDS['published']!;
  return direction === 'asc' ? words[1] : words[0];
}

export function capitalize(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** One CSV row. Carries what the verdict was scored against, so a file
 * cannot be mistaken for one scored for a different bug class. */
export function flatRow(a: Advisory, verdicts: Verdicts): Record<string, string | number> {
  const v = verdictFor(a, verdicts) ?? {};
  return {
    advisory_id: a.advisory_id,
    ghsa_id: a.ghsa_id ?? '',
    cve_id: a.cve_id ?? '',
    sources: (a.sources ?? [a.source]).filter(Boolean).join('|'),
    severity: a.severity ?? '',
    cvss: a.cvss_score ?? '',
    ecosystems: (a.ecosystems ?? []).join('|'),
    packages: (a.packages ?? []).map((p) => `${p.ecosystem}:${p.name}${p.first_patched_version ? `@${p.first_patched_version}` : ''}`).join('|'),
    cwes: (a.cwes ?? []).join('|'),
    // Blank when the source has no KEV data: "no" would claim a fact.
    kev: a.kev === true ? 'yes' : a.kev === false ? 'no' : '',
    nvd_status: a.nvd_status ?? '',
    severity_by_source: JSON.stringify(a.severity_by_source ?? {}),
    cvss_by_source: JSON.stringify(a.cvss_by_source ?? {}),
    ai_match: v.error ? 'ERROR' : v.is_match === true ? 'yes' : v.is_match === false ? 'no' : '',
    ai_confidence: v.confidence ?? '',
    ai_vuln_type: v.vuln_type ?? '',
    ai_reason: v.error ? v.error : v.reason ?? '',
    ai_scored_categories: (v.scored_categories ?? []).join('|'),
    ai_matched_category: v.matched_category ?? '',
    ai_has_errors: v.has_errors === true || v.error ? 'yes' : '',
    published: (a.published_at ?? '').slice(0, 10),
    updated: (a.updated_at ?? '').slice(0, 10),
    withdrawn_at: a.withdrawn_at ?? '',
    url: a.html_url ?? '',
    summary: a.summary ?? '',
    epss: a.epss_percentage ?? '',
    epss_percentile: a.epss_percentile ?? '',
  };
}
