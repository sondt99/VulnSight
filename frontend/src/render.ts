// HTML for the pieces the page rebuilds: result rows, the detail panel,
// finder options, the bug-class register, query chips and recent searches.
// Pure string builders: every value from the server or from storage goes
// through esc() or safeUrl() on the way in.

import type { Advisory, BugClass, CatalogEntry, HistoryEntry, Verdict } from './types.ts';
import { classCwes } from './finder.ts';
import { proseHtml } from './prose.ts';
import { esc, finiteOrNull, highlightHtml, relativeTime, safeSeverity, safeUrl, shortClassLabel } from './text.ts';

const AI_QUOTA = /429|quota|rate.?limit|too many/i;

function date(value: string | null | undefined): string {
  return esc((value ?? '').slice(0, 10));
}

/** A link when the URL is http(s); otherwise the text alone. A `javascript:`
 * reference rendered as a link to "#" still looked clickable and did
 * nothing, which reads as a broken page rather than a refused URL. */
function linkOrText(url: unknown, text: string, origin: string, cls = ''): string {
  const href = safeUrl(url, origin);
  const attr = cls ? ` class="${cls}"` : '';
  return href === '#'
    ? `<span${attr}>${esc(text)}</span>`
    : `<a${attr} href="${href}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>`;
}

function percent(value: number): string {
  return `${(value * 100).toFixed(2)}%`;
}

// --- Result rows ------------------------------------------------------------

/** The row's verdict, as a short mark in the meta line. */
function verdictMark(v: Verdict | undefined): string {
  if (!v) return '';
  if (v.error) return '<span class="verdict-mark is-error">AI error</span>';
  if (v.has_errors && v.is_match !== true) return '<span class="verdict-mark is-error">AI scored in part</span>';
  const pct = Math.round((v.confidence ?? 0) * 100);
  return v.is_match
    ? `<span class="verdict-mark is-match">Confirmed ${pct}%</span>`
    : `<span class="verdict-mark">Not a match ${pct}%</span>`;
}

export function rowHtml(a: Advisory, v: Verdict | undefined, selected: boolean): string {
  const sev = safeSeverity(a.severity);
  const pkgs = a.packages ?? [];
  const first = pkgs[0];
  const pkg = first
    ? `<span>${esc(first.name)}${first.first_patched_version ? ` <span aria-label="fixed in">→</span> ${esc(first.first_patched_version)}` : ''}${pkgs.length > 1 ? ` <span class="text-faint">+${pkgs.length - 1}</span>` : ''}</span>`
    : '';
  const cvss = finiteOrNull(a.cvss_score);
  const flags = [
    a.kev ? '<span class="flag flag-kev" title="In CISA\'s Known Exploited Vulnerabilities catalog">Exploited</span>' : '',
    a.withdrawn_at ? '<span class="flag">Withdrawn</span>' : '',
    a.native && !(a.cwes ?? []).length ? '<span class="flag" title="An OSV record with no CWE tag; only the AI can confirm it">No CWE tag</span>' : '',
  ].join('');
  return `<div class="row${a.withdrawn_at ? ' is-dim' : ''}" role="option" id="row-${esc(a.advisory_id)}"
      data-id="${esc(a.advisory_id)}" data-sev="${sev}" aria-selected="${selected}" tabindex="${selected ? 0 : -1}">
    <span class="row-title">${esc(a.summary || a.advisory_id)}</span>
    <div class="row-score">${cvss !== null ? `<b>${esc(cvss.toFixed(1))}</b><span class="text-meta text-muted">CVSS</span>` : ''}</div>
    <div class="row-meta">
      <span class="sev" data-sev="${sev}">${esc(sev)}</span>
      <span class="row-id">${esc(a.ghsa_id || a.advisory_id)}</span>
      ${pkg}
      <time datetime="${date(a.published_at)}">${date(a.published_at)}</time>
      ${verdictMark(v)}${flags}
    </div>
  </div>`;
}

// --- Detail panel -----------------------------------------------------------

function verdictBlock(a: Advisory, v: Verdict | undefined): string {
  if (!v) {
    return `<div class="verdict is-nomatch"><p class="verdict-state">Not classified yet</p>
      <p class="verdict-reason text-muted">Classify with AI to have the model read this advisory and say whether it is the bug class you searched for.</p></div>`;
  }
  if (v.error) {
    const advice = AI_QUOTA.test(v.error)
      ? 'The AI provider is rate-limiting or out of credit. Wait, then retry.'
      : esc(v.error);
    return `<div class="verdict is-error">
      <div class="verdict-head"><span class="verdict-state">AI error</span>
        <button class="btn ml-auto min-h-0 py-1" type="button" data-retry="${esc(a.advisory_id)}">Retry</button></div>
      <p class="verdict-reason">${advice}</p></div>`;
  }
  const incomplete = Boolean(v.has_errors) && v.is_match !== true;
  const cls = v.is_match ? 'is-match' : incomplete ? 'is-partial' : 'is-nomatch';
  const state = v.is_match ? 'Confirmed match' : incomplete ? 'Scored in part' : 'Not a match';
  const pct = Math.round((v.confidence ?? 0) * 100);
  return `<div class="verdict ${cls}">
    <div class="verdict-head">
      <span class="verdict-state">${state}</span>
      ${v.vuln_type ? `<span>${esc(v.vuln_type)}</span>` : ''}
      <span class="ml-auto font-semibold">${pct}% confidence</span>
    </div>
    <progress class="meter" max="100" value="${pct}" aria-label="AI confidence ${pct}%"></progress>
    ${v.reason ? `<p class="verdict-reason">${esc(v.reason)}</p>` : ''}
    ${v.cached || v.has_errors ? `<p class="mt-2 text-meta text-muted">${[
      v.cached ? 'A stored verdict; no AI call was made.' : '',
      v.has_errors ? 'Some of the selected bug classes failed to score.' : '',
    ].join(' ')}</p>` : ''}
    ${incomplete ? `<button class="btn mt-3 min-h-0 py-1" type="button" data-retry="${esc(a.advisory_id)}">Retry</button>` : ''}
  </div>`;
}

export function detailEmptyHtml(): string {
  return `<div class="grid h-full min-h-64 place-items-center p-8 text-center text-muted">
    <p>Select an advisory to read it here.<br><span class="text-meta">J and K move through the list.</span></p></div>`;
}

export function detailHtml(a: Advisory, v: Verdict | undefined, origin: string): string {
  const sev = safeSeverity(a.severity);
  const cve = a.cve_id
    ? `<a class="font-mono text-meta" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(a.cve_id)}" target="_blank" rel="noopener noreferrer">${esc(a.cve_id)}</a>`
    : '<span class="text-meta text-muted">no CVE</span>';
  const flags = [
    a.kev ? '<span class="flag flag-kev">Exploited in the wild (CISA KEV)</span>' : '',
    a.withdrawn_at ? `<span class="flag">Withdrawn ${date(a.withdrawn_at)}</span>` : '',
    a.native && !(a.cwes ?? []).length ? '<span class="flag">No CWE tag</span>' : '',
  ].filter(Boolean).join('');
  const cwes = (a.cwe_labels ?? []).map((c) =>
    `<li class="flex gap-3"><span class="font-mono text-meta leading-6">CWE-${esc(c.id)}</span><span>${esc(c.label)}</span></li>`).join('');
  const pkgs = (a.packages ?? []).map((p) => `<tr>
      <td><span class="text-muted">${esc(p.ecosystem)}</span> ${esc(p.name)}</td>
      <td class="font-mono text-meta">${esc(p.vulnerable_version_range || '')}</td>
      <td class="text-meta">${p.first_patched_version
        ? `<span class="font-mono">${esc(p.first_patched_version)}</span>`
        : '<span class="text-muted">none yet</span>'}</td></tr>`).join('');
  const cvss = finiteOrNull(a.cvss_score);
  const epss = finiteOrNull(a.epss_percentage);
  const percentile = finiteOrNull(a.epss_percentile);
  const bySource = Object.entries(a.severity_by_source ?? {})
    .map(([src, s]) => `${esc(src.toUpperCase())} ${esc(s)}`).join(', ');
  const refs = (a.references ?? []).slice(0, 25).map((r) =>
    `<li>${linkOrText(r, String(r ?? ''), origin)}</li>`).join('');
  const sources = (a.sources ?? [a.source]).filter(Boolean).map((s) => esc(String(s).toUpperCase())).join(', ');
  return `<article class="px-4 py-5 lg:px-8" data-id="${esc(a.advisory_id)}">
    <button class="btn btn-quiet -ml-2 mb-3 split:hidden" type="button" data-close-detail>Back to results</button>
    <div class="flex flex-wrap items-center gap-2"><span class="sev" data-sev="${sev}">${esc(sev)}</span>${flags}</div>
    <h2 class="mt-2 max-w-[48ch] font-serif text-detail tracking-tight">${esc(a.summary || a.advisory_id)}</h2>
    <div class="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-muted">
      ${linkOrText(a.html_url, String(a.ghsa_id || a.advisory_id), origin, 'font-mono text-meta text-ink')}
      ${cve}
      <span>Published <time datetime="${date(a.published_at)}">${date(a.published_at)}</time></span>
      ${a.updated_at ? `<span>Updated ${date(a.updated_at)}</span>` : ''}
    </div>
    <div class="mt-5">${verdictBlock(a, v)}</div>
    ${cwes ? `<section class="detail-section mt-5"><h3>Weakness</h3><ul class="grid gap-1">${cwes}</ul></section>` : ''}
    ${pkgs ? `<section class="detail-section"><h3>Affected packages</h3>
      <table class="pkg-table"><thead><tr><th scope="col">Package</th><th scope="col">Vulnerable</th><th scope="col">Fixed in</th></tr></thead><tbody>${pkgs}</tbody></table></section>` : ''}
    <section class="detail-section"><h3>Scores</h3><dl class="facts">
      <dt>CVSS</dt><dd>${cvss !== null ? `<b>${esc(cvss.toFixed(1))}</b>${a.cvss_vector ? ` <span class="font-mono text-meta text-muted">${esc(a.cvss_vector)}</span>` : ''}` : '<span class="text-muted">not scored</span>'}</dd>
      <dt>EPSS</dt><dd>${epss !== null ? `${percent(epss)} chance of exploitation in 30 days${percentile !== null ? `, higher than ${Math.round(percentile * 100)}% of CVEs` : ''}` : '<span class="text-muted">no data</span>'}</dd>
      ${bySource ? `<dt>Severity by source</dt><dd>${bySource}</dd>` : ''}
      ${sources ? `<dt>Sources</dt><dd>${sources}${a.nvd_status ? `, NVD ${esc(a.nvd_status)}` : ''}</dd>` : ''}
    </dl></section>
    ${a.description ? `<section class="detail-section"><h3>Description</h3><div class="detail-prose">${proseHtml(a.description)}</div></section>` : ''}
    ${refs ? `<section class="detail-section"><h3>References</h3><ul class="refs">${refs}</ul></section>` : ''}
  </article>`;
}

// --- Finder options -----------------------------------------------------------

export const COMBO_GROUP_NAMES: Record<CatalogEntry['kind'], string> = {
  class: 'Bug classes',
  cwe: 'CWEs',
};

/** One finder option. The code, name and note share columns across rows,
 * so the list reads as one register; what matched the query is marked. */
export function comboOptionHtml(entry: CatalogEntry, index: number, active: boolean,
  picked: boolean, coveredBy: BugClass | undefined, query = ''): string {
  const aliases = entry.aliases.length
    ? `<span class="combo-alias" title="${esc(entry.aliases.join(', '))}">${highlightHtml(entry.aliases.slice(0, 4).join(', '), query)}</span>` : '';
  const covered = coveredBy
    ? `<span class="combo-in" title="Already covered by ${esc(coveredBy.label)}">in ${esc(coveredBy.code || coveredBy.key.toUpperCase())}</span>` : '';
  const sub = aliases || covered ? `<span class="combo-sub">${aliases}${covered}</span>` : '';
  return `<li class="combo-option ${entry.kind}" role="option" id="cwe-option-${index}"
      data-key="${esc(entry.key)}" aria-selected="${active}"${picked ? ' aria-disabled="true"' : ''}>
    <span class="combo-code">${highlightHtml(entry.code, query)}</span>
    <span class="combo-label">${highlightHtml(entry.label, query)}</span>
    <span class="combo-note">${picked ? 'added' : esc(entry.note)}</span>${sub}
  </li>`;
}

/** A group heading inside the listbox: presentational, so a screen reader
 * counts only the options ("3 of 7"), never the headings. */
export function comboGroupHtml(kind: CatalogEntry['kind']): string {
  return `<li class="combo-group" role="presentation">${COMBO_GROUP_NAMES[kind]}</li>`;
}

/** The row shown when nothing matches: what was searched, and what to try. */
export function comboEmptyHtml(query: string, catalogFailed: boolean, classCount: number): string {
  const head = catalogFailed
    ? `The CWE catalog did not load, so only the ${classCount} bug classes were searched, and none matches “${esc(query)}”.`
    : `No bug class or CWE matches “${esc(query)}”.`;
  return `<li class="combo-empty" role="presentation">
    <span>${head}</span>
    <span class="combo-empty-hint">${catalogFailed ? 'Reload the page to search every CWE.' : 'Try a CWE number, an alias such as IDOR, or fewer words.'}</span>
  </li>`;
}

/** The count under the matches. The finder shows at most `limit`, so a full
 * list says there may be more rather than claiming a total. */
export function comboCountText(count: number, limit: number): string {
  if (count >= limit) return `First ${limit} matches. Type more to narrow them.`;
  return `${count} match${count === 1 ? '' : 'es'}`;
}

// --- Bug-class register -------------------------------------------------------

export function registerHtml(classes: BugClass[], picked: Set<string>): string {
  const groups: { name: string; items: BugClass[] }[] = [];
  for (const c of classes) {
    let group = groups.find((g) => g.name === c.group);
    if (!group) groups.push(group = { name: c.group, items: [] });
    group.items.push(c);
  }
  return groups.map((g) => `<section class="register-family">
    <h4 class="mb-1 border-b border-rule pb-1.5 text-meta font-semibold text-muted">${esc(g.name)}</h4>
    <div>${g.items.map((c) => {
      const n = classCwes(c).length;
      const on = picked.has(c.key);
      return `<button class="register-entry" type="button" data-class="${esc(c.key)}" aria-pressed="${on}" title="${esc(c.description || c.label)}">
        <span class="register-label">${esc(c.label)}</span>
        <span class="register-count">${n} CWE${n === 1 ? '' : 's'}</span></button>`;
    }).join('')}</div></section>`).join('');
}

// --- Query chips ----------------------------------------------------------------

export function classChipHtml(c: { key: string; label: string }): string {
  return `<span class="chip" role="listitem"><span class="chip-text" title="${esc(c.label)}">${esc(shortClassLabel(c.label))}</span>
    <button class="chip-x" type="button" data-drop-class="${esc(c.key)}" aria-label="Remove ${esc(c.label)}">×</button></span>`;
}

export function cweChipHtml(id: string, label: string): string {
  return `<span class="chip" role="listitem"><span class="chip-code">CWE-${esc(id)}</span>
    <span class="chip-text" title="${esc(label)}">${esc(label)}</span>
    <button class="chip-x" type="button" data-drop-cwe="${esc(id)}" aria-label="Remove CWE-${esc(id)}">×</button></span>`;
}

// --- Recent searches ------------------------------------------------------------

export function historyItemHtml(entry: HistoryEntry, label: string[], detail: string[]): string {
  const count = Number(entry.count) || 0;
  const matches = Number.isFinite(Number(entry.matches)) && entry.matches !== undefined
    ? `<span class="history-matches">${Number(entry.matches)} confirmed</span>` : '';
  const name = label.join(', ');
  return `<li class="history-item">
    <button class="history-run" type="button" data-sig="${esc(entry.sig)}" title="Run this search again">
      <span class="history-label">${label.map(esc).join('<span class="text-faint">, </span>')}</span>
      <span class="history-meta"><span>${count} result${count === 1 ? '' : 's'}</span>${matches}
        <span>${detail.map(esc).join(', ')}</span><span>${esc(relativeTime(entry.at))}</span></span>
    </button>
    <button class="history-drop" type="button" data-sig="${esc(entry.sig)}" aria-label="Forget ${esc(name)} (${esc(relativeTime(entry.at))})">×</button>
  </li>`;
}
