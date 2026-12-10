// queue.ts: which rows are shown, in what order, which still need an AI pass,
// and what a CSV row says. Each of these decides whether an operator trusts
// a verdict that answers a different question.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  DIRECTION_WORDS, aiCallEstimate, capitalize, confirms, currentItems, failedIds, flatRow, orderWords,
  staleCategories, unscoredCount, verdictFor, type QueueOptions, type Verdicts,
} from '../../frontend/src/queue.ts';
import type { Advisory, Verdict } from '../../frontend/src/types.ts';
import { csvCell } from '../../frontend/src/text.ts';
import { advisory } from './fixtures.ts';

const row = (id: string, overrides: Partial<Advisory> = {}): Advisory =>
  advisory({ advisory_id: id, ghsa_id: id, ai: null, ...overrides });
const match = (confidence: number, scored = ['bac']): Verdict =>
  ({ is_match: true, confidence, scored_categories: scored });
const miss = (scored = ['bac']): Verdict => ({ is_match: false, confidence: 0.9, scored_categories: scored });
const options = (overrides: Partial<QueueOptions> = {}): QueueOptions =>
  ({ onlyMatches: false, categories: ['bac'], sort: 'risk', direction: 'desc', ...overrides });
const ids = (rows: Advisory[]): string[] => rows.map((a) => a.advisory_id);

describe('currentItems', () => {
  test('confirmed rows come first, by confidence, then everything else', () => {
    const items = [row('a'), row('b'), row('c'), row('d')];
    const verdicts: Verdicts = { b: match(0.5), c: miss(), d: match(0.9) };
    assert.deepEqual(ids(currentItems(items, verdicts, options())), ['d', 'b', 'a', 'c']);
  });

  test('"risk" keeps the server\'s order within a tier', () => {
    const items = ['r1', 'r2', 'r3', 'r4', 'r5', 'r6'].map((id, i) =>
      row(id, { severity: i % 2 ? 'critical' : 'low', published_at: `2024-0${i + 1}-01` }));
    const verdicts: Verdicts = { r4: match(0.8), r2: match(0.8) };
    assert.deepEqual(ids(currentItems(items, verdicts, options())), ['r2', 'r4', 'r1', 'r3', 'r5', 'r6']);
    assert.deepEqual(ids(currentItems(items, verdicts, options({ direction: 'asc' }))), ['r2', 'r4', 'r1', 'r3', 'r5', 'r6'],
      'direction does not reverse a server order the client does not know');
  });

  test('the tiers hold whichever direction the sort runs', () => {
    const items = [row('old', { published_at: '2020-01-01' }), row('new', { published_at: '2025-01-01' }), row('hit', { published_at: '2022-01-01' })];
    const verdicts: Verdicts = { hit: match(0.7) };
    assert.deepEqual(ids(currentItems(items, verdicts, options({ sort: 'published' }))), ['hit', 'new', 'old']);
    assert.deepEqual(ids(currentItems(items, verdicts, options({ sort: 'published', direction: 'asc' }))), ['hit', 'old', 'new']);
  });

  test('CVE ids sort numerically: CVE-2026-9 is below CVE-2026-100', () => {
    const items = ['CVE-2026-100', 'CVE-2026-9', 'CVE-2025-99999', 'CVE-2026-10'].map((cve) => row(cve, { cve_id: cve }));
    assert.deepEqual(ids(currentItems(items, {}, options({ sort: 'cve_id', direction: 'asc' }))),
      ['CVE-2025-99999', 'CVE-2026-9', 'CVE-2026-10', 'CVE-2026-100']);
    assert.deepEqual(ids(currentItems(items, {}, options({ sort: 'cve_id' }))),
      ['CVE-2026-100', 'CVE-2026-10', 'CVE-2026-9', 'CVE-2025-99999']);
  });

  test('EPSS sorts are numeric, and a missing score sorts as zero', () => {
    const items = [
      row('none', { epss_percentage: null, epss_percentile: null }),
      row('tenth', { epss_percentage: 0.1, epss_percentile: '0.5' }),
      row('half', { epss_percentage: '0.5', epss_percentile: 0.9 }),
      row('tiny', { epss_percentage: 0.02, epss_percentile: 0.2 }),
    ];
    assert.deepEqual(ids(currentItems(items, {}, options({ sort: 'epss_percentage' }))), ['half', 'tenth', 'tiny', 'none']);
    assert.deepEqual(ids(currentItems(items, {}, options({ sort: 'epss_percentage', direction: 'asc' }))), ['none', 'tiny', 'tenth', 'half']);
    assert.deepEqual(ids(currentItems(items, {}, options({ sort: 'epss_percentile' }))), ['half', 'tenth', 'tiny', 'none']);
  });

  test('updated and published sort by date; ties fall to severity, worst first', () => {
    const items = [
      row('low', { updated_at: '2024-05-01', severity: 'low' }),
      row('crit', { updated_at: '2024-05-01', severity: 'critical' }),
      row('later', { updated_at: '2024-06-01', severity: 'medium' }),
    ];
    assert.deepEqual(ids(currentItems(items, {}, options({ sort: 'updated' }))), ['later', 'crit', 'low']);
    assert.deepEqual(ids(currentItems(items, {}, options({ sort: 'updated', direction: 'asc' }))), ['crit', 'low', 'later']);
  });

  test('"Confirmed only" requires a verdict that scored every selected category', () => {
    const items = [row('both'), row('one'), row('no'), row('none')];
    const verdicts: Verdicts = { both: match(0.9, ['bac', 'sqli']), one: match(0.9, ['bac']), no: miss(['bac', 'sqli']) };
    const shown = currentItems(items, verdicts, options({ onlyMatches: true, categories: ['bac', 'sqli'] }));
    assert.deepEqual(ids(shown), ['both']);
  });

  test('a verdict from this session overrides the one stored on the row', () => {
    const items = [row('a', { ai: match(0.9) }), row('b', { ai: miss() })];
    const verdicts: Verdicts = { a: miss(), b: match(0.6) };
    assert.deepEqual(ids(currentItems(items, verdicts, options({ onlyMatches: true }))), ['b']);
    assert.deepEqual(ids(currentItems(items, {}, options({ onlyMatches: true }))), ['a']);
  });

  test('does not reorder the array it was given', () => {
    const items = [row('a'), row('b')];
    currentItems(items, { b: match(0.9) }, options());
    assert.deepEqual(ids(items), ['a', 'b']);
  });
});

describe('verdicts', () => {
  test('verdictFor prefers the session verdict, then the row\'s, then none', () => {
    const v = match(0.5);
    assert.equal(verdictFor(row('a', { ai: miss() }), { a: v }), v);
    assert.deepEqual(verdictFor(row('a', { ai: miss() }), {}), miss());
    assert.equal(verdictFor(row('a'), {}), undefined);
  });

  test('confirms needs is_match === true and every category scored', () => {
    assert.equal(confirms(match(0.9, ['bac', 'xss']), ['xss', 'bac']), true);
    assert.equal(confirms(match(0.9, ['bac']), ['bac', 'xss']), false);
    assert.equal(confirms({ is_match: true }, ['bac']), false, 'no scored_categories means nothing was scored');
    assert.equal(confirms({ is_match: null, scored_categories: ['bac'] }, ['bac']), false);
    assert.equal(confirms(undefined, ['bac']), false);
  });

  test('failedIds: an error, or a partial score that did not match', () => {
    const items = ['err', 'partial', 'partial-hit', 'clean', 'unscored'].map((id) => row(id));
    const verdicts: Verdicts = {
      err: { error: 'HTTP 500' },
      partial: { is_match: false, has_errors: true, scored_categories: ['bac'] },
      'partial-hit': { is_match: true, has_errors: true, confidence: 0.9, scored_categories: ['bac'] },
      clean: miss(),
    };
    assert.deepEqual(failedIds(items, verdicts), ['err', 'partial']);
  });

  test('unscoredCount: no verdict, or one missing a selected category', () => {
    const items = ['a', 'b', 'c', 'd', 'e'].map((id) => row(id));
    const verdicts: Verdicts = {
      a: match(0.9, ['bac', 'xss']), b: miss(['bac']), c: { error: 'boom' }, d: miss(['bac', 'xss']),
    };
    assert.equal(unscoredCount(items, verdicts, ['bac', 'xss']), 3);
    assert.equal(unscoredCount(items, verdicts, ['bac']), 2);
    assert.equal(unscoredCount([row('s', { ai: miss(['bac']) })], {}, ['bac']), 0, 'a stored verdict counts');
  });
});

describe('staleCategories', () => {
  test('null when nothing is selected or every verdict covers the question', () => {
    assert.equal(staleCategories({ a: miss(['bac']) }, []), null);
    assert.equal(staleCategories({ a: miss(['bac', 'xss']), b: match(0.9, ['xss', 'bac']) }, ['bac']), null);
    assert.equal(staleCategories({}, ['bac']), null);
  });

  test('asked of every verdict: rescoring a subset does not un-stale the rest', () => {
    const verdicts: Verdicts = { fresh: miss(['bac', 'sqli']), old: miss(['bac']) };
    assert.deepEqual(staleCategories(verdicts, ['bac', 'sqli']), ['bac']);
  });

  test('a verdict that scored nothing -- an error -- says nothing about staleness', () => {
    const verdicts: Verdicts = { a: { error: 'HTTP 429' }, b: { is_match: false, scored_categories: [] } };
    assert.equal(staleCategories(verdicts, ['bac']), null);
  });
});

describe('words and estimates', () => {
  test('aiCallEstimate is one call per advisory per category, at least one category', () => {
    assert.equal(aiCallEstimate(10, 3), 30);
    assert.equal(aiCallEstimate(10, 0), 10);
    assert.equal(aiCallEstimate(0, 4), 0);
  });

  test('orderWords fit the sort field, in both directions', () => {
    const expected: Record<string, [string, string]> = {
      risk: ['most urgent first', 'least urgent first'],
      published: ['newest first', 'oldest first'],
      updated: ['most recently updated first', 'least recently updated first'],
      cve_id: ['highest CVE ID first', 'lowest CVE ID first'],
      epss_percentage: ['most likely exploited first', 'least likely exploited first'],
      epss_percentile: ['highest EPSS percentile first', 'lowest EPSS percentile first'],
    };
    assert.deepEqual(Object.keys(DIRECTION_WORDS).sort(), Object.keys(expected).sort());
    for (const [sort, [desc, asc]] of Object.entries(expected)) {
      assert.equal(orderWords(sort, 'desc'), desc);
      assert.equal(orderWords(sort, 'asc'), asc);
    }
    assert.equal(orderWords('bogus', 'desc'), 'newest first');
  });

  test('capitalize', () => {
    assert.equal(capitalize('newest first'), 'Newest first');
    assert.equal(capitalize(''), '');
  });
});

describe('flatRow', () => {
  test('KEV is blank when the source has no KEV data: "no" would claim a fact', () => {
    assert.equal(flatRow(row('a', { kev: true }), {}).kev, 'yes');
    assert.equal(flatRow(row('a', { kev: false }), {}).kev, 'no');
    assert.equal(flatRow(row('a', { kev: null }), {}).kev, '');
    assert.equal(flatRow(row('a', { kev: undefined }), {}).kev, '');
  });

  test('the ai_* columns say what the verdict was scored against', () => {
    const hit = flatRow(row('a'), { a: { is_match: true, confidence: 0.94, vuln_type: 'IDOR', reason: 'checked', scored_categories: ['bac', 'cwe:639'], matched_category: 'bac' } });
    assert.equal(hit.ai_match, 'yes');
    assert.equal(hit.ai_confidence, 0.94);
    assert.equal(hit.ai_vuln_type, 'IDOR');
    assert.equal(hit.ai_reason, 'checked');
    assert.equal(hit.ai_scored_categories, 'bac|cwe:639');
    assert.equal(hit.ai_matched_category, 'bac');
    assert.equal(hit.ai_has_errors, '');

    const err = flatRow(row('a'), { a: { error: 'HTTP 429' } });
    assert.equal(err.ai_match, 'ERROR');
    assert.equal(err.ai_reason, 'HTTP 429');
    assert.equal(err.ai_has_errors, 'yes');

    assert.equal(flatRow(row('a'), { a: { is_match: false, has_errors: true } }).ai_has_errors, 'yes');
    assert.equal(flatRow(row('a'), { a: miss() }).ai_match, 'no');

    const none = flatRow(row('a'), {});
    for (const column of ['ai_match', 'ai_confidence', 'ai_vuln_type', 'ai_reason', 'ai_scored_categories', 'ai_matched_category', 'ai_has_errors']) {
      assert.equal(none[column], '', column);
    }
  });

  test('packages, sources and lists are pipe-joined; dates are days', () => {
    const flat = flatRow(row('a', {
      packages: [
        { ecosystem: 'npm', name: 'left-pad', first_patched_version: '1.3.1' },
        { ecosystem: 'npm', name: '@scope/pkg', first_patched_version: null },
      ],
      sources: undefined,
      source: 'osv',
      cwes: ['639', '862'],
      ecosystems: ['npm'],
      published_at: '2024-09-20T10:00:00Z',
      updated_at: null,
    }), {});
    assert.equal(flat.packages, 'npm:left-pad@1.3.1|npm:@scope/pkg');
    assert.equal(flat.sources, 'osv');
    assert.equal(flat.cwes, '639|862');
    assert.equal(flat.ecosystems, 'npm');
    assert.equal(flat.published, '2024-09-20');
    assert.equal(flat.updated, '');
  });

  test('every column is a string or a number, and a hostile summary is inert in the CSV', () => {
    const flat = flatRow(row('a', { summary: '=HYPERLINK("http://evil.test","click")', cvss_score: null, epss_percentage: null }), {});
    for (const [column, value] of Object.entries(flat)) {
      assert.ok(typeof value === 'string' || typeof value === 'number', column);
    }
    assert.equal(flat.cvss, '');
    assert.equal(flat.epss, '');
    assert.equal(csvCell(flat.summary), '"\'=HYPERLINK(""http://evil.test"",""click"")"');
  });
});
