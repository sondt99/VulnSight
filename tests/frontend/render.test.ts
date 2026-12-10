// render.ts: the HTML string builders. Every value in an advisory, a verdict,
// the CWE catalog or a stored history entry is upstream or user-writable
// content, and every builder's output goes straight into innerHTML.
//
// parseMarkup() (fixtures.ts) reads each output strictly, so a breakout from
// any value -- a tag, an attribute, an unescaped quote or ampersand -- fails
// before any assertion about content runs.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { Catalog } from '../../frontend/src/finder.ts';
import {
  classChipHtml, comboCountText, comboEmptyHtml, comboGroupHtml, comboOptionHtml, cweChipHtml, detailEmptyHtml,
  detailHtml, historyItemHtml, registerHtml, rowHtml,
} from '../../frontend/src/render.ts';
import type { Advisory, BugClass, CatalogEntry, HistoryEntry, Verdict } from '../../frontend/src/types.ts';
import {
  BAC, CLASSES, CWE_ROWS, NOW, ORIGIN, VERDICTS, advisory, classList, elements, escaped, historyEntry, hostile,
  parseMarkup, textContent, type Element,
} from './fixtures.ts';

// --- Fixtures ---------------------------------------------------------------------

const H = hostile;

/** Every string field of an advisory and its verdict, each tagged with its
 * own name so a missing escape names the field. */
const HOSTILE_ADVISORY: Advisory = advisory({
  advisory_id: H('advisory_id'),
  ghsa_id: H('ghsa_id'),
  cve_id: H('cve_id'),
  summary: H('summary'),
  // Every block kind the description reader emits, each carrying hostile
  // text, so the global rules below reach all of them and not only a
  // single plain paragraph.
  description: [
    `### ${H('description_heading')}`,
    `[${H('description_label')}]`,
    H('description'),
    `CWE-79: ${H('description_item')}`,
    '',
    '---',
    '',
    `- ${H('description_bullet')}`,
    `1. ${H('description_step')}`,
    '',
    '```',
    H('description_code'),
    '```',
    '',
    `call \`${H('description_span')}\` and org.example.very.long.name.${H('description_word')}`,
  ].join('\n'),
  severity: H('severity'),
  cvss_vector: H('cvss_vector'),
  cwe_labels: [{ id: H('cwe_id'), label: H('cwe_label') }],
  packages: [
    { ecosystem: H('pkg_ecosystem'), name: H('pkg_name'), vulnerable_version_range: H('pkg_range'), first_patched_version: H('pkg_fix') },
    { ecosystem: 'npm', name: 'second', vulnerable_version_range: '< 2', first_patched_version: '2.0.0' },
  ],
  html_url: 'javascript:alert(document.domain)',
  references: [H('reference'), 'javascript:alert(1)', 'data:text/html,<script>alert(1)</script>', 'https://example.test/ok?a=1&b="2"'],
  published_at: '<b>"pub\'</b>',
  updated_at: '<b>"upd\'</b>',
  withdrawn_at: '<b>"wdn\'</b>',
  sources: [H('source')],
  nvd_status: H('nvd_status'),
  severity_by_source: { [H('sbs_key')]: H('sbs_value') },
  kev: true,
  native: true,
  cwes: [],
});

const HOSTILE_VERDICT: Verdict = {
  is_match: true,
  confidence: 0.5,
  vuln_type: H('vuln_type'),
  reason: H('reason'),
  scored_categories: ['bac'],
  cached: true,
};

const HOSTILE_ERROR: Verdict = { error: H('error') };

const HOSTILE_CLASS: BugClass = {
  key: H('class_key'),
  code: H('class_code'),
  group: H('class_group'),
  label: H('class_label'),
  description: H('class_description'),
  terms: [H('class_term')],
  core: ['79'],
  extended: [],
};

const HOSTILE_ENTRY: CatalogEntry = {
  kind: 'cwe',
  key: H('entry_key'),
  id: '79',
  code: H('entry_code'),
  label: H('entry_label'),
  note: H('entry_note'),
  aliases: [H('alias_one'), H('alias_two')],
  hay: '',
};

const HOSTILE_HISTORY: HistoryEntry = historyEntry(H('sig'), { count: 3, matches: 1 });

/** A spread of ordinary advisories that exercises every branch a builder has. */
const ADVISORIES: Record<string, Advisory> = {
  full: advisory(),
  bare: { advisory_id: 'GO-2024-3001' },
  withdrawn: advisory({ withdrawn_at: '2024-11-02T00:00:00Z', kev: false }),
  native: advisory({ advisory_id: 'PYSEC-2024-77', ghsa_id: '', cve_id: null, native: true, cwes: [], cwe_labels: [], source: 'osv', sources: undefined }),
  zeroEpss: advisory({ epss_percentage: 0, epss_percentile: 0 }),
  noEpss: advisory({ epss_percentage: null, epss_percentile: null }),
  stringScores: advisory({ cvss_score: '9.8', epss_percentage: '0.5', epss_percentile: '0.99' }),
  manyRefs: advisory({ references: Array.from({ length: 40 }, (_, i) => `https://example.test/ref/${i}`) }),
  onePackageNoFix: advisory({ packages: [{ ecosystem: 'npm', name: 'left-pad', vulnerable_version_range: '< 1.3.1', first_patched_version: null }] }),
};

function catalog(): Catalog {
  const c = new Catalog(CLASSES);
  c.setRows(CWE_ROWS);
  return c;
}

/** Every builder, fed every fixture: the corpus the global rules run over. */
function everyOutput(): [string, string][] {
  const out: [string, string][] = [];
  const advisories = { ...ADVISORIES, hostile: HOSTILE_ADVISORY };
  const verdicts = { ...VERDICTS, hostile: HOSTILE_VERDICT, hostileError: HOSTILE_ERROR };
  for (const [a, adv] of Object.entries(advisories)) {
    for (const [v, verdict] of Object.entries(verdicts)) {
      out.push([`rowHtml(${a}, ${v})`, rowHtml(adv, verdict, v === 'match')]);
      out.push([`detailHtml(${a}, ${v})`, detailHtml(adv, verdict, ORIGIN)]);
    }
  }
  out.push(['detailEmptyHtml()', detailEmptyHtml()]);
  const cat = catalog();
  for (const entry of cat.entries) {
    const coveredBy = entry.id ? cat.classByCwe[entry.id]?.[0] : undefined;
    out.push([`comboOptionHtml(${entry.key})`, comboOptionHtml(entry, 0, true, false, coveredBy)]);
    out.push([`comboOptionHtml(${entry.key}, picked)`, comboOptionHtml(entry, 1, false, true, BAC)]);
  }
  out.push(['comboOptionHtml(hostile)', comboOptionHtml(HOSTILE_ENTRY, 0, true, false, HOSTILE_CLASS)]);
  out.push(['comboOptionHtml(hostile, picked)', comboOptionHtml(HOSTILE_ENTRY, 1, false, true, undefined)]);
  for (const query of ['injection', 'sql', '639', 'access control']) {
    for (const entry of cat.entries) out.push([`comboOptionHtml(${entry.key}, "${query}")`, comboOptionHtml(entry, 0, false, false, undefined, query)]);
  }
  // A query can be anything typed, including pieces of markup and entities.
  for (const query of ['<img', 'img src', '&', 'amp', '"', "'", 'onerror=alert(1)', 'alias', '<', '>']) {
    out.push([`comboOptionHtml(hostile, ${JSON.stringify(query)})`, comboOptionHtml(HOSTILE_ENTRY, 0, true, false, HOSTILE_CLASS, query)]);
  }
  out.push(['comboGroupHtml(class)', comboGroupHtml('class')]);
  out.push(['comboGroupHtml(cwe)', comboGroupHtml('cwe')]);
  out.push(['comboEmptyHtml', comboEmptyHtml('nothing like this', false, 29)]);
  out.push(['comboEmptyHtml(hostile)', comboEmptyHtml(H('query'), false, 29)]);
  out.push(['comboEmptyHtml(hostile, catalog failed)', comboEmptyHtml(H('query'), true, 29)]);
  out.push(['registerHtml(CLASSES)', registerHtml(CLASSES, new Set(['bac']))]);
  out.push(['registerHtml(hostile)', registerHtml([HOSTILE_CLASS, ...CLASSES], new Set([HOSTILE_CLASS.key]))]);
  for (const c of CLASSES) out.push([`classChipHtml(${c.key})`, classChipHtml(c)]);
  out.push(['classChipHtml(hostile)', classChipHtml(HOSTILE_CLASS)]);
  out.push(['cweChipHtml(639)', cweChipHtml('639', 'Authorization Bypass Through User-Controlled Key')]);
  out.push(['cweChipHtml(hostile)', cweChipHtml(H('chip_id'), H('chip_label'))]);
  out.push(['historyItemHtml', historyItemHtml(historyEntry('sig'), ['Broken Access Control', 'maven'], ['GHSA', 'max 100'])]);
  out.push(['historyItemHtml(no matches)', historyItemHtml(historyEntry('sig', { matches: undefined, count: 1 }), ['x'], ['y'])]);
  out.push(['historyItemHtml(hostile)', historyItemHtml(HOSTILE_HISTORY, [H('label_one'), H('label_two')], [H('detail')])]);
  return out;
}

const TAGS = new Set([
  'a', 'article', 'b', 'br', 'button', 'code', 'dd', 'div', 'dl', 'dt', 'h2', 'h3', 'h4', 'hr', 'li', 'mark', 'ol', 'p', 'pre',
  'progress', 'section', 'span', 'table', 'tbody', 'td', 'th', 'thead', 'time', 'tr', 'ul', 'wbr',
]);

/** Every element in an output. */
function parsed(html: string): Element[] {
  return elements(parseMarkup(html));
}

function assertEscaped(html: string, fields: string[], where: string): void {
  for (const field of fields) {
    assert.ok(html.includes(escaped(H(field))), `${where}: ${field} is missing or not escaped`);
  }
}

// --- Global rules -------------------------------------------------------------------

describe('every builder, every fixture', () => {
  const outputs = everyOutput();

  test('parses as well-formed markup with no breakout', () => {
    for (const [where, html] of outputs) {
      assert.doesNotThrow(() => parseMarkup(html), where);
    }
  });

  test('uses only the expected elements, and never a handler, src or style attribute', () => {
    // The CSP refuses inline style ("style-src 'self'"), so a style= attribute
    // is silently dropped: a meter drawn with style="width: 40%" renders empty.
    for (const [where, html] of outputs) {
      assert.doesNotMatch(html, /\sstyle\s*=/i, `${where} emits a style attribute`);
      for (const element of parsed(html)) {
        assert.ok(TAGS.has(element.name), `${where}: <${element.name}>`);
        for (const name of element.attrs.keys()) {
          assert.ok(!/^on/i.test(name), `${where}: <${element.name} ${name}>`);
          assert.ok(!['style', 'src', 'srcdoc', 'formaction'].includes(name), `${where}: <${element.name} ${name}>`);
        }
      }
    }
  });

  test('links only to http(s), always in a new tab without an opener', () => {
    for (const [where, html] of outputs) {
      for (const link of parsed(html).filter((e) => e.name === 'a')) {
        const href = link.attrs.get('href') ?? '';
        // A raw ' is inert inside a double-quoted attribute, and
        // encodeURIComponent() leaves it alone in the NVD link.
        assert.ok(href === '#' || /^https?:\/\/[^\s"<>]+$/.test(href), `${where}: href=${JSON.stringify(href)}`);
        assert.equal(link.attrs.get('target'), '_blank', where);
        assert.equal(link.attrs.get('rel'), 'noopener noreferrer', where);
      }
    }
  });

  test('says things in words: no shouted labels and no middle-dot chains', () => {
    // Every qualifier on a card was once typed in capitals -- NO CWE · AI,
    // KEV / EXPLOITED, 42% · CACHED · PARTIAL -- where no text-transform rule
    // could see it. Acronyms have no lowercase form; ids come from the data.
    const allowed = new Set(['AI', 'API', 'CISA', 'CSV', 'CVE', 'CVSS', 'CWE', 'EPSS', 'GHSA', 'ID', 'JSON', 'KEV', 'NVD', 'OSV', 'URL']);
    const fixtureWords = JSON.stringify([ADVISORIES, VERDICTS, CLASSES, CWE_ROWS]).match(/\b[A-Z][A-Z0-9]+\b/g) ?? [];
    for (const word of fixtureWords) allowed.add(word);
    for (const [where, html] of outputs.filter(([w]) => !w.includes('hostile'))) {
      const text = textContent(parseMarkup(html), ' ');
      const shouted = (text.match(/\b[A-Z][A-Z0-9]+\b/g) ?? []).filter((w) => !allowed.has(w));
      assert.deepEqual(shouted, [], `${where} shouts`);
      assert.ok(!text.includes('·'), `${where} chains facts with middle dots`);
    }
  });

  test('the monospace face wraps only identifiers', () => {
    // Mono means "this is a code the reader may copy": a CWE, CVE or GHSA
    // id, a CVSS vector, a version. It was once texture on labels, buttons
    // and "4 hours ago".
    const mono = new Set(['font-mono', 'chip-code', 'combo-code', 'row-id']);
    for (const [where, html] of outputs.filter(([w]) => !/hostile|onePackageNoFix|native|bare/.test(w))) {
      for (const element of parsed(html).filter((e) => classList(e).some((c) => mono.has(c)))) {
        const text = textContent(element).trim();
        assert.ok(isIdentifier(text), `${where}: ${JSON.stringify(text)} is set in mono`);
      }
    }
  });

  test('a missing CVE or fix version is not set in mono', () => {
    for (const adv of [ADVISORIES.native!, ADVISORIES.onePackageNoFix!]) {
      for (const element of parsed(detailHtml(adv, undefined, ORIGIN)).filter((e) => classList(e).includes('font-mono'))) {
        assert.ok(isIdentifier(textContent(element).trim()), textContent(element));
      }
    }
  });
});

/** A code (CWE-639, GHSA-…, PYSEC-2024-77, BAC), a CVSS vector, or one or
 * more comma-separated version constraints. */
function isIdentifier(text: string): boolean {
  if (/^[A-Z][A-Z0-9]*(?:-[A-Za-z0-9]+)*$/.test(text)) return true;
  if (/^CVSS:\d\.\d(?:\/[A-Za-z]+:[A-Za-z])+$/.test(text)) return true;
  return text.split(/,\s*/).every((part) => /^(?:[<>=!~^]{1,2}\s*)?v?\d[\w.+-]*$/.test(part));
}

test('isIdentifier itself tells codes from prose', () => {
  for (const ok of ['CWE-639', 'GHSA-2x5q-9f8h-4m3c', 'CVE-2024-12345', 'PYSEC-2024-77', 'BAC', '1.4.2', '>= 1.0.0, < 1.4.2',
    'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N']) {
    assert.ok(isIdentifier(ok), ok);
  }
  for (const prose of ['none yet', 'no CVE', '4 hours ago', 'Retry', 'Memory & concurrency', '']) {
    assert.ok(!isIdentifier(prose), prose);
  }
});

// --- Per-builder escaping -------------------------------------------------------------

describe('escaping, field by field', () => {
  test('rowHtml', () => {
    const html = rowHtml(HOSTILE_ADVISORY, HOSTILE_VERDICT, true);
    assertEscaped(html, ['summary', 'advisory_id', 'ghsa_id', 'pkg_name', 'pkg_fix'], 'rowHtml');
    assert.ok(html.includes('&lt;b&gt;&quot;pub&#39;'), 'rowHtml: published_at');
    assert.match(html, /data-sev="unknown"/, 'a severity outside the five bands is "unknown"');
    const row = parsed(html)[0]!;
    assert.equal(row.attrs.get('data-id'), H('advisory_id'), 'the id round-trips through the attribute intact');
    assert.equal(row.attrs.get('id'), `row-${H('advisory_id')}`);
  });

  test('rowHtml falls back to the id when there is no summary', () => {
    const html = rowHtml({ ...HOSTILE_ADVISORY, summary: '' }, undefined, false);
    assert.equal(textContent(parsed(html).find((e) => classList(e).includes('row-title'))!), H('advisory_id'));
  });

  test('detailHtml', () => {
    const html = detailHtml(HOSTILE_ADVISORY, HOSTILE_VERDICT, ORIGIN);
    assertEscaped(html, [
      'advisory_id', 'ghsa_id', 'cve_id', 'summary', 'description', 'cvss_vector', 'cwe_id', 'cwe_label', 'pkg_ecosystem',
      'pkg_name', 'pkg_range', 'pkg_fix', 'nvd_status', 'sbs_value', 'reference', 'vuln_type', 'reason',
    ], 'detailHtml');
    // Upper-cased before escaping: the oracle has to follow.
    assert.ok(html.includes(escaped(H('sbs_key').toUpperCase())), 'detailHtml: severity_by_source key');
    assert.ok(html.includes(escaped(H('source').toUpperCase())), 'detailHtml: sources');
    for (const date of ['pub', 'upd', 'wdn']) assert.ok(html.includes(`&lt;b&gt;&quot;${date}&#39;`), `detailHtml: ${date}`);
    // Each block of the description, escaped where it lands. A long word
    // gains <wbr> break points after its own punctuation (the hostile
    // strings run into one word, and their names carry "_"), which are not
    // text: with them removed, every field is the escaped original, intact.
    assertEscaped(html.replaceAll('<wbr>', ''), [
      'description_heading', 'description_label', 'description_item', 'description_bullet',
      'description_step', 'description_code', 'description_span', 'description_word',
    ], 'detailHtml description');
  });

  test('the description wraps where the reader is, not where its author was', () => {
    // GHSA sends Markdown hard-wrapped near 70 columns. Kept as typed, a
    // sentence broke wherever the author's editor wrapped it.
    const html = detailHtml({ ...ADVISORIES.full!, description: 'An authenticated user in any\nrealm can delete alarms.' },
                            undefined, ORIGIN);
    assert.ok(html.includes('<p>An authenticated user in any realm can delete alarms.</p>'), html);
    assert.ok(!html.includes('realm can delete alarms.</p>\n'), 'the author\'s newline survived');
  });

  test('detailHtml escapes the error and the retry id of a failed verdict', () => {
    const html = detailHtml(HOSTILE_ADVISORY, HOSTILE_ERROR, ORIGIN);
    assertEscaped(html, ['error'], 'detailHtml(error)');
    const retry = parsed(html).find((e) => e.attrs.has('data-retry'))!;
    assert.equal(retry.attrs.get('data-retry'), H('advisory_id'));
  });

  test('detailHtml builds the NVD link with encodeURIComponent', () => {
    const html = detailHtml(HOSTILE_ADVISORY, undefined, ORIGIN);
    const nvd = parsed(html).find((e) => e.name === 'a' && (e.attrs.get('href') ?? '').startsWith('https://nvd.nist.gov/'))!;
    assert.equal(nvd.attrs.get('href'), `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(H('cve_id'))}`);
    assert.equal(textContent(nvd), H('cve_id'));
    const ordinary = parsed(detailHtml(advisory(), undefined, ORIGIN)).find((e) => textContent(e) === 'CVE-2024-12345' && e.name === 'a')!;
    assert.equal(ordinary.attrs.get('href'), 'https://nvd.nist.gov/vuln/detail/CVE-2024-12345');
  });

  test('detailHtml links only http(s) references and keeps the rest as text', () => {
    const rendered = parsed(detailHtml(HOSTILE_ADVISORY, undefined, ORIGIN));
    const links = rendered.filter((e) => e.name === 'a');
    const byText = new Map(links.map((a) => [textContent(a), a.attrs.get('href')]));
    const texts = new Set(rendered.filter((e) => e.name === 'span').map((e) => textContent(e)));
    // A refused URL is shown, not linked: a link to "#" looked clickable
    // and did nothing.
    for (const refused of ['javascript:alert(1)', 'data:text/html,<script>alert(1)</script>']) {
      assert.equal(byText.has(refused), false, `${refused} must not be a link`);
      assert.ok(texts.has(refused), `${refused} must still be shown`);
    }
    assert.equal(byText.get('https://example.test/ok?a=1&b="2"'), 'https://example.test/ok?a=1&b=%222%22');
    // The advisory's own link: html_url was javascript:, so the id is text.
    assert.equal(byText.has(H('ghsa_id')), false);
    assert.ok(texts.has(H('ghsa_id')));
    // A relative reference resolves against the page, so it is same-origin.
    const relative = parsed(detailHtml(advisory({ references: ['/api/docs'] }), undefined, ORIGIN))
      .find((e) => e.name === 'a' && textContent(e) === '/api/docs')!;
    assert.equal(relative.attrs.get('href'), `${ORIGIN}/api/docs`);
  });

  test('detailHtml shows at most 25 references', () => {
    const refs = parsed(detailHtml(ADVISORIES.manyRefs!, undefined, ORIGIN))
      .filter((e) => e.name === 'a' && (e.attrs.get('href') ?? '').startsWith('https://example.test/ref/'));
    assert.equal(refs.length, 25);
  });

  test('comboOptionHtml', () => {
    const html = comboOptionHtml(HOSTILE_ENTRY, 3, false, false, HOSTILE_CLASS);
    assertEscaped(html, ['entry_key', 'entry_code', 'entry_label', 'entry_note', 'alias_one', 'alias_two', 'class_label', 'class_code'],
      'comboOptionHtml');
    const option = parsed(html)[0]!;
    assert.equal(option.attrs.get('data-key'), H('entry_key'));
    assert.equal(option.attrs.get('id'), 'cwe-option-3');
  });

  test('comboOptionHtml marks a picked entry and shows at most four aliases', () => {
    const entry: CatalogEntry = { ...HOSTILE_ENTRY, aliases: ['a1', 'a2', 'a3', 'a4', 'a5', 'a6'] };
    const option = parsed(comboOptionHtml(entry, 0, true, true, undefined))[0]!;
    assert.equal(option.attrs.get('aria-disabled'), 'true');
    assert.equal(option.attrs.get('aria-selected'), 'true');
    const alias = elements(option).find((e) => classList(e).includes('combo-alias'))!;
    assert.equal(textContent(alias), 'a1, a2, a3, a4');
    assert.equal(alias.attrs.get('title'), 'a1, a2, a3, a4, a5, a6', 'the title carries all of them');
    assert.equal(textContent(elements(option).find((e) => classList(e).includes('combo-note'))!), 'added');
  });

  test('comboOptionHtml marks what matched in the code, the name and the aliases, and reads the same', () => {
    const entry: CatalogEntry = {
      kind: 'cwe', key: 'cwe:89', id: '89', code: 'CWE-89', note: 'Base',
      label: "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
      aliases: ['SQL Injection', 'SQLi'], hay: '',
    };
    const option = parsed(comboOptionHtml(entry, 0, true, false, undefined, 'sql'))[0]!;
    const hits = elements(option).filter((e) => e.name === 'mark').map((e) => textContent(e));
    assert.deepEqual(hits, ['SQL', 'SQL', 'SQL', 'SQL'], 'two in the name, one in each alias');
    const part = (cls: string): Element => elements(option).find((e) => classList(e).includes(cls))!;
    assert.equal(textContent(part('combo-label')), entry.label, 'marks change no text');
    assert.equal(textContent(part('combo-alias')), 'SQL Injection, SQLi');
    assert.equal(textContent(part('combo-code')), 'CWE-89');
    assert.equal(elements(part('combo-code')).filter((e) => e.name === 'mark').length, 0);
    const byNumber = parsed(comboOptionHtml(entry, 0, true, false, undefined, '89'))[0]!;
    assert.deepEqual(elements(byNumber).filter((e) => e.name === 'mark').map((e) => textContent(e)), ['89']);
  });

  test('comboOptionHtml keeps hostile data escaped whatever the query marks', () => {
    for (const query of ['<img', '&', 'amp', '"', "'", 'onerror', 'entry_label']) {
      const html = comboOptionHtml(HOSTILE_ENTRY, 0, true, false, HOSTILE_CLASS, query);
      assert.doesNotThrow(() => parseMarkup(html), query);
      const option = parsed(html)[0]!;
      const label = elements(option).find((e) => classList(e).includes('combo-label'))!;
      assert.equal(textContent(label), HOSTILE_ENTRY.label, `query ${JSON.stringify(query)}`);
      assert.ok(!/<img/i.test(html), `query ${JSON.stringify(query)} let markup through`);
    }
  });

  test('comboGroupHtml is a presentational heading, not an option', () => {
    for (const [kind, name] of [['class', 'Bug classes'], ['cwe', 'CWEs']] as const) {
      const heading = parsed(comboGroupHtml(kind))[0]!;
      assert.equal(heading.attrs.get('role'), 'presentation');
      assert.equal(textContent(heading), name);
    }
  });

  test('comboEmptyHtml escapes the query and says what to try', () => {
    const html = comboEmptyHtml(H('query'), false, 29);
    assertEscaped(html, ['query'], 'comboEmptyHtml');
    const row = parsed(html)[0]!;
    assert.equal(row.attrs.get('role'), 'presentation');
    assert.match(textContent(row), /No bug class or CWE matches/);
    assert.match(textContent(row), /Try a CWE number/);
    const failed = textContent(parsed(comboEmptyHtml('x', true, 29))[0]!);
    assert.match(failed, /did not load, so only the 29 bug classes were searched/);
  });

  test('comboCountText counts, and says a full list may hold more', () => {
    assert.equal(comboCountText(1, 40), '1 match');
    assert.equal(comboCountText(7, 40), '7 matches');
    assert.equal(comboCountText(40, 40), 'First 40 matches. Type more to narrow them.');
  });

  test('registerHtml', () => {
    const html = registerHtml([HOSTILE_CLASS], new Set([HOSTILE_CLASS.key]));
    assertEscaped(html, ['class_group', 'class_key', 'class_label', 'class_description'], 'registerHtml');
    const entry = parsed(html).find((e) => e.attrs.has('data-class'))!;
    assert.equal(entry.attrs.get('data-class'), H('class_key'));
    assert.equal(entry.attrs.get('aria-pressed'), 'true');
  });

  test('chips', () => {
    assertEscaped(classChipHtml(HOSTILE_CLASS), ['class_key', 'class_label'], 'classChipHtml');
    assertEscaped(cweChipHtml(H('chip_id'), H('chip_label')), ['chip_id', 'chip_label'], 'cweChipHtml');
    const drop = parsed(cweChipHtml(H('chip_id'), 'x')).find((e) => e.attrs.has('data-drop-cwe'))!;
    assert.equal(drop.attrs.get('data-drop-cwe'), H('chip_id'));
  });

  test('historyItemHtml', () => {
    const html = historyItemHtml(HOSTILE_HISTORY, [H('label_one'), H('label_two')], [H('detail')]);
    assertEscaped(html, ['sig', 'label_one', 'label_two', 'detail'], 'historyItemHtml');
    for (const button of parsed(html).filter((e) => e.name === 'button')) {
      assert.equal(button.attrs.get('data-sig'), H('sig'));
    }
  });

  test('historyItemHtml renders counts as numbers, whatever storage held', () => {
    const odd = { ...historyEntry('s'), count: '<b>7</b>', matches: '<i>2</i>' } as unknown as HistoryEntry;
    const text = textContent(parseMarkup(historyItemHtml(odd, ['x'], ['y'])));
    assert.ok(text.includes('0 results'), text);
    assert.ok(!text.includes('confirmed'), 'a non-numeric matches count is left out, not shown as NaN');
    const one = textContent(parseMarkup(historyItemHtml(historyEntry('s', { count: 1, matches: 0, at: NOW }), ['x'], ['y'])));
    assert.ok(one.includes('1 result') && !one.includes('1 results'), one);
    assert.ok(one.includes('0 confirmed'), 'zero confirmed is a result, not an absence');
  });
});

// --- Content ---------------------------------------------------------------------------

describe('what the builders say', () => {
  const dd = (html: string, term: string): string => {
    const all = parsed(html);
    const index = all.findIndex((e) => e.name === 'dt' && textContent(e) === term);
    assert.notEqual(index, -1, `no <dt>${term}</dt>`);
    return textContent(all.slice(index + 1).find((e) => e.name === 'dd')!);
  };

  test('EPSS absent reads "no data", not a measured 0.00%', () => {
    assert.equal(dd(detailHtml(ADVISORIES.noEpss!, undefined, ORIGIN), 'EPSS'), 'no data');
    assert.equal(dd(detailHtml(ADVISORIES.bare!, undefined, ORIGIN), 'EPSS'), 'no data');
    assert.equal(dd(detailHtml(advisory({ epss_percentage: '' }), undefined, ORIGIN), 'EPSS'), 'no data');
  });

  test('a measured zero is shown as one', () => {
    assert.equal(dd(detailHtml(ADVISORIES.zeroEpss!, undefined, ORIGIN), 'EPSS'),
      '0.00% chance of exploitation in 30 days, higher than 0% of CVEs');
  });

  test('EPSS and CVSS read from numbers or numeric strings', () => {
    const html = detailHtml(ADVISORIES.stringScores!, undefined, ORIGIN);
    assert.equal(dd(html, 'EPSS'), '50.00% chance of exploitation in 30 days, higher than 99% of CVEs');
    assert.ok(dd(html, 'CVSS').startsWith('9.8'));
    assert.equal(dd(detailHtml(advisory({ cvss_score: null }), undefined, ORIGIN), 'CVSS'), 'not scored');
  });

  test('the row shows CVSS only when there is a score', () => {
    const score = (a: Advisory): string => textContent(parsed(rowHtml(a, undefined, false)).find((e) => classList(e).includes('row-score'))!);
    assert.equal(score(advisory({ cvss_score: 8.123 })), '8.1CVSS');
    assert.equal(score(advisory({ cvss_score: null })), '');
    assert.equal(score(advisory({ cvss_score: 'n/a' })), '');
  });

  test('the verdict block names each state', () => {
    const state = (v: Verdict | undefined): string =>
      textContent(parsed(detailHtml(advisory(), v, ORIGIN)).find((e) => classList(e).includes('verdict-state'))!);
    assert.equal(state(undefined), 'Not classified yet');
    assert.equal(state(VERDICTS.match), 'Confirmed match');
    assert.equal(state(VERDICTS.nomatch), 'Not a match');
    assert.equal(state(VERDICTS.partial), 'Scored in part');
    assert.equal(state(VERDICTS.error), 'AI error');
  });

  test('a quota or rate-limit error is explained rather than echoed', () => {
    const html = detailHtml(advisory(), VERDICTS.quota, ORIGIN);
    assert.ok(textContent(parseMarkup(html)).includes('rate-limiting or out of credit'));
    assert.ok(!html.includes('HTTP 429'));
  });

  test('confidence is a <progress> value, not a styled width', () => {
    const meter = parsed(detailHtml(advisory(), VERDICTS.match, ORIGIN)).find((e) => e.name === 'progress')!;
    assert.equal(meter.attrs.get('value'), '94');
    assert.equal(meter.attrs.get('max'), '100');
  });

  test('the row\'s verdict mark', () => {
    const mark = (v: Verdict | undefined): string =>
      parsed(rowHtml(advisory(), v, false)).filter((e) => classList(e).includes('verdict-mark')).map((e) => textContent(e)).join('|');
    assert.equal(mark(undefined), '');
    assert.equal(mark(VERDICTS.match), 'Confirmed 94%');
    assert.equal(mark(VERDICTS.nomatch), 'Not a match 81%');
    assert.equal(mark(VERDICTS.partial), 'AI scored in part');
    assert.equal(mark(VERDICTS.error), 'AI error');
  });

  test('a register entry says two things: the class and its CWE count', () => {
    // It said four: a mono code in a gutter spelt the name a second time, and
    // a track drew the count printed above it as a length.
    const html = registerHtml(CLASSES, new Set(['xss']));
    const entries = parsed(html).filter((e) => classList(e).includes('register-entry'));
    assert.equal(entries.length, CLASSES.length);
    for (const [i, entry] of entries.entries()) {
      const parts = entry.children.filter((c): c is Element => typeof c !== 'string');
      assert.deepEqual(parts.map((p) => classList(p).join(' ')), ['register-label', 'register-count']);
      const cls = CLASSES[i]!;
      const n = cls.core.length + cls.extended.length;
      assert.equal(textContent(parts[1]!), `${n} CWE${n === 1 ? '' : 's'}`);
      assert.ok(!textContent(entry).includes(` ${cls.code} `), `${cls.key}: the code is back`);
      assert.equal(entry.attrs.get('aria-pressed'), String(cls.key === 'xss'));
    }
  });

  test('the register groups classes by family, in declaration order', () => {
    const families = parsed(registerHtml(CLASSES, new Set())).filter((e) => e.name === 'h4').map((e) => textContent(e));
    assert.deepEqual(families, ['Access control & auth', 'Injection']);
  });

  test('a class chip shows the short label and keeps the full one as its title', () => {
    const text = parsed(classChipHtml(BAC)).find((e) => classList(e).includes('chip-text'))!;
    assert.equal(textContent(text), 'Broken Access Control');
    assert.equal(text.attrs.get('title'), BAC.label);
  });
});
