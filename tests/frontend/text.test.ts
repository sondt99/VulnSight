// text.ts: the escaping, URL, CSV and time helpers every render goes through.
// Advisory text is attacker-influenced -- OSV ingests from many community
// sources and the `malware` advisory type is supported -- so esc() and
// safeUrl() are what stand between a hostile description and the DOM.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  csvCell, esc, finiteOrNull, highlightHtml, publishedWindow, relativeTime, safeSeverity, safeUrl, severityRank,
  shortClassLabel,
} from '../../frontend/src/text.ts';
import { orderWords } from '../../frontend/src/queue.ts';
import { NOW, ORIGIN } from './fixtures.ts';

describe('esc', () => {
  test('escapes every character that can leave text or a quoted attribute', () => {
    assert.equal(esc('&'), '&amp;');
    assert.equal(esc('<'), '&lt;');
    assert.equal(esc('>'), '&gt;');
    assert.equal(esc('"'), '&quot;');
    assert.equal(esc("'"), '&#39;');
  });

  test('neutralizes the payloads that matter', () => {
    assert.equal(esc('<img src=x onerror=alert(1)>'), '&lt;img src=x onerror=alert(1)&gt;');
    assert.equal(esc('"><script>alert(1)</script>'), '&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;');
    assert.equal(esc("' onmouseover='alert(1)"), '&#39; onmouseover=&#39;alert(1)');
    assert.equal(esc('a & b'), 'a &amp; b');
    // Already-escaped input is escaped again: esc() runs once, at the sink.
    assert.equal(esc('&lt;'), '&amp;lt;');
  });

  test('coerces whatever JSON can hold instead of throwing', () => {
    // A second escaper without this coercion once threw on a numeric
    // advisory_id and blanked the whole result list.
    assert.equal(esc(42), '42');
    assert.equal(esc(0), '0');
    assert.equal(esc(null), '');
    assert.equal(esc(undefined), '');
    assert.equal(esc(true), 'true');
    assert.equal(esc(['<a>', 'b']), '&lt;a&gt;,b');
    assert.doesNotThrow(() => esc({}));
  });
});

describe('highlightHtml', () => {
  const M = (s: string): string => `<mark class="combo-hit">${s}</mark>`;

  test('marks every occurrence of every word, whatever the case', () => {
    assert.equal(highlightHtml('SQL Injection, NoSQL', 'sql'), `${M('SQL')} Injection, No${M('SQL')}`);
    assert.equal(highlightHtml('Path Traversal', 'path  TRAV'), `${M('Path')} ${M('Trav')}ersal`);
    assert.equal(highlightHtml('CWE-639', '639'), `CWE-${M('639')}`);
  });

  test('overlapping and adjacent matches become one mark', () => {
    assert.equal(highlightHtml('aaaa', 'aa a'), M('aaaa'));
    assert.equal(highlightHtml('abcd', 'ab cd'), M('abcd'));
  });

  test('escapes inside and around a mark, and never matches inside an entity', () => {
    assert.equal(highlightHtml('<b>&"x', '<'), `${M('&lt;')}b&gt;&amp;&quot;x`);
    // The query is matched against the raw text: "amp" is not in "&", "lt" is not in "<".
    assert.equal(highlightHtml('a&b<c', 'amp lt quot'), 'a&amp;b&lt;c');
    assert.equal(highlightHtml('<img src=x onerror=alert(1)>', 'img'),
      `&lt;${M('img')} src=x onerror=alert(1)&gt;`);
    assert.equal(highlightHtml(`it's`, `'`), `it${M('&#39;')}s`);
  });

  test('no query, no text or no match is escaped text alone', () => {
    assert.equal(highlightHtml('<x>', ''), '&lt;x&gt;');
    assert.equal(highlightHtml('<x>', '   '), '&lt;x&gt;');
    assert.equal(highlightHtml('<x>', 'zzz'), '&lt;x&gt;');
    assert.equal(highlightHtml(undefined, 'x'), '');
    assert.equal(highlightHtml(null, 'x'), '');
    assert.equal(highlightHtml(639, '63'), M('63') + '9');
  });

  test('marks nothing where lower-casing changes the length, rather than the wrong letters', () => {
    // "İ".toLowerCase() is two code units long, so every later offset would shift.
    assert.equal(highlightHtml('İstanbul <injection>', 'injection'), 'İstanbul &lt;injection&gt;');
  });
});

describe('safeUrl', () => {
  test('passes http and https through, escaped for an attribute', () => {
    assert.equal(safeUrl('https://github.com/advisories/GHSA-x', ORIGIN), 'https://github.com/advisories/GHSA-x');
    assert.equal(safeUrl('http://example.test/a', ORIGIN), 'http://example.test/a');
    assert.equal(safeUrl('https://x.test/a?b=1&c=2', ORIGIN), 'https://x.test/a?b=1&amp;c=2');
  });

  test('turns every other scheme into "#"', () => {
    for (const hostile of [
      'javascript:alert(1)',
      'JaVaScRiPt:alert(1)',
      '  javascript:alert(1)',
      'java\tscript:alert(1)',
      'java\nscript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'vbscript:msgbox(1)',
      'mailto:security@example.test',
      'file:///etc/passwd',
      'ftp://example.test/x',
      'blob:https://vulnsight.test/0b1e',
    ]) {
      assert.equal(safeUrl(hostile, ORIGIN), '#', `allowed ${JSON.stringify(hostile)}`);
    }
  });

  test('resolves a relative reference against the base', () => {
    assert.equal(safeUrl('/advisories/GHSA-x', ORIGIN), 'https://vulnsight.test/advisories/GHSA-x');
    assert.equal(safeUrl('detail?id=1', `${ORIGIN}/a/`), 'https://vulnsight.test/a/detail?id=1');
    // Protocol-relative is still https: allowed, and it is a real link.
    assert.equal(safeUrl('//example.test/x', ORIGIN), 'https://example.test/x');
  });

  test('never returns a character that can leave the attribute', () => {
    for (const raw of [
      'https://x.test/"><img src=x onerror=alert(1)>',
      "https://x.test/a'b",
      'https://x.test/?q="\'<>',
    ]) {
      assert.doesNotMatch(safeUrl(raw, ORIGIN), /["'<>]/, raw);
    }
  });

  test('returns "#" for values that are not URLs, without throwing', () => {
    for (const value of [null, undefined, 0, {}, '', 'http://']) {
      assert.doesNotThrow(() => safeUrl(value, ORIGIN));
    }
    assert.equal(safeUrl('http://', ORIGIN), '#');
    assert.equal(safeUrl('/relative', 'not a base'), '#');
  });
});

describe('csvCell', () => {
  test('a cell a spreadsheet would evaluate starts with an apostrophe', () => {
    for (const value of ['=2+2', '+CMD', '-1+2', '@SUM(A1:A2)', '  =HYPERLINK("x")', ' +1', '\tformula', '\rformula', '\nformula']) {
      const cell = csvCell(value);
      const decoded = cell.startsWith('"') ? cell.slice(1, -1).replace(/""/g, '"') : cell;
      assert.equal(decoded, `'${value}`, `not neutralized: ${JSON.stringify(value)}`);
    }
  });

  test('exact output for the neutralized cases', () => {
    assert.equal(csvCell('=2+2'), "'=2+2");
    assert.equal(csvCell('\tformula-like'), "'\tformula-like");
    assert.equal(csvCell('  =HYPERLINK("x")'), '"\'  =HYPERLINK(""x"")"');
    assert.equal(csvCell('\n=cmd'), '"\'\n=cmd"');
    assert.equal(csvCell('=1,2'), '"\'=1,2"');
  });

  test('ordinary text is left alone, and quoted only when it must be', () => {
    assert.equal(csvCell('ordinary text'), 'ordinary text');
    assert.equal(csvCell('a=b'), 'a=b');
    assert.equal(csvCell('alpha,beta'), '"alpha,beta"');
    assert.equal(csvCell('say "hello"'), '"say ""hello"""');
    assert.equal(csvCell('line\nbreak'), '"line\nbreak"');
    assert.equal(csvCell('cr\rhere'), '"cr\rhere"');
  });

  test('coerces numbers and empties', () => {
    assert.equal(csvCell(8.1), '8.1');
    assert.equal(csvCell(0), '0');
    assert.equal(csvCell(null), '');
    assert.equal(csvCell(undefined), '');
    // A negative number is a formula to a spreadsheet; the apostrophe keeps it
    // literal. No exported column carries one.
    assert.equal(csvCell(-1), "'-1");
  });
});

describe('relativeTime', () => {
  test('a missing or corrupt timestamp reads "just now", never "NaN" or 1970', () => {
    for (const bad of [null, undefined, 0, '', NaN, Infinity, 'nonsense', {}, []]) {
      assert.equal(relativeTime(bad, NOW), 'just now', `bad timestamp: ${String(bad)}`);
    }
  });

  test('a timestamp in the future reads "just now"', () => {
    assert.equal(relativeTime(NOW + 3_600_000, NOW), 'just now');
  });

  test('steps and their boundaries', () => {
    const ago = (ms: number): string => relativeTime(NOW - ms, NOW);
    const minute = 60_000;
    const hour = 60 * minute;
    const day = 24 * hour;
    assert.equal(ago(29_000), 'just now');
    assert.equal(ago(30_000), '1m ago');
    assert.equal(ago(5 * minute), '5m ago');
    assert.equal(ago(59 * minute), '59m ago');
    assert.equal(ago(59.5 * minute), '1h ago');
    assert.equal(ago(3 * hour), '3h ago');
    assert.equal(ago(23 * hour), '23h ago');
    assert.equal(ago(23.5 * hour), 'yesterday');
    assert.equal(ago(26 * hour), 'yesterday');
    assert.equal(ago(36 * hour), '2d ago');
    assert.equal(ago(5 * day), '5d ago');
    assert.equal(ago(400 * day), '400d ago');
  });

  test('accepts a numeric string, as a stored entry may hold one', () => {
    assert.equal(relativeTime(String(NOW - 5 * 60_000), NOW), '5m ago');
  });
});

describe('publishedWindow', () => {
  test('every option, from a fixed now', () => {
    assert.equal(publishedWindow('7d', NOW), '>=2026-12-03');
    assert.equal(publishedWindow('30d', NOW), '>=2026-11-10');
    assert.equal(publishedWindow('90d', NOW), '>=2026-09-11');
    assert.equal(publishedWindow('180d', NOW), '>=2026-06-13');
    assert.equal(publishedWindow('1y', NOW), '>=2025-12-10');
    assert.equal(publishedWindow('2y', NOW), '>=2024-12-10');
    assert.equal(publishedWindow('2020', NOW), '>=2020-01-01');
  });

  test('"any", empty and unknown values send no filter', () => {
    assert.equal(publishedWindow('any', NOW), '');
    assert.equal(publishedWindow('', NOW), '');
    assert.equal(publishedWindow('bogus', NOW), '');
    assert.equal(publishedWindow('3d', NOW), '');
  });

  test('the day is the UTC day the backend validates', () => {
    const lateEvening = Date.UTC(2026, 0, 8, 23, 59, 0);
    assert.equal(publishedWindow('7d', lateEvening), '>=2026-01-01');
  });
});

describe('finiteOrNull', () => {
  test('absence is null, not 0', () => {
    // Number(null) is 0 and finite, which once rendered "no EPSS data" as a
    // measured 0.00% exploit probability.
    assert.equal(finiteOrNull(null), null);
    assert.equal(finiteOrNull(undefined), null);
    assert.equal(finiteOrNull(''), null);
  });

  test('non-finite and non-numeric values are null', () => {
    assert.equal(finiteOrNull(NaN), null);
    assert.equal(finiteOrNull(Infinity), null);
    assert.equal(finiteOrNull('abc'), null);
    assert.equal(finiteOrNull({}), null);
  });

  test('a real zero stays zero, from a number or a string', () => {
    assert.equal(finiteOrNull(0), 0);
    assert.equal(finiteOrNull('0'), 0);
    assert.equal(finiteOrNull('0.5'), 0.5);
    assert.equal(finiteOrNull(8.1), 8.1);
  });
});

describe('severity', () => {
  test('safeSeverity keeps the five bands and nothing else', () => {
    for (const band of ['critical', 'high', 'medium', 'low', 'unknown']) {
      assert.equal(safeSeverity(band), band);
    }
    for (const other of ['CRITICAL', 'moderate', '', null, undefined, 42, '<img src=x>', 'high"']) {
      assert.equal(safeSeverity(other), 'unknown', `kept ${String(other)}`);
    }
  });

  test('severityRank orders the bands and ranks anything else as unknown', () => {
    assert.deepEqual(['critical', 'high', 'medium', 'low', 'unknown'].map(severityRank), [4, 3, 2, 1, 0]);
    assert.equal(severityRank('bogus'), 0);
    assert.equal(severityRank(null), 0);
  });
});

// Severity comes from upstream advisory data and the window from a <select>
// whose value a restored query feeds; both are looked up in object literals.
test('lookup tables ignore inherited property names', () => {
  for (const key of ['constructor', 'toString', 'valueOf', '__proto__', 'hasOwnProperty']) {
    assert.equal(safeSeverity(key), 'unknown', `safeSeverity(${key})`);
    assert.equal(severityRank(key), 0, `severityRank(${key})`);
    assert.equal(publishedWindow(key, NOW), '', `publishedWindow(${key})`);
    assert.equal(orderWords(key, 'asc'), 'oldest first', `orderWords(${key})`);
  }
});

test('shortClassLabel drops the parenthesised aliases', () => {
  assert.equal(shortClassLabel('Broken Access Control (BAC / BOLA / BFLA / IDOR)'), 'Broken Access Control');
  assert.equal(shortClassLabel('SQL Injection'), 'SQL Injection');
});
