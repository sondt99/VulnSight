// finder.ts: the bug-class / CWE finder. Ranking is what makes a 944-row
// catalog usable from one text field, so the order of results is the
// contract, not just their presence.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { COMBO_LIMIT, Catalog, classCwes, classHaystack, groupByKind } from '../../frontend/src/finder.ts';
import type { BugClass, CatalogEntry } from '../../frontend/src/types.ts';
import { BAC, CLASSES, CWE_ROWS, PROTO } from './fixtures.ts';

function loaded(classes: BugClass[] = CLASSES, rows: unknown = CWE_ROWS): Catalog {
  const catalog = new Catalog(classes);
  catalog.setRows(rows);
  return catalog;
}

const keys = (entries: CatalogEntry[]): string[] => entries.map((e) => e.key);

describe('ids', () => {
  test('an exact id beats a prefix match on a shorter or longer id', () => {
    const catalog = loaded();
    assert.equal(catalog.search('63')[0]?.key, 'cwe:63');
    assert.equal(catalog.search('639')[0]?.key, 'cwe:639');
  });

  test('an id prefix finds every id that starts with it, shorter ids first', () => {
    // 639 and 630 are the same length; 639 is covered by BAC, so it leads.
    assert.deepEqual(keys(loaded().search('63')), ['cwe:63', 'cwe:639', 'cwe:630', 'cwe:6390']);
  });

  test('"cwe-639", "CWE 639" and "cwe639" all mean CWE-639', () => {
    const catalog = loaded();
    for (const query of ['cwe-639', 'CWE-639', 'CWE 639', 'cwe639', '  639  ']) {
      assert.equal(catalog.search(query)[0]?.key, 'cwe:639', query);
    }
  });

  test('an id query does not match a curated class by number', () => {
    // Classes carry CWE ids in core/extended, not in their haystack.
    assert.ok(!keys(loaded().search('639')).includes('bac'));
  });
});

describe('names and aliases', () => {
  test('"idor" ranks the BAC class above CWE-639, whatever the KEYWORDS order', () => {
    // docs/cwe-catalog.md: a curated class is usually the better query
    // target. That held only when the term was among the first four terms,
    // because the alias list used for *scoring* was capped at four. "idor" is
    // sixth in KEYWORDS["bac"] and lost to CWE-639.
    const found = keys(loaded().search('idor'));
    assert.deepEqual(found.slice(0, 2), ['bac', 'cwe:639']);
  });

  test('every term of a class is matched on, however long the list', () => {
    const entry = new Catalog([BAC]).classEntries()[0]!;
    assert.deepEqual(entry.aliases, BAC.terms, 'the scoring alias list must not be capped');
    for (const term of ['bfla', 'privilege', 'escalat']) {
      assert.equal(loaded().search(term)[0]?.key, 'bac', term);
    }
  });

  test('community aliases on a CWE resolve', () => {
    const catalog = loaded();
    assert.ok(keys(catalog.search('bola')).includes('cwe:639'));
    assert.ok(keys(catalog.search('insecure direct object')).includes('cwe:639'));
  });

  test('"prototype pollution" surfaces the PROTO class above CWE-1321', () => {
    assert.deepEqual(keys(loaded().search('prototype pollution')).slice(0, 2), ['proto', 'cwe:1321']);
  });

  test('matching is case-insensitive and ignores surrounding space', () => {
    const catalog = loaded();
    assert.deepEqual(keys(catalog.search('  SQL Injection ')), keys(catalog.search('sql injection')));
  });

  test('every word of a multi-word query must appear', () => {
    const catalog = loaded();
    assert.ok(keys(catalog.search('traversal pathname')).includes('cwe:22'));
    assert.deepEqual(catalog.search('traversal zzzz'), []);
  });

  test('an unrelated query finds nothing, and an empty one is not a search', () => {
    const catalog = loaded();
    assert.deepEqual(catalog.search('zzzz'), []);
    assert.deepEqual(catalog.search(''), []);
    assert.deepEqual(catalog.search('   '), []);
  });
});

describe('ranking tiers', () => {
  test('on an equal text match: class, then a CWE a class covers, then any other CWE', () => {
    const cls: BugClass = { ...BAC, key: 'authz', code: 'AUTHZ', label: 'Authorization Bypass', terms: [], core: ['639'], extended: [] };
    const catalog = loaded([cls], [
      ['700', 'Authorization Bypass', '', 'Base'],
      ['639', 'Authorization Bypass', '', 'Base'],
    ]);
    assert.deepEqual(keys(catalog.search('authorization bypass')), ['authz', 'cwe:639', 'cwe:700']);
  });

  test('a word-boundary hit beats a mid-word hit', () => {
    // Ids chosen so numeric order, the tie-breaker, would say the opposite.
    const catalog = loaded([], [
      ['1', 'Open Redirect', '', 'Base'],
      ['2', 'Forced Direct Request', '', 'Base'],
    ]);
    assert.deepEqual(keys(catalog.search('direct')), ['cwe:2', 'cwe:1']);
  });

  test('an exact name beats a name prefix, which beats a word match', () => {
    const catalog = loaded([], [
      ['3', 'Weakness in parsing', '', 'Base'],
      ['2', 'Parsing errors', '', 'Base'],
      ['1', 'Parsing', '', 'Base'],
    ]);
    assert.deepEqual(keys(catalog.search('parsing')), ['cwe:1', 'cwe:2', 'cwe:3']);
  });

  test('equal scores fall back to numeric CWE order, not string order', () => {
    const catalog = loaded([], [
      ['100', 'Thing', '', 'Base'],
      ['9', 'Thing', '', 'Base'],
      ['20', 'Thing', '', 'Base'],
    ]);
    assert.deepEqual(keys(catalog.search('thing')), ['cwe:9', 'cwe:20', 'cwe:100']);
  });
});

describe('limits and hostile queries', () => {
  test(`no more than COMBO_LIMIT (${COMBO_LIMIT}) results`, () => {
    const rows = Array.from({ length: 100 }, (_, i) => [String(i + 1), `Generic weakness ${i + 1}`, '', 'Base']);
    const found = loaded([], rows).search('generic');
    assert.equal(found.length, COMBO_LIMIT);
    assert.equal(found[0]?.key, 'cwe:1');
  });

  test('regular-expression metacharacters are searched for literally', () => {
    const catalog = loaded();
    for (const query of ['(', ')', '[', ']', '{', '*', '+', '?', '.', '\\', '|', '^', '$', '.*', 'a|b', '(?=x)', "('"]) {
      assert.doesNotThrow(() => catalog.search(query), query);
    }
    // "('" is the opening of "('Prototype Pollution')": found, literally.
    assert.ok(keys(catalog.search("('prototype")).includes('cwe:1321'));
    assert.deepEqual(catalog.search('.*'), []);
  });
});

describe('groupByKind', () => {
  const entry = (kind: CatalogEntry['kind'], key: string): CatalogEntry =>
    ({ kind, key, code: key, label: key, note: '', aliases: [], hay: key });

  test('keeps score order inside each group, and the group of the best match goes first', () => {
    const groups = groupByKind([entry('cwe', 'cwe:639'), entry('class', 'bac'), entry('cwe', 'cwe:284'), entry('class', 'idor')]);
    assert.deepEqual(groups.map((g) => [g.kind, g.entries.map((e) => e.key)]),
      [['cwe', ['cwe:639', 'cwe:284']], ['class', ['bac', 'idor']]]);
    assert.deepEqual(groupByKind([]), []);
  });

  test('the first row after grouping is still the best match, so Enter adds the same entry', () => {
    const catalog = loaded();
    for (const query of ['639', 'cwe-639', 'idor', 'sql', 'injection', 'access']) {
      const matches = catalog.search(query);
      assert.ok(matches.length, query);
      assert.equal(groupByKind(matches).flatMap((g) => g.entries)[0], matches[0], query);
    }
    assert.equal(groupByKind(catalog.search('639'))[0]?.kind, 'cwe', 'a number leads with its CWE');
    assert.equal(groupByKind(catalog.search('idor'))[0]?.kind, 'class', 'an alias leads with the class');
  });

  test('loses and duplicates nothing', () => {
    const matches = loaded().search('a');
    const flat = groupByKind(matches).flatMap((g) => g.entries);
    assert.equal(flat.length, matches.length);
    assert.deepEqual(new Set(flat), new Set(matches));
  });
});

describe('setRows', () => {
  test('before the catalog arrives, and if it never does, the classes are searchable', () => {
    const catalog = new Catalog(CLASSES);
    assert.equal(catalog.hasCwes(), false);
    assert.equal(catalog.search('idor')[0]?.key, 'bac');
    for (const junk of [null, undefined, 'rows', 42, {}]) {
      catalog.setRows(junk);
      assert.equal(catalog.hasCwes(), false);
      assert.deepEqual(keys(catalog.entries), CLASSES.map((c) => c.key));
    }
  });

  test('null and numeric fields are coerced to strings', () => {
    const catalog = loaded([], [[639, 'Authorization Bypass', null, undefined]]);
    const entry = catalog.cwe('639');
    assert.ok(entry);
    assert.equal(entry.code, 'CWE-639');
    assert.equal(entry.note, '');
    assert.deepEqual(entry.aliases, []);
  });

  test('loading again replaces the CWEs rather than appending', () => {
    const catalog = loaded();
    catalog.setRows([['79', 'XSS', '', 'Base']]);
    assert.equal(catalog.entries.filter((e) => e.kind === 'cwe').length, 1);
  });

  test('a row that is not an array leaves the catalog as it was', () => {
    // loadCatalog() catches what setRows throws; the classes must survive it.
    const catalog = new Catalog(CLASSES);
    try {
      catalog.setRows([['79', 'XSS', '', 'Base'], null]);
    } catch {
      // Either skipping the row or throwing is acceptable; half a catalog is not.
    }
    const cwes = catalog.entries.filter((e) => e.kind === 'cwe').map((e) => e.key);
    assert.ok(cwes.length === 0 || cwes.join() === 'cwe:79');
    assert.deepEqual(keys(catalog.entries.filter((e) => e.kind === 'class')), CLASSES.map((c) => c.key));
  });

  test('a short row never makes "undefined" searchable', () => {
    const catalog = loaded([], [['639']]);
    assert.deepEqual(catalog.search('undefined'), []);
  });

  test('hasCwes and cwe() look up CWEs only', () => {
    const catalog = loaded();
    assert.equal(catalog.hasCwes(), true);
    assert.equal(catalog.cwe('639')?.label, 'Authorization Bypass Through User-Controlled Key');
    assert.equal(catalog.cwe('99999'), undefined);
    assert.equal(catalog.cwe('bac'), undefined);
  });
});

describe('class entries', () => {
  test('carry the code, the CWE count and a haystack of every field', () => {
    const codeless = { ...PROTO, code: '' };
    const [entry] = new Catalog([codeless]).classEntries();
    assert.ok(entry);
    assert.equal(entry.code, 'PROTO', 'a missing code falls back to the upper-cased key');
    assert.equal(entry.note, '1 CWEs');
    assert.equal(entry.hay, classHaystack(codeless));
    for (const part of ['proto', 'prototype pollution', '__proto__', 'injection', 'object.prototype']) {
      assert.ok(entry.hay.includes(part), part);
    }
  });

  test('classCwes is core then extended, and indexes coverage both ways', () => {
    assert.deepEqual(classCwes(BAC), ['284', '285', '639', '862', '863']);
    const catalog = new Catalog(CLASSES);
    assert.deepEqual(catalog.classByCwe['863']?.map((c) => c.key), ['bac']);
    assert.equal(catalog.classByCwe['22'], undefined);
  });
});
