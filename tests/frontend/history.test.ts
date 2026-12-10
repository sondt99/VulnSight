// history.ts: recent searches in localStorage. Storage is user-writable and
// survives upgrades, so everything read back from it crosses a trust
// boundary; and it can be disabled or full, so nothing here may throw.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  HISTORY_MAX, LEGACY_HISTORY_KEY, categoryName, historyDetail, historyKey, historyLabel, loadHistory,
  recordSearch, sanitizeCategories, saveHistory, stateSignature,
} from '../../frontend/src/history.ts';
import type { HistoryEntry } from '../../frontend/src/types.ts';
import { CLASSES, CLASS_KEYS, MemoryStorage, NOW, asStorage, historyEntry, searchState } from './fixtures.ts';

const KEY = historyKey('scope-hash');
const PUBLISHED_LABELS = { any: 'any time', '90d': 'last 90 days', '1y': 'last year' };

function stored(value: unknown): MemoryStorage {
  const storage = new MemoryStorage();
  storage.data.set(KEY, typeof value === 'string' ? value : JSON.stringify(value));
  return storage;
}

describe('sanitizeCategories', () => {
  test('keeps known class keys and well-formed CWE keys, in order', () => {
    assert.deepEqual(sanitizeCategories(['bac', 'cwe:639'], CLASS_KEYS), ['bac', 'cwe:639']);
    assert.deepEqual(sanitizeCategories(['cwe:1', 'cwe:1234567'], CLASS_KEYS), ['cwe:1', 'cwe:1234567']);
    assert.deepEqual(sanitizeCategories(['bac', 'evil', 'cwe:639'], CLASS_KEYS), ['bac', 'cwe:639']);
  });

  test('rejects anything the backend would reject', () => {
    for (const value of [
      'nope', 'cwe:', 'cwe:0', 'cwe:012', 'cwe:79a', 'cwe-79', '639', 'cwe:12345678', 'CWE:639',
      ' cwe:639', 'cwe:639 ', 'BAC', '__proto__', 'constructor', 'bac; drop table',
    ]) {
      assert.deepEqual(sanitizeCategories([value], CLASS_KEYS), [], `must reject ${JSON.stringify(value)}`);
    }
  });

  test('rejects non-strings and non-arrays', () => {
    assert.deepEqual(sanitizeCategories([{ key: 'bac' }, null, 42, undefined, ['bac'], true], CLASS_KEYS), []);
    for (const value of ['bac', undefined, null, 42, { 0: 'bac', length: 1 }]) {
      assert.deepEqual(sanitizeCategories(value, CLASS_KEYS), [], `accepted ${JSON.stringify(value)}`);
    }
  });
});

describe('stateSignature', () => {
  test('the order categories and sources were picked in does not make a new entry', () => {
    const base = searchState({ categories: ['bac', 'cwe:639'], sources: ['ghsa', 'osv'] });
    const reordered = searchState({ categories: ['cwe:639', 'bac'], sources: ['osv', 'ghsa'] });
    assert.equal(stateSignature(base), stateSignature(reordered));
  });

  test('every other setting does', () => {
    const base = stateSignature(searchState());
    const changes: Partial<ReturnType<typeof searchState>>[] = [
      { ecosystem: 'go' }, { include_extended: false }, { severity: 'high' }, { affects: 'maven:x:y' },
      { published: '1y' }, { max_results: 200 }, { sort: 'cve_id' }, { direction: 'asc' },
      { type: 'malware' }, { sources: ['ghsa'] }, { categories: ['bac'] },
    ];
    for (const change of changes) {
      assert.notEqual(stateSignature(searchState(change)), base, JSON.stringify(change));
    }
  });

  test('does not sort the caller\'s arrays in place', () => {
    const state = searchState({ categories: ['cwe:639', 'bac'], sources: ['osv', 'ghsa'] });
    stateSignature(state);
    assert.deepEqual(state.categories, ['cwe:639', 'bac']);
    assert.deepEqual(state.sources, ['osv', 'ghsa']);
  });
});

describe('loadHistory', () => {
  test('returns the valid entries, in stored order', () => {
    const list = [historyEntry('a'), historyEntry('b')];
    assert.deepEqual(loadHistory(asStorage(stored(list)), KEY, CLASS_KEYS), list);
  });

  test('corrupt JSON, a missing key, or no storage at all is an empty list', () => {
    assert.deepEqual(loadHistory(asStorage(stored('{not json')), KEY, CLASS_KEYS), []);
    assert.deepEqual(loadHistory(asStorage(new MemoryStorage()), KEY, CLASS_KEYS), []);
    assert.deepEqual(loadHistory(null, KEY, CLASS_KEYS), []);
  });

  test('a stored value of the wrong shape is an empty list', () => {
    for (const value of [{}, '"a string"', 42, 'null', 'true', { 0: historyEntry('a') }]) {
      assert.deepEqual(loadHistory(asStorage(stored(value)), KEY, CLASS_KEYS), [], JSON.stringify(value));
    }
  });

  test('entries without a string sig, a query, or one valid category are dropped', () => {
    const good = historyEntry('good');
    const list = [
      null, 42, 'entry', [], {},
      { ...good, sig: 7 },
      { ...good, sig: undefined },
      { ...good, query: null },
      { ...good, query: 'bac' },
      { ...good, query: { ...good.query, categories: ['evil', 'cwe:0'] } },
      { ...good, query: { ...good.query, categories: 'bac' } },
      good,
    ];
    assert.deepEqual(loadHistory(asStorage(stored(list)), KEY, CLASS_KEYS), [good]);
  });

  test('a Storage that throws on read is an empty list', () => {
    const storage = stored([historyEntry('a')]);
    storage.fail = true;
    assert.deepEqual(loadHistory(asStorage(storage), KEY, CLASS_KEYS), []);
  });

  test('every entry it returns can be labelled without throwing', () => {
    const good = historyEntry('good');
    const odd = [
      { ...good, sig: 'a', query: { ...good.query, categories: ['bac', 42] } },
      { ...good, sig: 'b', query: { ...good.query, sources: 'ghsa' } },
      { ...good, sig: 'c', query: { ...good.query, sort: 5 } },
      { ...good, sig: 'd', query: { ...good.query, affects: 7 } },
    ];
    for (const entry of loadHistory(asStorage(stored(odd)), KEY, CLASS_KEYS)) {
      assert.doesNotThrow(() => historyLabel(entry.query, CLASSES, PUBLISHED_LABELS), entry.sig);
      assert.doesNotThrow(() => historyDetail(entry.query), entry.sig);
    }
  });
});

describe('saveHistory', () => {
  test(`keeps the newest HISTORY_MAX (${HISTORY_MAX})`, () => {
    const storage = new MemoryStorage();
    const list = Array.from({ length: HISTORY_MAX + 5 }, (_, i) => historyEntry(`s${i}`));
    saveHistory(asStorage(storage), KEY, list);
    const saved = JSON.parse(storage.data.get(KEY) ?? '[]') as HistoryEntry[];
    assert.equal(saved.length, HISTORY_MAX);
    assert.deepEqual(saved.map((e) => e.sig), list.slice(0, HISTORY_MAX).map((e) => e.sig));
  });

  test('round-trips through loadHistory', () => {
    const storage = new MemoryStorage();
    const list = [historyEntry('a', { matches: 3 }), historyEntry('b')];
    saveHistory(asStorage(storage), KEY, list);
    assert.deepEqual(loadHistory(asStorage(storage), KEY, CLASS_KEYS), list);
  });

  test('a full or disabled Storage, or none, is not an error', () => {
    const storage = new MemoryStorage();
    storage.fail = true;
    assert.doesNotThrow(() => saveHistory(asStorage(storage), KEY, [historyEntry('a')]));
    assert.doesNotThrow(() => saveHistory(null, KEY, [historyEntry('a')]));
  });
});

describe('recordSearch', () => {
  test('puts the new search first, stamped with now and its count', () => {
    const list = [historyEntry('old')];
    const state = searchState({ ecosystem: 'npm' });
    const next = recordSearch(list, state, 7, NOW);
    assert.deepEqual(next[0], { sig: stateSignature(state), at: NOW, count: 7, query: state });
    assert.deepEqual(next.slice(1), list);
  });

  test('a repeated search moves to the top instead of appearing twice', () => {
    const state = searchState();
    const sig = stateSignature(state);
    const list = [historyEntry('x'), historyEntry(sig, { count: 1, matches: 4 }), historyEntry('y')];
    const next = recordSearch(list, searchState({ categories: ['cwe:639', 'bac'], sources: ['osv', 'ghsa'] }), 9, NOW);
    assert.deepEqual(next.map((e) => e.sig), [sig, 'x', 'y']);
    assert.equal(next[0]?.count, 9);
    assert.equal(next[0]?.matches, undefined, 'a new run starts without the old run\'s confirmed count');
  });

  test('does not modify the list it was given', () => {
    const list = [historyEntry('a')];
    recordSearch(list, searchState(), 1, NOW);
    assert.equal(list.length, 1);
  });
});

describe('labels', () => {
  test('historyKey namespaces per account, and the legacy key is not one of them', () => {
    assert.equal(historyKey('abc'), 'vulnsight_history:abc');
    assert.notEqual(historyKey(''), LEGACY_HISTORY_KEY);
  });

  test('categoryName: the short class label, CWE-n, or the raw key', () => {
    assert.equal(categoryName('bac', CLASSES), 'Broken Access Control');
    assert.equal(categoryName('cwe:639', CLASSES), 'CWE-639');
    assert.equal(categoryName('gone', CLASSES), 'gone');
  });

  test('historyLabel names what was searched for, in words', () => {
    assert.deepEqual(historyLabel(searchState(), CLASSES, PUBLISHED_LABELS),
      ['Broken Access Control + CWE-639', 'maven']);
    assert.deepEqual(historyLabel(searchState({
      categories: ['bac', 'xss', 'cwe:639', 'cwe:79'], severity: 'high', affects: 'maven:org.example:exporter',
      published: '90d',
    }), CLASSES, PUBLISHED_LABELS), ['Broken Access Control + Cross-Site Scripting +2', 'maven', 'high', 'exporter', 'last 90 days']);
    assert.deepEqual(historyLabel(searchState({ categories: [], published: '2y' }), CLASSES, PUBLISHED_LABELS),
      ['no target', 'maven', '2y']);
  });

  test('historyLabel leaves out the settings left at "any"', () => {
    const label = historyLabel(searchState({ severity: 'any', published: 'any', affects: '' }), CLASSES, PUBLISHED_LABELS);
    assert.equal(label.length, 2);
  });

  test('historyDetail names the settings two similar entries differ by', () => {
    assert.deepEqual(historyDetail(searchState()), ['GHSA + OSV', 'max 100']);
    assert.deepEqual(historyDetail(searchState({
      sources: [], max_results: 0, sort: 'epss_percentage', direction: 'asc', type: 'malware', include_extended: false,
    })), ['no source', 'max 100', 'sorted by epss percentage', 'ascending', 'malware', 'core CWEs only']);
  });
});
