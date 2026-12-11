// board.ts: the repository board's rows and the notes above them. What the
// board claims has to match what it counted, because a reader acts on it.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ageNote, aiNote, boardHtml, boardRowHtml, countNote, kindNote } from '../../frontend/src/board.ts';
import type { Board, BoardRepo } from '../../frontend/src/board.ts';

const ORIGIN = 'https://vulnsight.test';

function repo(over: Partial<BoardRepo> = {}): BoardRepo {
  return {
    repo: 'github.com/acme/thing',
    kind: 'library',
    kind_reason: 'its description says "framework"',
    url: 'https://github.com/acme/thing',
    advisories: 12,
    confirmed: 9,
    scored: 10,
    worst_severity: 'critical',
    last_published: '2026-11-02',
    top_cwes: ['639', '862'],
    advisory_ids: ['GHSA-a', 'GHSA-b'],
    ...over,
  };
}

function board(over: Partial<Board> = {}): Board {
  return {
    query: { categories: ['bac'], ecosystem: 'any', years: 3, kinds: [] },
    repos: [repo()],
    total_repos: 1,
    total_repos_unfiltered: 1,
    advisories: 40,
    truncated: false,
    built_at: 1_800_000_000,
    age_hours: 0,
    cached: false,
    warnings: [],
    ...over,
  };
}

describe('what a row shows', () => {
  test('the rank, the name, the count and what qualifies it', () => {
    const html = boardRowHtml(repo(), 1, ORIGIN);
    assert.match(html, />1</);
    assert.match(html, /github\.com\/acme\/thing/);
    assert.match(html, /<b>12<\/b> advisories/);
    assert.match(html, /data-sev="critical"/);
    assert.match(html, /AI 9 of 10/);
    assert.match(html, /last 2026-11-02/);
    assert.match(html, /<span>CWE-639<\/span><span>CWE-862<\/span>/);
  });

  test('one advisory is not "1 advisories"', () => {
    assert.match(boardRowHtml(repo({ advisories: 1 }), 1, ORIGIN), /<b>1<\/b> advisory</);
  });

  test('the repository is a link that opens away from the page', () => {
    const html = boardRowHtml(repo(), 1, ORIGIN);
    assert.match(html, /href="https:\/\/github\.com\/acme\/thing"/);
    assert.match(html, /rel="noopener noreferrer"/);
  });

  test('a row offers to open the advisories behind it', () => {
    assert.match(boardRowHtml(repo(), 3, ORIGIN), /data-open="github\.com\/acme\/thing"/);
  });

  test('an unscored repository says so rather than claiming 0 of 0', () => {
    assert.equal(aiNote(repo({ confirmed: 0, scored: 0 })), 'not scored');
    assert.equal(aiNote(repo({ confirmed: 0, scored: 4 })), '0 of 4');
  });

  test('an undated repository says so rather than showing nothing', () => {
    assert.match(boardRowHtml(repo({ last_published: null }), 1, ORIGIN), /undated/);
  });

  test('a severity outside the five bands is unknown, not printed as given', () => {
    const html = boardRowHtml(repo({ worst_severity: 'catastrophic' }), 1, ORIGIN);
    assert.match(html, /data-sev="unknown"/);
    assert.ok(!html.includes('catastrophic'), html);
  });

  test('a repository name is text, not markup', () => {
    const hostile = '<img src=x onerror=alert(1)>"\'&';
    const html = boardRowHtml(repo({ repo: hostile, top_cwes: [hostile] }), 1, ORIGIN);
    assert.ok(!html.includes('<img'), html);
    assert.match(html, /&lt;img/);
  });

  test('a link anywhere but http(s) is refused', () => {
    for (const url of ['javascript:alert(1)', 'data:text/html,<script>', 'file:///etc/passwd']) {
      const html = boardRowHtml(repo({ url }), 1, ORIGIN);
      assert.ok(!html.includes(url), html);
      assert.match(html, /href="#"/);
    }
  });
});

describe('what a repository is', () => {
  test('the kind is a word on the row, and the evidence is its title', () => {
    const html = boardRowHtml(repo({ kind: 'library', kind_reason: 'tagged "sdk"' }), 1, ORIGIN);
    assert.match(html, /<span>library<\/span>/);
    assert.match(html, /data-kind="library"/);
    assert.match(html, /title="tagged &quot;sdk&quot;"/);
  });

  test('unknown is left off the row rather than printed as a label', () => {
    const html = boardRowHtml(repo({ kind: 'unknown', kind_reason: 'nothing says' }), 1, ORIGIN);
    assert.ok(!html.includes('<span>unknown</span>'), html);
    assert.match(html, /data-kind="unknown"/, 'the filter still needs to see it');
    assert.match(html, /title="nothing says"/);
  });

  test('a kind nobody defined is not printed', () => {
    assert.equal(kindNote(repo({ kind: 'something-else' })), '');
  });

  test('the count line says the filter cut the board', () => {
    assert.match(countNote(board({
      query: { categories: ['bac'], ecosystem: 'any', years: 3, kinds: ['library'] },
      total_repos: 14, total_repos_unfiltered: 52,
    })), /^14 of 52 repositories /);
  });
});

describe('what the board says about itself', () => {
  test('how old it is, in the coarsest unit still true', () => {
    assert.equal(ageNote(board()), 'built just now');
    assert.equal(ageNote(board({ cached: true, age_hours: 0.4 })), 'built less than an hour ago');
    assert.equal(ageNote(board({ cached: true, age_hours: 1.2 })), 'built 1 hour ago');
    assert.equal(ageNote(board({ cached: true, age_hours: 5 })), 'built 5 hours ago');
    assert.equal(ageNote(board({ cached: true, age_hours: 26 })), 'built 1 day ago');
    assert.equal(ageNote(board({ cached: true, age_hours: 100 })), 'built 4 days ago');
  });

  test('what it counted, and that it hit a ceiling when it did', () => {
    assert.equal(countNote(board({ total_repos: 12, advisories: 40 })),
                 '12 repositories across 40 advisories, built just now');
    assert.match(countNote(board({ truncated: true, advisories: 5000 })),
                 /across the 5000 most recent advisories/);
  });

  test('one repository is not "1 repositories"', () => {
    assert.match(countNote(board({ total_repos: 1 })), /^1 repository /);
  });
});

describe('the list', () => {
  test('rows are numbered from one, in the order given', () => {
    const html = boardHtml(board({
      repos: [repo({ repo: 'github.com/a/one' }), repo({ repo: 'github.com/b/two' })],
    }), ORIGIN);
    assert.ok(html.indexOf('github.com/a/one') < html.indexOf('github.com/b/two'));
    assert.match(html, /<span class="board-rank">1<\/span>/);
    assert.match(html, /<span class="board-rank">2<\/span>/);
  });

  test('a board with nothing in it says what to do next', () => {
    assert.match(boardHtml(board({ repos: [] }), ORIGIN), /No repository could be identified/);
  });

  test('an error is shown in place of rows, escaped', () => {
    const html = boardHtml(null, ORIGIN, '<b>GHSA fetch failed.</b>');
    assert.match(html, /&lt;b&gt;GHSA fetch failed/);
    assert.ok(!html.includes('<b>GHSA'), html);
  });

  test('nothing asked for yet renders nothing', () => {
    assert.equal(boardHtml(null, ORIGIN), '');
  });
});
