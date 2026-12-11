// tokens.ts: the API-token dialog's reading of a token list, and the
// ready-to-run snippets that are the point of minting one from the browser.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  expiryNote, lastUsedNote, orderTokens, shortDate, tokenListHtml, tokenRowHtml,
} from '../../frontend/src/tokens.ts';
import type { ApiToken } from '../../frontend/src/tokens.ts';

const NOW = new Date('2026-12-11T00:00:00Z');

function token(over: Partial<ApiToken> = {}): ApiToken {
  return {
    id: 1,
    label: 'nightly cron',
    state: 'live',
    created_at: '2026-12-01T10:00:00+00:00',
    created_by: 'someone@example.com',
    last_used_at: null,
    expires_at: '2027-03-11T10:00:00+00:00',
    ...over,
  };
}

const inDays = (days: number): string =>
  new Date(NOW.getTime() + days * 86_400_000).toISOString();

describe('ordering', () => {
  test('live tokens come first, newest first inside each group', () => {
    const rows = [
      token({ id: 1, state: 'revoked' }),
      token({ id: 2, state: 'live' }),
      token({ id: 3, state: 'expired' }),
      token({ id: 4, state: 'live' }),
    ];
    assert.deepEqual(orderTokens(rows).map((t) => t.id), [4, 2, 3, 1]);
  });

  test('the input is not reordered in place', () => {
    const rows = [token({ id: 1, state: 'revoked' }), token({ id: 2 })];
    orderTokens(rows);
    assert.deepEqual(rows.map((t) => t.id), [1, 2]);
  });
});

describe('what a row says about time', () => {
  test('a live token reports how long it has left, not a date to subtract', () => {
    assert.equal(expiryNote(token({ expires_at: inDays(90) }), NOW), 'Expires in 3 months');
    assert.equal(expiryNote(token({ expires_at: inDays(14) }), NOW), 'Expires in 14 days');
    assert.equal(expiryNote(token({ expires_at: inDays(1) }), NOW), 'Expires tomorrow');
    assert.equal(expiryNote(token({ expires_at: inDays(0.4) }), NOW), 'Expires today');
  });

  test('one month is singular', () => {
    assert.equal(expiryNote(token({ expires_at: inDays(31) }), NOW), 'Expires in 1 month');
  });

  test('a token that never expires says so rather than nothing', () => {
    assert.equal(expiryNote(token({ expires_at: null }), NOW), 'No expiry');
  });

  test('a finished token reports its state, whatever its dates say', () => {
    assert.equal(expiryNote(token({ state: 'revoked', expires_at: inDays(90) }), NOW), 'Revoked');
    assert.equal(expiryNote(token({ state: 'expired', expires_at: inDays(-1) }), NOW), 'Expired');
  });

  test('an unusable date reads as nothing, not as "Invalid Date"', () => {
    assert.equal(expiryNote(token({ expires_at: 'not a date' }), NOW), '');
    assert.equal(shortDate('not a date'), '');
    assert.equal(shortDate(null), '');
  });

  test('a token nothing has used says so', () => {
    assert.equal(lastUsedNote(token({ last_used_at: null })), 'Never used');
    assert.match(lastUsedNote(token({ last_used_at: '2026-12-02T08:00:00+00:00' })),
                 /^Last used \S/);
  });
});

describe('rows', () => {
  test('a live token offers the one action it has', () => {
    const html = tokenRowHtml(token({ id: 7 }));
    assert.match(html, /data-revoke="7"/);
    assert.match(html, /aria-label="Revoke nightly cron"/);
  });

  test('the notes read as sentences, not a dotted string', () => {
    const html = tokenRowHtml(token({ last_used_at: null, expires_at: null }));
    assert.match(html, />Never used\. No expiry</);
  });

  test('a finished token offers no Revoke, but can still be deleted', () => {
    const html = tokenRowHtml(token({ id: 7, state: 'revoked' }));
    assert.ok(!html.includes('data-revoke'), 'a revoked token still offered Revoke');
    assert.match(html, /data-delete="7"/, 'a revoked row is exactly what people want gone');
    assert.match(html, /data-live="false"/);
    assert.match(html, /token-row-done/);
  });

  test('a live token offers both, and says which it is', () => {
    const html = tokenRowHtml(token({ id: 7 }));
    assert.match(html, /data-revoke="7"/);
    assert.match(html, /data-delete="7"/);
    assert.match(html, /data-live="true"/,
                 'the confirmation has to say deleting a live token stops it working');
  });

  test('the delete button names the token it would remove', () => {
    assert.match(tokenRowHtml(token({ label: 'nightly cron' })),
                 /aria-label="Delete nightly cron"/);
  });

  test('a label is escaped, in the text and in the label a reader hears', () => {
    const html = tokenRowHtml(token({ label: '<img src=x onerror=alert(1)>' }));
    assert.ok(!html.includes('<img'), html);
    assert.match(html, /&lt;img/);
  });

  test('an empty list invites the first token instead of showing a blank', () => {
    assert.match(tokenListHtml([]), /No tokens yet/);
  });

  test('a list renders one row per token, in order', () => {
    const html = tokenListHtml([token({ id: 1, state: 'revoked', label: 'old' }),
                                token({ id: 2, label: 'new' })]);
    assert.ok(html.indexOf('new') < html.indexOf('old'), 'the live token was not first');
  });
});
