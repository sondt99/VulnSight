// API tokens, as the dialog reads them. Pure: no DOM, so the tests import
// this directly and the rendering is checked without a browser.

import { esc } from './text.ts';

/** What `POST /api/v1/tokens` answers with. The snippets are composed by
 * the server: they name the API's own auth header, and no browser source may
 * contain that string (tests/frontend/dom.test.ts). The server also knows
 * which host the caller reached it on, which is the one their script needs. */
export interface MintedToken {
  token: string;
  snippets: { curl: string; python: string };
}

export interface ApiToken {
  id: number;
  label: string;
  state: 'live' | 'expired' | 'revoked';
  created_at: string | null;
  created_by: string | null;
  last_used_at: string | null;
  expires_at: string | null;
}

/** Live tokens first, newest first within each group: the ones a person can
 * act on are the ones worth putting at the top. */
export function orderTokens(tokens: ApiToken[]): ApiToken[] {
  const rank = (t: ApiToken): number => (t.state === 'live' ? 0 : 1);
  return tokens.slice().sort((a, b) => rank(a) - rank(b) || b.id - a.id);
}

/** A date as the person reads it, in their own zone, or "" when absent. */
export function shortDate(iso: string | null): string {
  if (!iso) return '';
  const when = new Date(iso);
  if (Number.isNaN(when.getTime())) return '';
  return when.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

/** How long a live token has left, in the coarsest unit that is still true.
 *
 * "Expires 14 Mar 2027" is a date to subtract from today; what a person wants
 * to know is whether this one is about to stop working. */
export function expiryNote(token: ApiToken, now: Date = new Date()): string {
  if (token.state === 'revoked') return 'Revoked';
  if (token.state === 'expired') return 'Expired';
  if (!token.expires_at) return 'No expiry';
  const left = new Date(token.expires_at).getTime() - now.getTime();
  if (Number.isNaN(left)) return '';
  const days = Math.floor(left / 86_400_000);
  if (days <= 0) return 'Expires today';
  if (days === 1) return 'Expires tomorrow';
  if (days < 31) return `Expires in ${days} days`;
  const months = Math.round(days / 30);
  return `Expires in ${months} month${months === 1 ? '' : 's'}`;
}

/** "Never used", or when it last was. */
export function lastUsedNote(token: ApiToken): string {
  const when = shortDate(token.last_used_at);
  return when ? `Last used ${when}` : 'Never used';
}

export function tokenRowHtml(token: ApiToken): string {
  const live = token.state === 'live';
  const notes = [lastUsedNote(token), expiryNote(token)].filter(Boolean);
  return [
    `<li class="token-row${live ? '' : ' token-row-done'}" data-token="${token.id}">`,
    `<span class="token-label">${esc(token.label)}</span>`,
    `<span class="token-note">${esc(notes.join('. '))}</span>`,
    '<span class="token-actions">',
    live
      ? `<button class="btn btn-quiet" type="button" data-revoke="${token.id}"`
        + ` aria-label="Revoke ${esc(token.label)}">Revoke</button>`
      : '',
    // Delete is offered on every row, live included: revoking ends a token
    // and keeps its record, deleting throws the record away, and a person
    // who wants it gone wants it gone. The password is asked for either
    // way, and for a live one the confirmation says it stops working too.
    `<button class="btn btn-quiet" type="button" data-delete="${token.id}"`
    + ` data-live="${live}" aria-label="Delete ${esc(token.label)}">Delete</button>`,
    '</span>',
    '</li>',
  ].join('');
}

export function tokenListHtml(tokens: ApiToken[]): string {
  if (!tokens.length) {
    return '<li class="token-empty">No tokens yet. Create one to call the API from a script.</li>';
  }
  return orderTokens(tokens).map(tokenRowHtml).join('');
}
