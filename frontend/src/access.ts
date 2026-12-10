// The API tokens dialog: mint a token, see it once with a command that
// runs, list the ones that exist, revoke one. What it shows is built by
// tokens.ts, which is pure and tested on its own; this file is the wiring.
//
// No credential passes through this code on its way to a request: the page
// is signed in with an HttpOnly cookie, and the secret it receives is only
// ever written into the dialog for a person to copy.

import { $, $maybe, ApiError, apiGet, apiPost, toast } from './dom.ts';
import { tokenListHtml } from './tokens.ts';
import type { ApiToken, MintedToken } from './tokens.ts';

const message = (e: unknown): string => (e instanceof Error ? e.message : String(e));

export function setupTokens(onUnauthorized: () => void): void {
  const opener = $maybe<HTMLButtonElement>('#tokens-open');
  const dialog = $maybe<HTMLDialogElement>('#tokens-dialog');
  if (!opener || !dialog || typeof dialog.showModal !== 'function') return;

  const list = $('#token-list');
  const form = $<HTMLFormElement>('#tokens-form');
  const label = $<HTMLInputElement>('#token-label');
  const days = $<HTMLSelectElement>('#token-days');
  const create = $<HTMLButtonElement>('#token-create');
  const minted = $('#token-minted');
  const shown = ['#token-value', '#token-curl', '#token-python'].map((id) => $(id));

  /** A secret is on screen only until the dialog closes; reopening it never
   * shows an earlier one again. */
  const forgetSecret = (): void => {
    minted.hidden = true;
    for (const element of shown) element.textContent = '';
  };

  const refresh = async (): Promise<void> => {
    try {
      const data = await apiGet<{ tokens: ApiToken[] }>('/api/v1/tokens', onUnauthorized);
      list.innerHTML = tokenListHtml(data.tokens);
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 401)) toast(`The tokens did not load: ${message(e)}`, 'error');
    }
  };

  const mint = async (): Promise<void> => {
    const name = label.value.trim();
    if (!name) {
      toast('Say what will use the token', 'error');
      label.focus();
      return;
    }
    create.disabled = true;
    try {
      const lifetime = days.value === 'never' ? null : Number(days.value);
      const data = await apiPost<MintedToken>('/api/v1/tokens', { label: name, days: lifetime }, onUnauthorized);
      const [value, curl, python] = shown;
      if (value) value.textContent = data.token;
      if (curl) curl.textContent = data.snippets.curl;
      if (python) python.textContent = data.snippets.python;
      minted.hidden = false;
      form.reset();
      toast('Token created. Copy it now', 'ok');
      await refresh();
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 401)) toast(message(e), 'error');
    } finally {
      create.disabled = false;
    }
  };

  const revoke = async (button: HTMLButtonElement): Promise<void> => {
    const id = button.dataset.revoke ?? '';
    if (!/^\d+$/.test(id)) return;
    if (!window.confirm('Revoke this token? Scripts that use it stop working within 30 seconds.')) return;
    button.disabled = true;
    try {
      await apiPost(`/api/v1/tokens/${id}/revoke`, {}, onUnauthorized);
      toast('Token revoked', 'ok');
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 401)) toast(message(e), 'error');
    }
    await refresh();
  };

  const copy = async (button: HTMLButtonElement): Promise<void> => {
    const source = $maybe(`#${button.dataset.copy ?? ''}`);
    const text = source?.textContent ?? '';
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      toast('Copied', 'ok');
    } catch {
      // No clipboard permission (a non-secure origin, a refusing browser):
      // select it, so the person's own copy takes exactly this text.
      const range = document.createRange();
      if (source) range.selectNodeContents(source);
      window.getSelection()?.removeAllRanges();
      window.getSelection()?.addRange(range);
      toast('Selected. Copy it with Ctrl+C', 'error');
    }
  };

  opener.addEventListener('click', () => {
    forgetSecret();
    dialog.showModal();
    label.focus();
    void refresh();
  });
  $('#tokens-close').addEventListener('click', () => dialog.close());
  dialog.addEventListener('close', forgetSecret);
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    void mint();
  });
  dialog.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target : null;
    const revokeButton = target?.closest<HTMLButtonElement>('[data-revoke]');
    if (revokeButton) {
      void revoke(revokeButton);
      return;
    }
    const copyButton = target?.closest<HTMLButtonElement>('[data-copy]');
    if (copyButton) void copy(copyButton);
  });
}
