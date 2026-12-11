// DOM and network helpers shared by the controller.

export function $<T extends Element = HTMLElement>(selector: string): T {
  const el = document.querySelector<T>(selector);
  if (!el) throw new Error(`missing element ${selector}`);
  return el;
}

export function $maybe<T extends Element = HTMLElement>(selector: string): T | null {
  return document.querySelector<T>(selector);
}

export function $$<T extends Element = HTMLElement>(selector: string): T[] {
  return Array.from(document.querySelectorAll<T>(selector));
}

export function storage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

/** Toasts stack in one region: a degraded multi-source search raises one per
 * warning, and as separate fixed elements they landed on top of each other. */
export function toast(message: string, kind: '' | 'ok' | 'error' = ''): void {
  let region = document.getElementById('toast-region');
  if (!region) {
    region = document.createElement('div');
    region.id = 'toast-region';
    region.className = 'toast-region';
    region.setAttribute('role', 'region');
    region.setAttribute('aria-label', 'Notifications');
    document.body.appendChild(region);
  }
  const t = document.createElement('div');
  t.className = `toast${kind ? ` is-${kind}` : ''}`;
  t.textContent = message;
  t.setAttribute('role', kind === 'error' ? 'alert' : 'status');
  region.appendChild(t);
  setTimeout(() => t.remove(), kind === 'error' ? 8000 : 5000);
}

export const PENDING_QUERY_KEY = 'vulnsight_pending_query';

/** The session ended under the page: go through sign-in and come back. The
 * query on screen is parked in sessionStorage so the page can restore it. */
export function redirectToSignIn(pendingQuery?: unknown): void {
  if (pendingQuery !== undefined) {
    try {
      sessionStorage.setItem(PENDING_QUERY_KEY, JSON.stringify(pendingQuery));
    } catch {
      // Storage disabled: the query is lost, the sign-in still works.
    }
  }
  const here = window.location.pathname + window.location.search;
  window.location.assign(`/login?next=${encodeURIComponent(here)}`);
}

export class ApiError extends Error {
  // A declared field, not a parameter property: Node's type stripping, which
  // the unit tests run under, refuses syntax that emits code.
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export async function apiPost<T>(url: string, payload: unknown, onUnauthorized: () => void): Promise<T> {
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload ?? {}),
  });
  return readJson<T>(response, onUnauthorized);
}

export async function apiGet<T>(url: string, onUnauthorized: () => void): Promise<T> {
  const response = await fetch(url, { headers: { accept: 'application/json' } });
  return readJson<T>(response, onUnauthorized);
}

/** One reading of every API answer: the body, or an ApiError carrying the
 * server's own message, with a 401 sending the person back to sign in. */
async function readJson<T>(response: Response, onUnauthorized: () => void): Promise<T> {
  let data: { error?: string } = {};
  try {
    data = await response.json();
  } catch {
    data = {};
  }
  if (response.status === 401) {
    onUnauthorized();
    throw new ApiError(data.error || 'Your session ended. Sign in again.', 401);
  }
  if (!response.ok) throw new ApiError(data.error || `Request failed (${response.status})`, response.status);
  return data as T;
}

export function download(name: string, text: string, mime: string): void {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Wrap Tab inside an open modal surface. */
export function trapTab(container: HTMLElement, event: KeyboardEvent): void {
  if (event.key !== 'Tab') return;
  const items = Array.from(container.querySelectorAll<HTMLElement>(
    'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),summary,[tabindex]:not([tabindex="-1"])',
  )).filter((el) => el.offsetParent !== null);
  const first = items[0];
  const last = items[items.length - 1];
  if (!first || !last) return;
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

/** Typing into a field, where single-letter shortcuts must not fire. */
export function isTyping(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return target.isContentEditable || ['INPUT', 'SELECT', 'TEXTAREA'].includes(target.tagName);
}
