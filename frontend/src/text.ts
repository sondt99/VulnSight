// Pure text helpers. No DOM, so tests import them directly.

const ENTITIES: Record<string, string> = {
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
};

/** Escape for HTML text and double-quoted attributes. Coerces, so a numeric
 * id or a null label never throws inside a render. */
export function esc(value: unknown): string {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ENTITIES[c] ?? c);
}

/** `text` escaped, with every case-insensitive occurrence of the query's
 * words wrapped in <mark>. Matches are found in the raw text and each piece
 * is escaped on its own, so neither the data nor the query can produce
 * markup or cut an entity in half. Where lower-casing changes the length
 * (a handful of non-Latin letters) offsets would drift, so nothing is
 * marked rather than the wrong letters. */
export function highlightHtml(text: unknown, query: string): string {
  const raw = String(text ?? '');
  const lower = raw.toLowerCase();
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!raw || !words.length || lower.length !== raw.length) return esc(raw);
  const marked = new Array<boolean>(raw.length).fill(false);
  for (const word of words) {
    for (let at = lower.indexOf(word); at >= 0; at = lower.indexOf(word, at + word.length)) {
      marked.fill(true, at, at + word.length);
    }
  }
  let html = '';
  for (let start = 0; start < raw.length;) {
    const on = marked[start];
    let end = start + 1;
    while (end < raw.length && marked[end] === on) end++;
    const piece = esc(raw.slice(start, end));
    html += on ? `<mark class="combo-hit">${piece}</mark>` : piece;
    start = end;
  }
  return html;
}

/** An http(s) URL escaped for an href, or "#". Advisory data is upstream
 * content: a `javascript:` reference must never become a link. */
export function safeUrl(value: unknown, base: string): string {
  try {
    const url = new URL(String(value ?? ''), base);
    return url.protocol === 'http:' || url.protocol === 'https:' ? esc(url.href) : '#';
  } catch {
    return '#';
  }
}

/** A CSV cell that a spreadsheet will not execute. Advisory text is
 * attacker-influenced, and a leading = + - @ (or a tab/CR/LF) makes Excel and
 * Sheets read it as a formula; a leading apostrophe keeps it text. */
export function csvCell(value: unknown): string {
  const text = String(value ?? '');
  const safe = /^[\t\r\n]/.test(text) || /^[ ]*[=+\-@]/.test(text) ? `'${text}` : text;
  return /[",\r\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

export function relativeTime(ms: unknown, now: number = Date.now()): string {
  // Number(null) is 0, so a missing timestamp is caught by the falsy check
  // rather than rendering as "20685d ago".
  const at = Number(ms);
  if (!at || !Number.isFinite(at)) return 'just now';
  const mins = Math.round((now - at) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.round(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  return days === 1 ? 'yesterday' : `${days}d ago`;
}

/** "Broken Access Control (BAC / BOLA / IDOR)" -> "Broken Access Control". */
export function shortClassLabel(label: string): string {
  return label.split(' (')[0] ?? label;
}

const WINDOW_DAYS: Record<string, number> = {
  '7d': 7, '30d': 30, '90d': 90, '180d': 180, '1y': 365, '2y': 730,
};

/** The UI's "Published" choice as the API's `published` filter. */
export function publishedWindow(value: string, now: number = Date.now()): string {
  if (!value || value === 'any') return '';
  if (value === '2020') return '>=2020-01-01';
  // Own keys only: "constructor" is a key of every object literal.
  const days = Object.hasOwn(WINDOW_DAYS, value) ? WINDOW_DAYS[value] : undefined;
  if (!days) return '';
  return `>=${new Date(now - days * 86400000).toISOString().slice(0, 10)}`;
}

const SEVERITY_RANK: Record<string, number> = {
  critical: 4, high: 3, medium: 2, low: 1, unknown: 0,
};

/** Upstream data names the severity, so the lookup checks own keys: an
 * advisory saying "constructor" must not rank as a function. */
export function severityRank(severity: unknown): number {
  const value = String(severity);
  return Object.hasOwn(SEVERITY_RANK, value) ? SEVERITY_RANK[value] ?? 0 : 0;
}

export function safeSeverity(severity: unknown): string {
  const value = String(severity ?? '');
  return Object.hasOwn(SEVERITY_RANK, value) ? value : 'unknown';
}

/** A finite number, or null. Number(null) is 0 and finite, which once
 * rendered "no EPSS data" as a measured 0.00% exploit probability. */
export function finiteOrNull(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}
