// Shared data for the frontend unit tests, and a strict reader for the HTML
// the render builders emit. Not a test file itself: the runner only picks up
// *.test.ts.

import type { Advisory, BugClass, HistoryEntry, SearchState, Verdict } from '../../frontend/src/types.ts';

export const ORIGIN = 'https://vulnsight.test';
/** Fixed for every time-dependent assertion: 2026-12-10T12:00:00Z. */
export const NOW = Date.UTC(2026, 11, 10, 12, 0, 0);

// --- Bug classes and the CWE catalog -----------------------------------------

/** Shaped like app.py's index() output. BAC's terms are KEYWORDS["bac"] in
 * order, with "idor" sixth: the position that once lost to CWE-639. */
export const BAC: BugClass = {
  key: 'bac',
  code: 'BAC',
  group: 'Access control & auth',
  label: 'Broken Access Control (BAC / BOLA / BFLA / IDOR)',
  description: 'Authorization and access-control flaws.',
  terms: ['authoriz', 'authorisation', 'access control', 'access-control', 'permission',
    'idor', 'bola', 'bfla', 'privilege', 'escalat'],
  core: ['284', '285', '639', '862'],
  extended: ['863'],
};

export const XSS: BugClass = {
  key: 'xss',
  code: 'XSS',
  group: 'Injection',
  label: 'Cross-Site Scripting (XSS)',
  description: 'Script injected into a page another user loads.',
  terms: ['xss', 'cross-site scripting', 'script injection'],
  core: ['79'],
  extended: ['80', '83'],
};

export const SQLI: BugClass = {
  key: 'sqli',
  code: 'SQLI',
  group: 'Injection',
  label: 'SQL Injection',
  description: 'Untrusted input reaches a SQL statement.',
  terms: ['sql injection', 'sqli'],
  core: ['89'],
  extended: [],
};

export const PROTO: BugClass = {
  key: 'proto',
  code: 'PROTO',
  group: 'Injection',
  label: 'Prototype Pollution',
  description: 'Attacker-controlled keys reach Object.prototype.',
  terms: ['prototype pollution', '__proto__'],
  core: ['1321'],
  extended: [],
};

export const CLASSES: BugClass[] = [BAC, XSS, SQLI, PROTO];
export const CLASS_KEYS = new Set(CLASSES.map((c) => c.key));

/** Rows as /api/cwes sends them: [id, name, "alias|alias", level]. */
export const CWE_ROWS: string[][] = [
  ['22', "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')", 'Directory traversal|Path traversal', 'Base'],
  ['63', 'Some Other Weakness', '', 'Base'],
  ['79', "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')", 'XSS|Cross-site scripting', 'Base'],
  ['89', "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')", 'SQL injection|SQLi', 'Base'],
  ['284', 'Improper Access Control', '', 'Pillar'],
  ['285', 'Improper Authorization', '', 'Class'],
  ['601', "URL Redirection to Untrusted Site ('Open Redirect')", 'Open redirect', 'Base'],
  ['630', 'Weaknesses Examined by SAMATE', '', 'View'],
  ['639', 'Authorization Bypass Through User-Controlled Key',
    'Insecure Direct Object Reference|IDOR|Broken Object Level Authorization|BOLA|Horizontal Authorization', 'Base'],
  ['862', 'Missing Authorization', 'BFLA', 'Class'],
  ['1321', "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')", 'Prototype pollution', 'Variant'],
  ['6390', 'A Made-Up Weakness With A Longer Id', '', 'Base'],
];

// --- Search state and history -------------------------------------------------

export function searchState(overrides: Partial<SearchState> = {}): SearchState {
  return {
    categories: ['bac', 'cwe:639'],
    include_extended: true,
    ecosystem: 'maven',
    severity: 'any',
    affects: '',
    published: 'any',
    max_results: 100,
    sort: 'risk',
    direction: 'desc',
    type: 'reviewed',
    sources: ['ghsa', 'osv'],
    ...overrides,
  };
}

export function historyEntry(sig: string, overrides: Partial<HistoryEntry> = {}): HistoryEntry {
  return { sig, at: NOW - 3_600_000, count: 12, query: searchState(), ...overrides };
}

/** A Storage double. `fail` makes every call throw, as Safari's private mode
 * and a full quota do. */
export class MemoryStorage {
  readonly data = new Map<string, string>();
  fail = false;

  get length(): number { return this.data.size; }
  clear(): void { this.data.clear(); }
  key(index: number): string | null { return Array.from(this.data.keys())[index] ?? null; }
  getItem(key: string): string | null {
    if (this.fail) throw new DOMException('denied', 'SecurityError');
    return this.data.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    if (this.fail) throw new DOMException('quota', 'QuotaExceededError');
    this.data.set(key, String(value));
  }
  removeItem(key: string): void {
    if (this.fail) throw new DOMException('denied', 'SecurityError');
    this.data.delete(key);
  }
}

export function asStorage(storage: MemoryStorage): Storage {
  return storage as unknown as Storage;
}

// --- Advisories and verdicts ----------------------------------------------------

export function advisory(overrides: Partial<Advisory> = {}): Advisory {
  return {
    advisory_id: 'GHSA-2x5q-9f8h-4m3c',
    ghsa_id: 'GHSA-2x5q-9f8h-4m3c',
    cve_id: 'CVE-2024-12345',
    summary: 'Tenant isolation bypass in the export endpoint',
    description: 'Any signed-in user can read another tenant\'s exports by changing the id.\nFixed in 1.4.2.',
    severity: 'high',
    cvss_score: 8.1,
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',
    cwes: ['639'],
    cwe_labels: [{ id: '639', label: 'Authorization Bypass Through User-Controlled Key' }],
    packages: [
      { ecosystem: 'maven', name: 'org.example:exporter', vulnerable_version_range: '>= 1.0.0, < 1.4.2', first_patched_version: '1.4.2' },
      { ecosystem: 'maven', name: 'org.example:exporter-api', vulnerable_version_range: '< 1.4.2', first_patched_version: '1.4.2' },
    ],
    ecosystems: ['maven'],
    html_url: 'https://github.com/advisories/GHSA-2x5q-9f8h-4m3c',
    references: ['https://github.com/example/exporter/commit/abc123', 'https://nvd.nist.gov/vuln/detail/CVE-2024-12345'],
    published_at: '2024-09-20T10:00:00Z',
    updated_at: '2024-10-01T08:30:00Z',
    withdrawn_at: null,
    source: 'ghsa',
    sources: ['ghsa', 'nvd'],
    native: false,
    kev: true,
    nvd_status: 'Analyzed',
    severity_by_source: { ghsa: 'high', nvd: 'critical' },
    cvss_by_source: { ghsa: 8.1, nvd: 9.1 },
    epss_percentage: 0.0123,
    epss_percentile: 0.874,
    ai: null,
    ...overrides,
  };
}

export const VERDICTS: Record<string, Verdict | undefined> = {
  none: undefined,
  match: { is_match: true, confidence: 0.94, vuln_type: 'IDOR', reason: 'The id is never checked against the tenant.', scored_categories: ['bac'], matched_category: 'bac' },
  nomatch: { is_match: false, confidence: 0.81, vuln_type: null, reason: 'A denial of service, not access control.', scored_categories: ['bac'] },
  partial: { is_match: false, confidence: 0.4, has_errors: true, reason: 'One class failed to score.', scored_categories: ['bac'] },
  cached: { is_match: true, confidence: 0.7, cached: true, reason: 'Stored.', scored_categories: ['bac'] },
  error: { error: 'upstream returned malformed JSON' },
  quota: { error: 'HTTP 429: rate limit exceeded' },
};

// --- Hostile values ---------------------------------------------------------------

/** A value that breaks out of text and out of either attribute quote. Tagged
 * with the field it was put in, so a failure names the field. */
export function hostile(field: string): string {
  return `<img src=x onerror=alert(1)>${field}"'&`;
}

/** What hostile(field) must look like once rendered: an independent oracle,
 * not text.ts's esc(). */
export function escaped(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// --- A strict reader for builder output -------------------------------------------

export interface Element {
  name: string;
  attrs: Map<string, string>;
  children: Node[];
}
export type Node = Element | string;

const VOID = new Set(['br', 'input', 'img', 'hr', 'wbr', 'meta', 'link']);
const ENTITY = /&(?!(?:amp|lt|gt|quot|#39);)/;

function decode(text: string): string {
  return text.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'").replace(/&amp;/g, '&');
}

/** Parse what a builder returned, and throw on anything a correct escape could
 * not have produced: a "<" that does not open a well-formed tag, a bare ">" or
 * "&" in text, an unquoted or single-quoted attribute, a duplicate attribute,
 * an unclosed or mismatched element. A breakout from any value fails here
 * before a single assertion about content runs. */
export function parseMarkup(html: string): Element {
  const root: Element = { name: '#root', attrs: new Map(), children: [] };
  const stack: Element[] = [root];
  const where = (at: number): string => JSON.stringify(html.slice(Math.max(0, at - 40), at + 40));
  let i = 0;
  while (i < html.length) {
    const lt = html.indexOf('<', i);
    const text = html.slice(i, lt === -1 ? html.length : lt);
    if (text.includes('>')) throw new Error(`a bare ">" in text near ${where(i)}`);
    if (ENTITY.test(text)) throw new Error(`an unescaped "&" in text near ${where(i)}`);
    if (text) stack[stack.length - 1]!.children.push(decode(text));
    if (lt === -1) break;
    const close = /^<\/([a-z][a-z0-9]*)>/.exec(html.slice(lt));
    if (close) {
      const open = stack.pop();
      if (!open || open.name !== close[1]) {
        throw new Error(`</${close[1]}> closes <${open?.name ?? 'nothing'}> near ${where(lt)}`);
      }
      i = lt + close[0].length;
      continue;
    }
    const start = /^<([a-z][a-z0-9]*)/.exec(html.slice(lt));
    if (!start) throw new Error(`a "<" that opens no tag near ${where(lt)}`);
    const element: Element = { name: start[1]!, attrs: new Map(), children: [] };
    let j = lt + start[0].length;
    for (;;) {
      const space = /^\s*/.exec(html.slice(j))![0];
      j += space.length;
      if (html.startsWith('>', j)) { j += 1; break; }
      if (!space) throw new Error(`attributes run together near ${where(j)}`);
      const attr = /^([a-z][a-z0-9-]*)(?:="([^"<>]*)")?(?=[\s>])/.exec(html.slice(j));
      if (!attr) throw new Error(`a malformed attribute near ${where(j)}`);
      const name = attr[1]!;
      if (element.attrs.has(name)) throw new Error(`a duplicate ${name}= near ${where(j)}`);
      const value = attr[2] ?? '';
      if (ENTITY.test(value)) throw new Error(`an unescaped "&" in ${name}= near ${where(j)}`);
      element.attrs.set(name, decode(value));
      j += attr[0].length;
    }
    stack[stack.length - 1]!.children.push(element);
    if (!VOID.has(element.name)) stack.push(element);
    i = j;
  }
  if (stack.length !== 1) throw new Error(`<${stack[stack.length - 1]!.name}> is never closed`);
  return root;
}

export function elements(node: Element): Element[] {
  const out: Element[] = [];
  const walk = (n: Element): void => {
    for (const child of n.children) {
      if (typeof child !== 'string') {
        out.push(child);
        walk(child);
      }
    }
  };
  walk(node);
  return out;
}

/** The text of a node. `gap` separates adjacent children, for scans that must
 * not read "<dt>CVSS</dt><dd>8.1" as the one word "CVSS8". */
export function textContent(node: Node, gap = ''): string {
  return typeof node === 'string' ? node : node.children.map((child) => textContent(child, gap)).join(gap);
}

export function classList(element: Element): string[] {
  return (element.attrs.get('class') ?? '').split(/\s+/).filter(Boolean);
}
