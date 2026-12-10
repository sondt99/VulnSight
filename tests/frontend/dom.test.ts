// dom.ts: session expiry and the one write path. The page is served only to
// a signed-in browser, so a 401 from the API means the session ended under
// it: the user goes through sign-in and comes back to this exact view.
//
// dom.ts declares ApiError with a constructor parameter property, which
// Node's type stripping refuses (ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX), so it
// is compiled with esbuild -- the compiler that ships it -- instead of being
// imported directly.

import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { transform } from 'esbuild';
import type * as Dom from '../../frontend/src/dom.ts';
import { MemoryStorage } from './fixtures.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SRC = join(ROOT, 'frontend', 'src');

async function loadDom(): Promise<typeof Dom> {
  const { code } = await transform(readFileSync(join(SRC, 'dom.ts'), 'utf8'), { loader: 'ts', format: 'esm', target: 'es2022' });
  return await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`) as typeof Dom;
}

const dom = await loadDom();

interface FakeLocation { pathname: string; search: string; assigned: string[]; assign(url: string): void }

const globals = globalThis as unknown as Record<string, unknown>;
const saved = new Map<string, PropertyDescriptor | undefined>();
let location: FakeLocation;
let session: MemoryStorage;

function stub(name: string, value: unknown): void {
  if (!saved.has(name)) saved.set(name, Object.getOwnPropertyDescriptor(globalThis, name));
  Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
}

beforeEach(() => {
  location = {
    pathname: '/', search: '?ecosystem=npm&severity=high', assigned: [],
    assign(url: string) { this.assigned.push(url); },
  };
  session = new MemoryStorage();
  stub('window', { location, localStorage: new MemoryStorage() });
  stub('sessionStorage', session);
});

afterEach(() => {
  for (const [name, descriptor] of saved) {
    if (descriptor) Object.defineProperty(globalThis, name, descriptor);
    else delete globals[name];
  }
  saved.clear();
});

describe('redirectToSignIn', () => {
  test('goes to /login with the whole view, path and query, encoded in next', () => {
    dom.redirectToSignIn();
    assert.deepEqual(location.assigned, ['/login?next=%2F%3Fecosystem%3Dnpm%26severity%3Dhigh']);
    assert.equal(session.length, 0, 'nothing is parked when there is no query to keep');
  });

  test('parks the query on screen, under its one key, for the page to restore', () => {
    const query = { categories: ['bac'], ecosystem: 'npm' };
    dom.redirectToSignIn(query);
    assert.deepEqual([...session.data.keys()], [dom.PENDING_QUERY_KEY]);
    assert.deepEqual(JSON.parse(session.data.get(dom.PENDING_QUERY_KEY)!), query);
    assert.equal(location.assigned.length, 1);
  });

  test('still signs in when sessionStorage refuses the write', () => {
    session.fail = true;
    assert.doesNotThrow(() => dom.redirectToSignIn({ categories: ['bac'] }));
    assert.equal(location.assigned.length, 1);
  });
});

describe('apiPost', () => {
  interface Call { url: string; init: RequestInit }

  function answering(status: number, body: unknown): Call[] {
    const calls: Call[] = [];
    stub('fetch', async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return {
        status,
        ok: status >= 200 && status < 300,
        json: async () => {
          if (body instanceof Error) throw body;
          return body;
        },
      };
    });
    return calls;
  }

  test('posts JSON, with no credential of its own: the session is an HttpOnly cookie', async () => {
    const calls = answering(200, { ok: true });
    assert.deepEqual(await dom.apiPost('/api/search', { a: 1 }, () => assert.fail('redirected')), { ok: true });
    assert.equal(calls.length, 1);
    const { url, init } = calls[0]!;
    assert.equal(url, '/api/search');
    assert.equal(init.method, 'POST');
    assert.deepEqual(init.headers, { 'content-type': 'application/json' });
    assert.equal(init.body, '{"a":1}');
    assert.equal(init.credentials, undefined, 'same-origin, the default, is the only cookie policy needed');
  });

  test('an absent payload is sent as {}', async () => {
    const calls = answering(200, {});
    await dom.apiPost('/api/ai/test', undefined, () => {});
    assert.equal(calls[0]!.init.body, '{}');
  });

  for (const [status, redirects] of [[401, 1], [403, 0], [500, 0]] as const) {
    test(`HTTP ${status} rejects${redirects ? ' and sends the user to sign in' : ', without a sign-in redirect'}`, async () => {
      // 403 is the CSRF gate, not an expired session.
      answering(status, { error: `server says ${status}` });
      let seen = 0;
      await assert.rejects(dom.apiPost('/api/search', {}, () => { seen += 1; }), (err: unknown) => {
        assert.ok(err instanceof dom.ApiError);
        assert.equal(err.status, status);
        assert.equal(err.message, `server says ${status}`);
        return true;
      });
      assert.equal(seen, redirects);
    });
  }

  test('a body that is not JSON still produces a readable error', async () => {
    answering(502, new SyntaxError('Unexpected token <'));
    await assert.rejects(dom.apiPost('/api/search', {}, () => {}), { message: 'Request failed (502)', status: 502 });
    answering(401, new SyntaxError('Unexpected token <'));
    await assert.rejects(dom.apiPost('/api/search', {}, () => {}), { message: 'Your session ended. Sign in again.', status: 401 });
  });
});

describe('storage', () => {
  test('is null, not a throw, when the browser denies localStorage', () => {
    stub('window', Object.defineProperty({}, 'localStorage', { get() { throw new DOMException('denied', 'SecurityError'); } }));
    assert.equal(dom.storage(), null);
  });
});

test('no source handles a credential: no token header, no cookie access, one sessionStorage key', () => {
  // The token lived in sessionStorage and rode in X-VulnSight-Token before
  // the session became an HttpOnly cookie that script cannot read.
  for (const name of readdirSync(SRC).filter((n) => n.endsWith('.ts'))) {
    const source = readFileSync(join(SRC, name), 'utf8');
    assert.doesNotMatch(source, /X-VulnSight-Token|Authorization|document\.cookie/i, name);
    for (const [, key] of source.matchAll(/sessionStorage\.(?:setItem|getItem|removeItem)\(([^,)]+)/g)) {
      assert.equal(key?.trim(), 'PENDING_QUERY_KEY', `${name} uses sessionStorage for ${key}`);
    }
  }
  assert.doesNotMatch(readFileSync(join(ROOT, 'static', 'app.js'), 'utf8'), /X-VulnSight-Token|document\.cookie/i, 'static/app.js');
});
