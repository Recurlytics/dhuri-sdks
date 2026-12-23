import { NextRequest } from 'next/server';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { CLIENT, SECRET, startIssuer, type Issuer } from './issuer.js';

const incoming = { cookies: new Map<string, string>(), headers: new Headers() };
vi.mock('next/headers', () => ({
  cookies: async () => ({ get: (name: string) => (incoming.cookies.has(name) ? { name, value: incoming.cookies.get(name)! } : undefined) }),
  headers: async () => incoming.headers,
}));
vi.mock('next/navigation', () => ({ redirect: (to: string) => { throw new Error(`redirect:${to}`); } }));
const { dhuri } = await import('../src/nextjs.js');

const APP = 'https://app.example.com';
let issuer: Issuer;
let app: ReturnType<typeof dhuri>;
/** What a browser would hold. */
let jar: Map<string, string>;

beforeAll(async () => { issuer = await startIssuer(); });
afterAll(() => issuer.close());
beforeEach(() => {
  Object.assign(issuer, { tokenFailure: null, expiresIn: 600, claims: {}, refreshes: [], revoked: [], tokenRequests: [] });
  jar = new Map();
  incoming.headers = new Headers({ 'x-dhuri-path': '/reports?year=2083' });
  app = make();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => { vi.restoreAllMocks(); vi.useRealTimers(); });

const make = (extra = {}) => dhuri({ issuer: issuer.url, clientId: CLIENT, clientSecret: SECRET, appUrl: APP, ...extra });
const request = (path: string, init: { method?: string; headers?: Record<string, string> } = {}) => new NextRequest(APP + path, {
  ...init, headers: { cookie: [...jar].map(([k, v]) => `${k}=${v}`).join('; '), ...init.headers },
});
const get = (action: string, query = '') => app.handlers.GET(request(`/auth/${action}${query}`), { params: Promise.resolve({ action }) });
const post = (action: string, headers: Record<string, string>) =>
  app.handlers.POST(request(`/auth/${action}`, { method: 'POST', headers }), { params: Promise.resolve({ action }) });

function keep(response: Response): string[] {
  const set = response.headers.getSetCookie();
  for (const line of set) {
    const [, name, value] = /^([^=]+)=([^;]*)/.exec(line)!;
    if (/max-age=0/i.test(line)) jar.delete(name!);
    else jar.set(name!, value!);
  }
  incoming.cookies = new Map([...jar].map(([k, v]) => [k, decodeURIComponent(v)]));
  return set;
}

async function start(query = '') {
  const response = await get('sign-in', query);
  keep(response);
  const to = new URL(response.headers.get('location')!);
  issuer.nonce = to.searchParams.get('nonce')!;
  return to.searchParams;
}
async function signIn(query = '') {
  const asked = await start(query);
  const response = await get('callback', `?code=c1&state=${asked.get('state')}`);
  return { asked, response, cookies: keep(response) };
}

describe('signing in', () => {
  it('goes out with PKCE, state and nonce, and comes back to the page asked for', async () => {
    const { asked, response } = await signIn('?returnTo=/reports%3Fyear%3D2083');
    expect(Object.fromEntries(asked)).toMatchObject({
      client_id: CLIENT, redirect_uri: `${APP}/auth/callback`, code_challenge_method: 'S256', scope: 'openid profile email',
    });
    expect(response.headers.get('location')).toBe('/reports?year=2083');
    expect(issuer.tokenRequests[0]).toMatchObject({ redirect_uri: `${APP}/auth/callback`, code: 'c1' });
    expect(await app.getUser()).toMatchObject({ id: 'usr_1', email: 'asha@example.com', name: 'Asha' });
    expect(await app.getAccessToken()).toMatch(/^ey/);
    expect((await app.getMe())?.roles).toEqual(['admin']);
  });

  it('keeps the session in cookies that scripts and other sites cannot use or read', async () => {
    const { cookies } = await signIn();
    const session = cookies.filter((line) => line.startsWith('__Host-dhuri.') && !/max-age=0/i.test(line));
    expect(session.length).toBeGreaterThan(0);
    for (const line of session) {
      expect(line).toMatch(/HttpOnly/i);
      expect(line).toMatch(/Secure/i);
      expect(line).toMatch(/SameSite=lax/i);
      expect(line.length).toBeLessThan(4096);
    }
    expect([...jar.values()].join()).not.toMatch(/asha|usr_1|refresh-/);
    expect([...jar.keys()].some((name) => name.includes('signin'))).toBe(false);
  });

  it('never leaves the site afterwards', async () => {
    const { response } = await signIn('?returnTo=//evil.example/x');
    expect(response.headers.get('location')).toBe('/');
  });

  it('refuses an answer this browser did not ask for', async () => {
    const asked = await start();
    jar.clear();
    const response = await get('callback', `?code=c1&state=${asked.get('state')}`);
    expect(response.status).toBe(400);
    expect(await response.text()).toContain('This sign-in has expired');
    expect(issuer.tokenRequests).toHaveLength(0);
  });

  it('refuses the wrong state, an answer used twice and an ID token with another nonce', async () => {
    const asked = await start();
    expect((await get('callback', '?code=c1&state=made-up')).status).toBe(400);
    issuer.nonce = 'another';
    const wrong = await get('callback', `?code=c1&state=${asked.get('state')}`);
    expect(wrong.status).toBe(400);
    keep(wrong);
    expect(await app.getUser()).toBeNull();
    expect((await get('callback', `?code=c1&state=${asked.get('state')}`)).status).toBe(400);
    expect(issuer.tokenRequests).toHaveLength(1);
  });

  it('says so when the person cancelled, without details for the visitor', async () => {
    const asked = await start();
    const response = await get('callback', `?error=access_denied&error_description=%3Cb%3E&state=${asked.get('state')}`);
    const html = await response.text();
    expect(html).toContain('Sign-in was cancelled');
    expect(html).not.toContain('access_denied');
  });

  it('can send failures to a page of the app', async () => {
    app = make({ errorPath: '/sign-in-problem' });
    expect((await get('callback', '?code=c1&state=x')).headers.get('location')).toBe('/sign-in-problem?reason=expired');
  });

  it('is not started by a prefetch', async () => {
    const response = await app.handlers.GET(request('/auth/sign-in', { headers: { 'next-router-prefetch': '1' } }), { params: Promise.resolve({ action: 'sign-in' }) });
    expect(response.status).toBe(204);
    expect(response.headers.getSetCookie()).toEqual([]);
  });

  it('is asked of anyone who needs to be signed in', async () => {
    incoming.cookies = new Map();
    await expect(app.requireUser()).rejects.toThrow('redirect:/auth/sign-in?returnTo=%2Freports%3Fyear%3D2083');
  });
});

describe('the session cookie', () => {
  it('does not open once changed, under another secret, or for another app', async () => {
    await signIn();
    const name = '__Host-dhuri.0';
    const good = incoming.cookies.get(name)!;
    incoming.cookies.set(name, `${good.slice(0, 200)}${good[200] === 'A' ? 'B' : 'A'}${good.slice(201)}`);
    expect(await app.getUser()).toBeNull();
    incoming.cookies.set(name, good);
    expect(await app.getUser()).not.toBeNull();
    expect(await make({ clientSecret: `${SECRET}2` }).getUser()).toBeNull();
    expect(await make({ clientId: 'client_other' }).getUser()).toBeNull();
  });

  it('is split when it is large, and leaves no old pieces behind', async () => {
    issuer.claims = { meta: { note: 'x'.repeat(3000) } };
    await signIn();
    const large = jar.size;
    expect(large).toBeGreaterThan(1);
    expect(await app.getUser()).not.toBeNull();
    issuer.claims = {};
    await signIn();
    expect(jar.size).toBeLessThan(large);
    expect((await app.getUser())?.metadata).toEqual({});
  });
});

describe('staying signed in', () => {
  const later = (seconds: number) => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + seconds * 1000);
  };

  it('leaves a fresh session alone', async () => {
    await signIn();
    expect((await app.proxy(request('/'))).headers.getSetCookie()).toEqual([]);
    expect(issuer.refreshes).toEqual([]);
  });

  it('renews one about to end, for this page and for the browser', async () => {
    await signIn();
    const before = incoming.cookies.get('__Host-dhuri.0');
    later(580);
    const response = await app.proxy(request('/'));
    expect(response.headers.get('cache-control')).toBe('private, no-store');
    expect(response.headers.get('x-middleware-request-cookie')).toContain('__Host-dhuri.0=');
    keep(response);
    expect(incoming.cookies.get('__Host-dhuri.0')).not.toBe(before);
    expect(response.headers.get('x-middleware-request-cookie')).toContain(incoming.cookies.get('__Host-dhuri.0')!);
    later(300);
    expect(await app.getUser()).not.toBeNull();
  });

  it('renews once for requests that arrive together', async () => {
    await signIn();
    later(580);
    await Promise.all([1, 2, 3, 4].map(() => app.proxy(request('/'))));
    expect(issuer.refreshes).toHaveLength(1);
  });

  it('ends when the sign-in was ended at Dhuri One', async () => {
    await signIn();
    later(700);
    issuer.tokenFailure = { status: 400, body: { error: 'invalid_grant' } };
    const response = await app.proxy(request('/', { headers: { cookie: `theme=dark; ${[...jar].map(([k, v]) => `${k}=${v}`).join('; ')}` } }));
    expect(response.headers.get('x-middleware-request-cookie')).toBe('theme=dark');
    keep(response);
    expect(jar.size).toBe(0);
  });

  it('is kept through an outage', async () => {
    await signIn();
    later(580);
    issuer.tokenFailure = { status: 503, body: {} };
    expect((await app.proxy(request('/'))).headers.getSetCookie()).toEqual([]);
    expect(await app.getUser()).not.toBeNull();
    issuer.tokenFailure = null;
    expect((await app.proxy(request('/'))).headers.getSetCookie().length).toBeGreaterThan(0);
  });

  it('never passes on a return address sent by the caller', async () => {
    const response = await app.proxy(request('/reports', { headers: { 'x-dhuri-path': '//evil.example' } }));
    expect(response.headers.get('x-middleware-request-x-dhuri-path')).toBe('/reports');
  });
});

describe('signing out', () => {
  it('ends the session here and at Dhuri One', async () => {
    await signIn();
    const response = await post('sign-out', { origin: APP });
    expect(response.status).toBe(303);
    const to = new URL(response.headers.get('location')!);
    expect(to.pathname).toBe('/oidc/env_1/connect/logout');
    expect(to.searchParams.get('post_logout_redirect_uri')).toBe(`${APP}/`);
    expect(to.searchParams.get('id_token_hint')).toMatch(/^ey/);
    expect(issuer.revoked).toHaveLength(1);
    keep(response);
    expect(jar.size).toBe(0);
  });

  it('cannot be done by another site or by a link', async () => {
    await signIn();
    for (const headers of [{ origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' }, {}]) {
      const response = await post('sign-out', headers as Record<string, string>);
      expect(response.status).toBe(403);
      expect(response.headers.getSetCookie()).toEqual([]);
    }
    expect((await get('sign-out')).headers.getSetCookie()).toEqual([]);
  });
});

describe('settings', () => {
  it('are named when they are missing', async () => {
    await expect(dhuri({ issuer: issuer.url }).getUser()).rejects.toThrow('Set DHURI_CLIENT_ID.');
    await expect(make({ clientSecret: 'short' }).getUser()).rejects.toThrow(/32 characters/);
  });

  it('need this app\'s address, rather than trusting the request for it', async () => {
    app = make({ appUrl: undefined });
    await expect(get('sign-in')).rejects.toThrow(/DHURI_APP_URL/);
  });
});
