import { act, StrictMode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { renderToString } from 'react-dom/server';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { BrowserSession } from '../src/browser.js';
import { DhuriProvider, useDhuri, useUser, type DhuriActions } from '../src/react.js';
import { CLIENT, startIssuer, type Issuer } from './issuer.js';

// A browser's page on Node's own platform: the jsdom test environment swaps in byte arrays that Node's crypto does not return.
await vi.hoisted(async () => {
  const { JSDOM } = await import('jsdom');
  const { window } = new JSDOM('', { url: 'http://localhost:5173/' });
  for (const name of ['window', 'document', 'location', 'history', 'sessionStorage'] as const) {
    Object.defineProperty(globalThis, name, { value: name === 'window' ? window : window[name], configurable: true, writable: true });
  }
});

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
let issuer: Issuer;
let root: Root | null = null;
let actions: DhuriActions;
let went: string[];
beforeAll(async () => { issuer = await startIssuer(); });
afterAll(() => issuer.close());
beforeEach(() => {
  Object.assign(issuer, { tokenFailure: null, expiresIn: 600, refreshes: [], revoked: [], tokenRequests: [] });
  sessionStorage.clear();
  history.replaceState(null, '', '/');
  went = [];
  vi.stubGlobal('location', {
    get href() { return window.location.href; },
    get origin() { return window.location.origin; },
    get pathname() { return window.location.pathname; },
    get search() { return window.location.search; },
    get hash() { return window.location.hash; },
    assign: (to: string) => went.push(String(to)),
  });
});
afterEach(async () => {
  await act(async () => root?.unmount());
  root = null;
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

// Each test is a page load of its own, so each gets its own session.
let load = 0;
const client = () => `${CLIENT}`;
const session = () => new BrowserSession({ issuer: issuer.url, clientId: client() });

async function comeBack(before: BrowserSession, answer = 'code=c1', returnTo = '/reports') {
  await before.signIn({ returnTo });
  const asked = new URL(went.pop()!).searchParams;
  issuer.nonce = asked.get('nonce')!;
  history.replaceState(null, '', `/?${answer}&state=${asked.get('state')}`);
  return asked;
}
async function signedIn() {
  await comeBack(session());
  const page = session();
  await page.start();
  expect(page.snapshot().status).toBe('signed-in');
  return page;
}

describe('the provider', () => {
  function Who() {
    const { status, user } = useUser();
    actions = useDhuri();
    return <p>{status}:{user?.name}</p>;
  }

  it('finishes a sign-in once, even when React builds everything twice', async () => {
    await comeBack(session());
    const onSignedIn = vi.fn();
    const box = document.createElement('div');
    root = createRoot(box);
    const seen: string[] = [];
    await act(async () => {
      root!.render(
        <StrictMode><DhuriProvider issuer={issuer.url} clientId={client()} onSignedIn={onSignedIn}><Who /></DhuriProvider></StrictMode>,
      );
      seen.push(box.textContent!);
    });
    await act(async () => { await vi.waitFor(() => expect(box.textContent).toBe('signed-in:Asha')); });
    expect(onSignedIn).toHaveBeenCalledExactlyOnceWith('/reports');
    expect(issuer.tokenRequests).toHaveLength(1);
    expect(issuer.tokenRequests[0]).toMatchObject({ client_id: CLIENT, code: 'c1' });
    expect(issuer.tokenRequests[0]).not.toHaveProperty('client_secret');
    expect(location.search).toBe('');
    expect(await actions.getAccessToken()).toMatch(/^ey/);
  });

  it('renders on a server as loading', () => {
    expect(renderToString(<DhuriProvider issuer={issuer.url} clientId={`server${++load}`}><Who /></DhuriProvider>)).toContain('loading');
  });

  it('is needed by the hooks', () => {
    expect(() => renderToString(<Who />)).toThrow(/DhuriProvider/);
  });
});

describe('a browser session', () => {
  it('survives a reload', async () => {
    await signedIn();
    const page = session();
    await page.start();
    expect(page.snapshot().user?.email).toBe('asha@example.com');
  });

  it('ignores an answer it did not ask for', async () => {
    history.replaceState(null, '', '/?code=c1&state=made-up');
    const page = session();
    await page.start();
    expect(page.snapshot().status).toBe('signed-out');
    expect(issuer.tokenRequests).toHaveLength(0);
  });

  it('reports a cancelled sign-in without internals', async () => {
    await comeBack(session(), 'error=access_denied');
    const page = session();
    await page.start();
    expect(page.snapshot()).toMatchObject({ status: 'signed-out', error: { reason: 'cancelled' } });
  });

  it('never returns to another site', async () => {
    await comeBack(session(), 'code=c1', '//evil.example');
    expect(await session().start()).toBe('/');
  });

  it('renews once for calls that arrive together', async () => {
    issuer.expiresIn = 30;
    const page = await signedIn();
    issuer.expiresIn = 600;
    const tokens = await Promise.all([page.getAccessToken(), page.getAccessToken(), page.getAccessToken()]);
    expect(new Set(tokens).size).toBe(1);
    expect(issuer.refreshes).toHaveLength(1);
  });

  it('ends when the sign-in was ended at Dhuri One, but not for an outage', async () => {
    issuer.expiresIn = 30;
    const page = await signedIn();
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 100_000);
    issuer.tokenFailure = { status: 503, body: {} };
    await expect(page.getAccessToken()).rejects.toMatchObject({ code: 'unreachable' });
    expect(page.snapshot().status).toBe('signed-in');
    issuer.tokenFailure = { status: 400, body: { error: 'invalid_grant' } };
    expect(await page.getAccessToken()).toBeNull();
    expect(page.snapshot().status).toBe('signed-out');
  });

  it('does not spend the refresh token of the tab it was copied from', async () => {
    issuer.expiresIn = 30;
    await signedIn();
    vi.stubGlobal('navigator', { locks: {
      request: (_: string, { signal }: { signal: AbortSignal }) => new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason))),
    } });
    const copy = session();
    await copy.start();
    expect(await copy.getAccessToken()).toMatch(/^ey/);
    expect(issuer.refreshes).toHaveLength(0);
    expect(JSON.stringify({ ...sessionStorage })).not.toContain('refresh-');
  });

  it('signs out here and at Dhuri One', async () => {
    const page = await signedIn();
    await page.signOut();
    expect(page.snapshot().status).toBe('signed-out');
    expect(sessionStorage.length).toBe(0);
    expect(issuer.revoked).toHaveLength(1);
    expect(new URL(went[0]!).pathname).toBe('/oidc/env_1/connect/logout');
  });
});
