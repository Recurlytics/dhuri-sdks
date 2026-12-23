import { decodeJwt } from 'jose';
import { cookies, headers } from 'next/headers';
import { redirect } from 'next/navigation';
import { NextResponse, type NextRequest } from 'next/server';
import * as oidc from 'openid-client';
import type { Resolved } from './api-types.js';
import { chunkNames, join, Sealer, split } from './cookies.js';
import { DhuriConfigError, DhuriError } from './errors.js';
import { beginSignIn, connection, finishSignIn, isOver, reasonOf, refresh, REFRESH_AHEAD, type Attempt, type Tokens } from './oidc.js';
import { problemPage, signOutPage } from './pages.js';
import { isLocal, localPath, serviceUrl } from './urls.js';
import { userFromClaims, type DhuriUser } from './user.js';

export { can, hasFeature, type DhuriUser, type Feature, type PlanAccess } from './user.js';
export { DhuriConfigError, DhuriError } from './errors.js';

export interface DhuriNextOptions {
  /** Default: `DHURI_ISSUER`. */
  issuer?: string;
  /** Default: `DHURI_CLIENT_ID`. */
  clientId?: string;
  /** Default: `DHURI_CLIENT_SECRET`. */
  clientSecret?: string;
  /** This app's own address, such as https://app.example.com. Default: `DHURI_APP_URL`. */
  appUrl?: string;
  /**
   * Encrypts the session cookie. Default: `DHURI_COOKIE_SECRET`, then the client secret. Set your own if you want
   * to change the client secret without signing people out.
   */
  cookieSecret?: string;
  /** Where the sign-in routes live. Default `/auth`, for `app/auth/[action]/route.ts`. */
  basePath?: string;
  /** Where people land after signing out. Register it as a sign-out address. Default `/`. */
  afterSignOut?: string;
  /** Your own page for a sign-in that failed. It receives `?reason=cancelled`, `expired` or `failed`. */
  errorPath?: string;
}

/** The signed-in person's access as it is right now, rather than as it was when their token was made. */
export interface Me {
  user: { id: string; externalId: string | null; name: string | null; email: string | null; emailVerified: boolean; teamId: string | null };
  roles: string[];
  permissions: string[];
  plans: string[];
  features: NonNullable<Resolved['features']>;
  planAccess: Array<{
    plan: string; name: string; status: string; startsAt?: string | null; endsAt?: string | null; renews: boolean; graceEndsAt?: string | null;
  }>;
}

type RouteContext = { params: Promise<{ action: string }> };

export interface DhuriNext {
  /** Export these from `app/auth/[action]/route.ts`. */
  handlers: {
    GET(request: NextRequest, context: RouteContext): Promise<Response>;
    POST(request: NextRequest, context: RouteContext): Promise<Response>;
  };
  /** Export this from `proxy.ts`. It keeps people signed in while they use the app. */
  proxy(request: NextRequest): Promise<NextResponse>;
  /** The signed-in person, or null. */
  getUser(): Promise<DhuriUser | null>;
  /** The signed-in person. Anyone else goes to sign-in, then comes back to this page. */
  requireUser(options?: { returnTo?: string }): Promise<DhuriUser>;
  /** A token to send to your own backend as `Authorization: Bearer …`, or null when nobody is signed in. */
  getAccessToken(): Promise<string | null>;
  /** Roles, permissions and plan features as they are now. Null when nobody is signed in. */
  getMe(): Promise<Me | null>;
}

const SESSION_LIFETIME = 30 * 24 * 3600;
const ATTEMPT_LIFETIME = 10 * 60;
const MAX_ATTEMPTS = 5;
const PATH_HEADER = 'x-dhuri-path';
/** Requests that arrive together carry the same refresh token, so they share one refresh. */
const SHARED_REFRESH = 10_000;

export function dhuri(options: DhuriNextOptions = {}): DhuriNext {
  let made: Setup | null = null;
  // Read on first use, so that building the app doesn't need its secrets.
  const setup = () => (made ??= new Setup(options));
  let warned = false;

  async function session(): Promise<Tokens | null> {
    const jar = await cookies();
    const s = setup();
    const tokens = await s.read((name) => jar.get(name)?.value);
    if (!tokens) return null;
    if (tokens.expiresAt > now()) return tokens;
    if (process.env.NODE_ENV !== 'production' && !warned && !(await headers()).has(PATH_HEADER)) {
      warned = true;
      console.warn('[dhuri] The session expired and nothing renewed it. Export `proxy` from proxy.ts, and check that its matcher covers this page.');
    }
    return null;
  }

  async function getUser() {
    const tokens = await session();
    return tokens && userFromClaims(decodeJwt(tokens.idToken));
  }

  return {
    handlers: {
      async GET(request, context) {
        const { action } = await context.params;
        if (action === 'sign-in') return signIn(setup(), request);
        if (action === 'callback') return callback(setup(), request);
        if (action === 'sign-out') return signOutPage(`${setup().basePath}/sign-out`);
        return new Response('Not found', { status: 404 });
      },
      async POST(request, context) {
        const { action } = await context.params;
        if (action === 'sign-out') return signOut(setup(), request);
        return new Response('Not found', { status: 404 });
      },
    },
    proxy: (request) => keepSignedIn(setup(), request),
    getUser,
    async requireUser(where = {}) {
      const user = await getUser();
      if (user) return user;
      const returnTo = localPath(where.returnTo ?? (await headers()).get(PATH_HEADER));
      redirect(`${setup().basePath}/sign-in?${new URLSearchParams({ returnTo })}`);
    },
    async getAccessToken() {
      return (await session())?.accessToken ?? null;
    },
    async getMe() {
      const tokens = await session();
      if (!tokens) return null;
      let answer: Response;
      try {
        answer = await fetch(`${setup().issuer}/me`, {
          headers: { authorization: `Bearer ${tokens.accessToken}`, accept: 'application/json' },
          cache: 'no-store',
          redirect: 'error',
          signal: AbortSignal.timeout(10_000),
        });
      } catch (cause) {
        throw new DhuriError('Could not reach Dhuri One.', 0, 'unreachable', null, {}, null, { cause });
      }
      if (answer.status === 401) return null;
      if (!answer.ok) {
        throw new DhuriError(`The request failed with status ${answer.status}.`, answer.status, 'unexpected_response', answer.headers.get('x-request-id'));
      }
      return (await answer.json()) as Me;
    },
  };
}

const now = () => Math.floor(Date.now() / 1000);

class Setup {
  readonly issuer: string;
  readonly basePath: string;
  readonly afterSignOut: string;
  readonly errorPath: string | null;
  readonly config: () => Promise<oidc.Configuration>;
  readonly #appUrl: string | null;
  readonly #sealer: Sealer;
  readonly #refreshing = new Map<string, Promise<Tokens>>();

  constructor(options: DhuriNextOptions) {
    const need = (value: string | undefined, name: string) => {
      const found = (value ?? process.env[name])?.trim();
      if (!found) throw new DhuriConfigError(`Set ${name}. Copy it from Connect in the Dhuri One console.`);
      return found;
    };
    this.issuer = serviceUrl(need(options.issuer, 'DHURI_ISSUER'), 'DHURI_ISSUER');
    const clientId = need(options.clientId, 'DHURI_CLIENT_ID');
    const clientSecret = need(options.clientSecret, 'DHURI_CLIENT_SECRET');
    const cookieSecret = (options.cookieSecret ?? process.env.DHURI_COOKIE_SECRET)?.trim() || clientSecret;
    if (cookieSecret.length < 32) {
      throw new DhuriConfigError('DHURI_COOKIE_SECRET must be at least 32 characters. Make one with: openssl rand -base64 32');
    }
    const appUrl = (options.appUrl ?? process.env.DHURI_APP_URL)?.trim();
    if (appUrl) {
      const url = new URL(serviceUrl(appUrl, 'DHURI_APP_URL'));
      if (url.pathname !== '/') throw new DhuriConfigError('DHURI_APP_URL must be an address without a path, such as https://app.example.com.');
      this.#appUrl = url.origin;
    } else {
      this.#appUrl = null;
    }
    this.basePath = localPath(options.basePath, '/auth').replace(/\/+$/, '');
    this.afterSignOut = localPath(options.afterSignOut);
    this.errorPath = options.errorPath ? localPath(options.errorPath) : null;
    this.config = connection(this.issuer, clientId, oidc.ClientSecretBasic(clientSecret));
    this.#sealer = new Sealer(cookieSecret, `${this.issuer} ${clientId}`);
  }

  /** This app's address. It is never taken from the request in production, where a caller could choose it. */
  origin(request: NextRequest): string {
    if (this.#appUrl) return this.#appUrl;
    const host = request.headers.get('host');
    if (process.env.NODE_ENV !== 'production' && host) {
      const url = new URL(`http://${host}`);
      if (isLocal(url)) return url.origin;
    }
    throw new DhuriConfigError("Set DHURI_APP_URL to this app's own address, such as https://app.example.com.");
  }

  get secure(): boolean {
    return this.#appUrl?.startsWith('https:') ?? false;
  }

  /** `__Host-` stops a sibling subdomain from planting a cookie of its own. Browsers allow it on https only. */
  get sessionCookie(): string {
    return this.secure ? '__Host-dhuri' : 'dhuri';
  }

  get attemptCookie(): string {
    return this.secure ? '__Host-dhuri-signin-' : 'dhuri-signin-';
  }

  attributes(maxAge: number) {
    return { httpOnly: true, sameSite: 'lax', secure: this.secure, path: '/', maxAge } as const;
  }

  read(get: (name: string) => string | undefined): Promise<Tokens | null> {
    return this.#sealer.open<Tokens>('session', join(this.sessionCookie, get));
  }

  async write(response: NextResponse, tokens: Tokens): Promise<Array<{ name: string; value: string }>> {
    const parts = split(this.sessionCookie, await this.#sealer.seal('session', tokens, SESSION_LIFETIME));
    for (const { name, value } of parts) response.cookies.set(name, value, this.attributes(SESSION_LIFETIME));
    for (const name of chunkNames(this.sessionCookie).slice(parts.length)) this.drop(response, name);
    return parts;
  }

  clear(response: NextResponse): void {
    for (const name of chunkNames(this.sessionCookie)) this.drop(response, name);
  }

  drop(response: NextResponse, name: string): void {
    response.cookies.set(name, '', this.attributes(0));
  }

  attemptName(state: string): string {
    return this.attemptCookie + state.replace(/[^\w-]/g, '').slice(0, 16);
  }

  sealAttempt(attempt: Attempt): Promise<string> {
    return this.#sealer.seal('attempt', attempt, ATTEMPT_LIFETIME);
  }

  openAttempt(sealed: string | undefined): Promise<Attempt | null> {
    return this.#sealer.open<Attempt>('attempt', sealed);
  }

  renew(tokens: Tokens): Promise<Tokens> {
    const key = tokens.refreshToken!;
    let renewal = this.#refreshing.get(key);
    if (!renewal) {
      renewal = this.config().then((config) => refresh(config, tokens));
      this.#refreshing.set(key, renewal);
      const forget = () => this.#refreshing.delete(key);
      renewal.then(() => setTimeout(forget, SHARED_REFRESH).unref?.(), forget);
    }
    return renewal;
  }
}

function go(path: string, status: 302 | 303 = 302): NextResponse {
  return new NextResponse(null, { status, headers: { location: path, 'cache-control': 'no-store' } });
}

function isPrefetch(request: NextRequest): boolean {
  return request.headers.has('next-router-prefetch') || /prefetch/.test(request.headers.get('purpose') ?? request.headers.get('sec-purpose') ?? '');
}

async function signIn(s: Setup, request: NextRequest): Promise<Response> {
  if (isPrefetch(request)) return new Response(null, { status: 204, headers: { 'cache-control': 'no-store' } });
  const query = request.nextUrl.searchParams;
  const extra: Record<string, string> = {};
  const team = query.get('team');
  if (team) extra.team = team;
  try {
    const { url, attempt } = await beginSignIn(
      await s.config(), `${s.origin(request)}${s.basePath}/callback`, localPath(query.get('returnTo')), extra,
    );
    const response = go(url.href);
    const earlier = request.cookies.getAll().filter((c) => c.name.startsWith(s.attemptCookie));
    if (earlier.length >= MAX_ATTEMPTS) for (const { name } of earlier) s.drop(response, name);
    response.cookies.set(s.attemptName(attempt.state), await s.sealAttempt(attempt), s.attributes(ATTEMPT_LIFETIME));
    return response;
  } catch (error) {
    if (error instanceof DhuriConfigError) throw error;
    return failed(s, 'failed', error);
  }
}

async function callback(s: Setup, request: NextRequest): Promise<Response> {
  const state = request.nextUrl.searchParams.get('state') ?? '';
  const name = s.attemptName(state);
  const attempt = await s.openAttempt(request.cookies.get(name)?.value);
  if (!attempt || attempt.state !== state) return failed(s, 'expired', new Error('No sign-in was started in this browser with this state.'));
  let response: NextResponse;
  try {
    const returned = new URL(`${s.origin(request)}${s.basePath}/callback${request.nextUrl.search}`);
    const tokens = await finishSignIn(await s.config(), returned, attempt);
    response = go(localPath(attempt.returnTo));
    await s.write(response, tokens);
  } catch (error) {
    response = failed(s, reasonOf(error).code === 'access_denied' ? 'cancelled' : 'failed', error);
  }
  s.drop(response, name);
  return response;
}

function failed(s: Setup, reason: 'cancelled' | 'expired' | 'failed', error: unknown): NextResponse {
  const { code, detail } = reasonOf(error);
  if (reason !== 'cancelled') console.error(`[dhuri] Sign-in failed: ${code}. ${detail}`);
  if (s.errorPath) return go(`${s.errorPath}${s.errorPath.includes('?') ? '&' : '?'}reason=${reason}`);
  return problemPage(reason, `${s.basePath}/sign-in`, process.env.NODE_ENV === 'development' ? `${code}: ${detail}` : null);
}

async function signOut(s: Setup, request: NextRequest): Promise<Response> {
  const origin = s.origin(request);
  // Only this site's own pages may sign someone out.
  if (request.headers.get('origin') !== origin && request.headers.get('sec-fetch-site') !== 'same-origin') {
    return new Response('Sign out from the app itself.', { status: 403 });
  }
  const tokens = await s.read((name) => request.cookies.get(name)?.value);
  let to = s.afterSignOut;
  if (tokens) {
    try {
      const config = await s.config();
      if (tokens.refreshToken) await oidc.tokenRevocation(config, tokens.refreshToken).catch(() => {});
      to = oidc.buildEndSessionUrl(config, {
        id_token_hint: tokens.idToken,
        post_logout_redirect_uri: origin + s.afterSignOut,
      }).href;
    } catch (error) {
      console.error(`[dhuri] Signed out here, but not at Dhuri One: ${reasonOf(error).detail}`);
    }
  }
  const response = go(to, 303);
  s.clear(response);
  return response;
}

async function keepSignedIn(s: Setup, request: NextRequest): Promise<NextResponse> {
  const forward = new Headers(request.headers);
  // Always set here, so a value sent by the caller never gets through.
  forward.set(PATH_HEADER, request.nextUrl.pathname + request.nextUrl.search);
  const next = () => NextResponse.next({ request: { headers: forward } });

  if (request.nextUrl.pathname.startsWith(`${s.basePath}/`)) return next();
  const tokens = await s.read((name) => request.cookies.get(name)?.value);
  if (!tokens?.refreshToken || tokens.expiresAt - REFRESH_AHEAD > now() || isPrefetch(request)) return next();

  const names = new Set(chunkNames(s.sessionCookie));
  const others = request.cookies.getAll().filter((c) => !names.has(c.name));
  const pass = (session: Array<{ name: string; value: string }>) => {
    const all = [...others, ...session].map((c) => `${c.name}=${encodeURIComponent(c.value)}`).join('; ');
    if (all) forward.set('cookie', all);
    else forward.delete('cookie');
    const response = next();
    // A cache in front of the app must never keep an answer that carries someone's session.
    response.headers.set('cache-control', 'private, no-store');
    return response;
  };

  let renewed: Tokens;
  try {
    renewed = await s.renew(tokens);
  } catch (error) {
    if (!isOver(error)) {
      const { code, detail } = reasonOf(error);
      console.error(`[dhuri] Could not renew a session, will try again: ${code}. ${detail}`);
      return next();
    }
    const response = pass([]);
    s.clear(response);
    return response;
  }
  // The page needs the new cookies now, the browser needs them for next time.
  const carrier = new NextResponse();
  const response = pass(await s.write(carrier, renewed));
  for (const cookie of carrier.cookies.getAll()) response.cookies.set(cookie);
  return response;
}
