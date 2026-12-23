import { decodeJwt } from 'jose';
import * as oidc from 'openid-client';
import { DhuriConfigError, DhuriError } from './errors.js';
import { beginSignIn, connection, finishSignIn, isOver, reasonOf, refresh, REFRESH_AHEAD, type Attempt, type Tokens } from './oidc.js';
import { localPath, serviceUrl } from './urls.js';
import { userFromClaims, type DhuriUser } from './user.js';

export interface BrowserOptions {
  /** The environment's issuer address, from Connect. */
  issuer: string;
  /** The client ID of an app of type "Browser app". It is public. */
  clientId: string;
  /** Where people come back to after signing in, exactly as registered. Default: the root of this site. */
  redirectUri?: string;
}

export interface SignInFailure {
  reason: 'cancelled' | 'failed';
  /** Safe to show. */
  message: string;
}

export type SessionState =
  | { status: 'loading'; user: null; error: null }
  | { status: 'signed-in'; user: DhuriUser; error: null }
  | { status: 'signed-out'; user: null; error: SignInFailure | null };

export interface SignInOptions {
  /** A path in this app to come back to. Default: the current page. */
  returnTo?: string;
  /** Sign in to one of the person's teams, `team_…`. */
  team?: string;
}

interface Stored extends Tokens {
  /** One sign-in, however often its tokens are renewed. Names the lock that finds duplicated tabs. */
  family: string;
}

export const LOADING: SessionState = Object.freeze({ status: 'loading', user: null, error: null });
const SIGNED_OUT: SessionState = Object.freeze({ status: 'signed-out', user: null, error: null });
const MESSAGES = {
  cancelled: 'Sign-in was cancelled.',
  failed: "We couldn't sign you in. Please try again.",
};
/** A page being reloaded can hold its lock a moment longer than the page replacing it would like. */
const LOCK_WAIT = 1_000;

/** Sign-in for apps with no server of their own. Tokens live in the tab and are gone when it closes. */
export class BrowserSession {
  readonly #issuer: string;
  readonly #clientId: string;
  readonly #redirectUri: string | undefined;
  readonly #config: () => Promise<oidc.Configuration>;
  readonly #listeners = new Set<() => void>();
  #state: SessionState = LOADING;
  #started: Promise<string | null> | null = null;
  #renewing: Promise<Stored | null> | null = null;
  #owned: { family: string; held: Promise<boolean> } | null = null;
  #channel: BroadcastChannel | null = null;

  constructor(options: BrowserOptions) {
    if (!options.issuer?.trim()) throw new DhuriConfigError('Set the issuer. Copy it from Connect in the Dhuri One console.');
    if (!options.clientId?.trim()) throw new DhuriConfigError('Set the client ID. Copy it from Connect in the Dhuri One console.');
    this.#issuer = serviceUrl(options.issuer.trim(), 'issuer');
    this.#clientId = options.clientId.trim();
    this.#redirectUri = options.redirectUri;
    if (options.redirectUri && /[?#]/.test(options.redirectUri)) {
      throw new DhuriConfigError('redirectUri must not have a query or a fragment.');
    }
    this.#config = connection(this.#issuer, this.#clientId, oidc.None());
  }

  readonly subscribe = (listener: () => void): (() => void) => {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  };

  readonly snapshot = (): SessionState => this.#state;

  /** Restores the tab's session, or finishes a sign-in that just came back. Resolves with the path to show, if any. */
  start(): Promise<string | null> {
    return (this.#started ??= this.#start());
  }

  readonly signIn = async (options: SignInOptions = {}): Promise<void> => {
    const here = location.pathname + location.search + location.hash;
    try {
      const { url, attempt } = await beginSignIn(
        await this.#config(), this.#returnAddress(), localPath(options.returnTo ?? here), options.team ? { team: options.team } : {},
      );
      // One attempt per tab: a person who went back and started again has given up on the first.
      sessionStorage.setItem(this.#name('attempt'), JSON.stringify(attempt));
      location.assign(url.href);
    } catch (cause) {
      if (cause instanceof DhuriConfigError) throw cause;
      throw new DhuriError('Could not reach the sign-in page.', 0, 'unreachable', null, {}, null, { cause });
    }
  };

  readonly signOut = async (options: { returnTo?: string } = {}): Promise<void> => {
    const tokens = this.#read();
    this.#forget();
    this.#channel?.postMessage('signed-out');
    const home = new URL(localPath(options.returnTo), location.origin).href;
    if (!tokens) return location.assign(home);
    try {
      const config = await this.#config();
      if (tokens.refreshToken) await oidc.tokenRevocation(config, tokens.refreshToken).catch(() => {});
      location.assign(oidc.buildEndSessionUrl(config, { id_token_hint: tokens.idToken, post_logout_redirect_uri: home }).href);
    } catch {
      location.assign(home);
    }
  };

  /**
   * A current token for your backend, renewed first when it is about to end. Null when nobody is signed in.
   * @throws DhuriError when it needs renewing and Dhuri One can't be reached
   */
  readonly getAccessToken = async (): Promise<string | null> => {
    await this.start();
    const tokens = this.#read();
    if (!tokens) return null;
    if (!due(tokens)) return tokens.accessToken;
    return (await this.#renew())?.accessToken ?? null;
  };

  async #start(): Promise<string | null> {
    if (typeof BroadcastChannel !== 'undefined') {
      this.#channel = new BroadcastChannel(this.#name('channel'));
      this.#channel.onmessage = () => this.#forget();
    }
    const attempt = this.#attempt();
    if (attempt) return this.#finish(attempt);
    const tokens = this.#read();
    if (!tokens) {
      this.#set(SIGNED_OUT);
      return null;
    }
    if (due(tokens)) {
      try {
        await this.#renew();
        return null;
      } catch {
        // Offline is not signed out. The next request for a token tries again.
      }
    } else {
      void this.#own(tokens);
    }
    this.#show(tokens);
    return null;
  }

  /** The sign-in this page load is the answer to, if it is one. */
  #attempt(): Attempt | null {
    const query = new URLSearchParams(location.search);
    const state = query.get('state');
    if (!state || !(query.has('code') || query.has('error'))) return null;
    const attempt = parse<Attempt>(sessionStorage.getItem(this.#name('attempt')));
    return attempt?.state === state ? attempt : null;
  }

  async #finish(attempt: Attempt): Promise<string> {
    const returned = new URL(location.href);
    const returnTo = localPath(attempt.returnTo);
    sessionStorage.removeItem(this.#name('attempt'));
    // The code works once; keep it out of history, bookmarks and reloads.
    history.replaceState(null, '', returnTo);
    try {
      const tokens = { ...await finishSignIn(await this.#config(), returned, attempt), family: oidc.randomState() };
      this.#write(tokens);
      void this.#own(tokens);
      this.#show(tokens);
    } catch (error) {
      const { code, detail } = reasonOf(error);
      const reason = code === 'access_denied' ? 'cancelled' : 'failed';
      if (reason === 'failed') console.error(`[dhuri] Sign-in failed: ${code}. ${detail}`);
      this.#set({ status: 'signed-out', user: null, error: { reason, message: MESSAGES[reason] } });
    }
    return returnTo;
  }

  #renew(): Promise<Stored | null> {
    return (this.#renewing ??= (async () => {
      const tokens = this.#read();
      if (!tokens) return null;
      if (!tokens.refreshToken || !(await this.#own(tokens))) {
        // A duplicated tab. Spending the original's refresh token would look like theft and end both sessions.
        if (tokens.refreshToken) this.#write({ ...tokens, refreshToken: null });
        if (tokens.expiresAt > now()) return tokens;
        this.#forget();
        return null;
      }
      try {
        const renewed = { ...await refresh(await this.#config(), tokens), family: tokens.family };
        // Signed out while the answer was on its way.
        if (this.#read()?.family !== tokens.family) return null;
        this.#write(renewed);
        this.#show(renewed);
        return renewed;
      } catch (cause) {
        if (isOver(cause)) {
          this.#forget();
          return null;
        }
        if (tokens.expiresAt > now()) return tokens;
        throw new DhuriError('Could not reach Dhuri One.', 0, 'unreachable', null, {}, null, { cause });
      }
    })().finally(() => { this.#renewing = null; }));
  }

  /** Browsers copy a tab's storage when it is duplicated. Only the tab holding the lock may renew the sign-in. */
  #own(tokens: Stored): Promise<boolean> {
    if (!tokens.refreshToken || typeof navigator === 'undefined' || !navigator.locks) return Promise.resolve(true);
    if (this.#owned?.family === tokens.family) return this.#owned.held;
    const held = new Promise<boolean>((resolve) => {
      const waiting = new AbortController();
      const timer = setTimeout(() => waiting.abort(), LOCK_WAIT);
      navigator.locks.request(`${this.#name('tab')}:${tokens.family}`, { signal: waiting.signal }, () => {
        clearTimeout(timer);
        resolve(true);
        // Held until the tab closes.
        return new Promise(() => {});
      }).catch(() => resolve(false));
    });
    this.#owned = { family: tokens.family, held };
    return held;
  }

  #returnAddress(): string {
    const address = new URL(this.#redirectUri ?? '/', location.origin);
    if (address.origin !== location.origin) {
      throw new DhuriConfigError(`redirectUri is on ${address.origin}, but this page is on ${location.origin}. Sign-in has to come back to the same site.`);
    }
    return address.href;
  }

  #show(tokens: Tokens): void {
    this.#set({ status: 'signed-in', user: userFromClaims(decodeJwt(tokens.idToken)), error: null });
  }

  #forget(): void {
    sessionStorage.removeItem(this.#name('session'));
    this.#set(SIGNED_OUT);
  }

  #set(state: SessionState): void {
    this.#state = state;
    for (const listener of this.#listeners) listener();
  }

  #read(): Stored | null {
    return parse<Stored>(sessionStorage.getItem(this.#name('session')));
  }

  #write(tokens: Stored): void {
    sessionStorage.setItem(this.#name('session'), JSON.stringify(tokens));
  }

  /** The issuer is part of the name, so switching between Test and Live never mixes their sessions. */
  #name(what: string): string {
    return `dhuri:${what}:${this.#issuer}:${this.#clientId}`;
  }
}

const now = () => Date.now() / 1000;
const due = (tokens: Tokens) => tokens.expiresAt - REFRESH_AHEAD <= now();

function parse<T>(text: string | null): T | null {
  try {
    return text ? (JSON.parse(text) as T) : null;
  } catch {
    return null;
  }
}
