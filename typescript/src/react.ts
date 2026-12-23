'use client';

import { createContext, createElement, useContext, useEffect, useRef, useSyncExternalStore, type ReactNode } from 'react';
import { BrowserSession, LOADING, type BrowserOptions, type SessionState, type SignInOptions } from './browser.js';
import { DhuriConfigError } from './errors.js';

export type { BrowserOptions, SessionState, SignInFailure, SignInOptions } from './browser.js';
export { DhuriConfigError, DhuriError } from './errors.js';
export { can, hasFeature, type DhuriUser, type Feature, type PlanAccess } from './user.js';

export interface DhuriProviderProps extends BrowserOptions {
  /**
   * Called with the page to show after a sign-in. Pass your router's `navigate`. Without it, the address changes and
   * a `popstate` event tells the router, which most routers follow.
   */
  onSignedIn?: (path: string) => void;
  children?: ReactNode;
}

export interface DhuriActions {
  /** Goes to the sign-in page. */
  signIn(options?: SignInOptions): Promise<void>;
  /** Signs out here and at Dhuri One. */
  signOut(options?: { returnTo?: string }): Promise<void>;
  /** A current token for your backend, sent as `Authorization: Bearer …`. Null when nobody is signed in. */
  getAccessToken(): Promise<string | null>;
}

const Context = createContext<BrowserSession | null>(null);
/** One session per app: React may build a component twice, but a sign-in code works only once. */
const sessions = new Map<string, BrowserSession>();

function sessionFor({ issuer, clientId, redirectUri }: BrowserOptions): BrowserSession {
  const key = JSON.stringify([issuer, clientId, redirectUri]);
  let session = sessions.get(key);
  if (!session) sessions.set(key, session = new BrowserSession({ issuer, clientId, ...(redirectUri ? { redirectUri } : {}) }));
  return session;
}

export function DhuriProvider({ onSignedIn, children, ...options }: DhuriProviderProps) {
  const session = sessionFor(options);
  const landed = useRef(onSignedIn);
  useEffect(() => { landed.current = onSignedIn; });
  useEffect(() => {
    let current = true;
    void session.start().then((path) => {
      if (!current || path === null) return;
      if (landed.current) landed.current(path);
      else window.dispatchEvent(new PopStateEvent('popstate', { state: null }));
    });
    return () => { current = false; };
  }, [session]);
  return createElement(Context.Provider, { value: session }, children);
}

function useSession(hook: string): BrowserSession {
  const session = useContext(Context);
  if (!session) throw new DhuriConfigError(`${hook} needs a <DhuriProvider> above it.`);
  return session;
}

/** Who is signed in. Render from `status`: `loading` first, then `signed-in` or `signed-out`. */
export function useUser(): SessionState {
  const session = useSession('useUser');
  return useSyncExternalStore(session.subscribe, session.snapshot, () => LOADING);
}

export function useDhuri(): DhuriActions {
  return useSession('useDhuri');
}
