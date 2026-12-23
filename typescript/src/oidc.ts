import * as oidc from 'openid-client';
import { isLocal } from './urls.js';

export const SCOPE = 'openid profile email';
/** Refresh this long before the access token ends, so a request never leaves with one about to expire. */
export const REFRESH_AHEAD = 60;

export interface Tokens {
  accessToken: string;
  refreshToken: string | null;
  idToken: string;
  /** Unix seconds. */
  expiresAt: number;
}

export interface Attempt {
  state: string;
  nonce: string;
  verifier: string;
  returnTo: string;
}

/** Looks the issuer up once, and again next time if that failed. */
export function connection(issuer: string, clientId: string, auth: oidc.ClientAuth): () => Promise<oidc.Configuration> {
  let found: Promise<oidc.Configuration> | null = null;
  return () => {
    if (!found) {
      const url = new URL(issuer);
      const execute = [oidc.enableNonRepudiationChecks];
      if (url.protocol === 'http:' && isLocal(url)) execute.push(oidc.allowInsecureRequests);
      found = oidc.discovery(url, clientId, undefined, auth, { execute, timeout: 10 });
      found.catch(() => { found = null; });
    }
    return found;
  };
}

export async function beginSignIn(
  config: oidc.Configuration, redirectUri: string, returnTo: string, extra: Record<string, string> = {},
): Promise<{ url: URL; attempt: Attempt }> {
  const attempt = {
    state: oidc.randomState(),
    nonce: oidc.randomNonce(),
    verifier: oidc.randomPKCECodeVerifier(),
    returnTo,
  };
  const url = oidc.buildAuthorizationUrl(config, {
    ...extra,
    redirect_uri: redirectUri,
    scope: SCOPE,
    state: attempt.state,
    nonce: attempt.nonce,
    code_challenge: await oidc.calculatePKCECodeChallenge(attempt.verifier),
    code_challenge_method: 'S256',
  });
  return { url, attempt };
}

export async function finishSignIn(config: oidc.Configuration, returned: URL, attempt: Attempt): Promise<Tokens> {
  return tokens(await oidc.authorizationCodeGrant(config, returned, {
    expectedState: attempt.state,
    expectedNonce: attempt.nonce,
    pkceCodeVerifier: attempt.verifier,
    idTokenExpected: true,
  }), null);
}

export async function refresh(config: oidc.Configuration, current: Tokens): Promise<Tokens> {
  return tokens(await oidc.refreshTokenGrant(config, current.refreshToken!), current);
}

function tokens(answer: oidc.TokenEndpointResponse, before: Tokens | null): Tokens {
  const idToken = answer.id_token ?? before?.idToken;
  if (!idToken) throw new Error('The sign-in answer had no ID token.');
  return {
    accessToken: answer.access_token,
    refreshToken: answer.refresh_token ?? before?.refreshToken ?? null,
    idToken,
    expiresAt: Math.floor(Date.now() / 1000) + (answer.expires_in ?? 300),
  };
}

/** True when the sign-in itself is over, as opposed to a network or server problem that will pass. */
export function isOver(error: unknown): boolean {
  return error instanceof oidc.ResponseBodyError && error.error === 'invalid_grant';
}

export function reasonOf(error: unknown): { code: string; detail: string } {
  if (error instanceof oidc.ResponseBodyError || error instanceof oidc.AuthorizationResponseError) {
    return { code: error.error, detail: error.error_description ?? '' };
  }
  if (error instanceof Error) {
    const cause = error.cause instanceof Error ? ` (${error.cause.message})` : '';
    return { code: 'code' in error ? String(error.code) : error.name, detail: error.message + cause };
  }
  return { code: 'unknown', detail: String(error) };
}
