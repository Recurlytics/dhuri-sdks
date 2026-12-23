import { createLocalJWKSet, decodeJwt, errors, jwtVerify, type JSONWebKeySet, type JWTPayload } from 'jose';
import { DhuriConfigError } from './errors.js';
import { serviceUrl } from './urls.js';
import { userFromClaims, type DhuriUser } from './user.js';

/** Why a token was refused. For your logs; tell the caller only that they are not signed in. */
export type TokenFailure =
  | 'not_configured'
  | 'malformed'
  | 'bad_signature'
  | 'unknown_key'
  | 'wrong_issuer'
  | 'wrong_audience'
  | 'not_an_access_token'
  | 'expired'
  | 'too_old'
  | 'keys_unavailable';

export type TokenResult =
  | { user: DhuriUser; claims: JWTPayload; failure: null }
  | { user: null; claims: null; failure: TokenFailure };

export interface TokenVerifierOptions {
  /** The environment's issuer address. Tokens from any other environment are refused. */
  issuer: string | undefined;
  /** Your app's client ID. Tokens made for any other app are refused. */
  clientId: string | undefined;
  /** Allowed clock difference in seconds. Default 30. */
  clockTolerance?: number;
  /** Refuse tokens issued longer ago than this many seconds, even when they have not expired. */
  maxTokenAge?: number;
  /** Where the signing keys are published. Default: the issuer's own address. */
  jwksUri?: string;
  fetch?: typeof fetch;
}

const KEY_LIFETIME = 10 * 60_000;
/** An unknown key asks the issuer again, but a flood of made-up keys must not become a flood of requests. */
const KEY_COOLDOWN = 10_000;
const KEY_TIMEOUT = 5_000;

class KeysUnavailable extends Error {}

/** Checks the access tokens your backend receives. Keep one instance; it holds the signing keys. */
export class DhuriTokenVerifier {
  readonly #issuer: string | null;
  readonly #clientId: string | null;
  readonly #jwksUri: string;
  readonly #tolerance: number;
  readonly #maxAge: number | undefined;
  readonly #fetch: typeof fetch;
  #keys: ReturnType<typeof createLocalJWKSet> | null = null;
  #fetchedAt = 0;
  #triedAt = 0;
  #pending: Promise<void> | null = null;

  constructor(options: TokenVerifierOptions) {
    const issuer = options.issuer?.trim();
    this.#issuer = issuer ? serviceUrl(issuer, 'issuer') : null;
    this.#clientId = options.clientId?.trim() || null;
    this.#jwksUri = options.jwksUri ? serviceUrl(options.jwksUri, 'jwksUri') : `${this.#issuer}/oauth2/jwks`;
    this.#tolerance = options.clockTolerance ?? 30;
    this.#maxAge = options.maxTokenAge;
    this.#fetch = options.fetch ?? ((...args) => fetch(...args));
    if (!(this.#tolerance >= 0)) throw new DhuriConfigError('clockTolerance must be zero or more seconds.');
    if (this.#maxAge !== undefined && !(this.#maxAge > 0)) {
      throw new DhuriConfigError('maxTokenAge must be more than zero seconds.');
    }
  }

  /** The person the token belongs to, or null when it isn't one to accept. */
  async verify(token: string | null | undefined): Promise<DhuriUser | null> {
    return (await this.verifyDetailed(token)).user;
  }

  /** The same check on the `Authorization: Bearer …` header of a request. */
  async verifyRequest(request: { headers: Headers }): Promise<DhuriUser | null> {
    return this.verify(bearer(request.headers.get('authorization')));
  }

  /** The same check, with the reason for a refusal. */
  async verifyDetailed(token: string | null | undefined): Promise<TokenResult> {
    const refuse = (failure: TokenFailure): TokenResult => ({ user: null, claims: null, failure });
    if (!this.#issuer || !this.#clientId) return refuse('not_configured');
    if (!token) return refuse('malformed');
    try {
      const { payload } = await jwtVerify(token, (header, input) => this.#key(header, input), {
        algorithms: ['RS256'],
        issuer: this.#issuer,
        audience: this.#clientId,
        clockTolerance: this.#tolerance,
        requiredClaims: ['sub', 'iat', 'exp'],
      });
      if (payload.token_use !== 'access') return refuse('not_an_access_token');
      const age = Date.now() / 1000 - payload.iat!;
      if (age < -this.#tolerance) return refuse('malformed');
      if (this.#maxAge !== undefined && age > this.#maxAge + this.#tolerance) return refuse('too_old');
      return { user: userFromClaims(payload), claims: payload, failure: null };
    } catch (error) {
      return refuse(this.#reason(error, token));
    }
  }

  #reason(error: unknown, token: string): TokenFailure {
    if (error instanceof KeysUnavailable) return 'keys_unavailable';
    if (error instanceof errors.JWTExpired) return 'expired';
    if (error instanceof errors.JWSSignatureVerificationFailed) return 'bad_signature';
    if (error instanceof errors.JWTClaimValidationFailed) {
      if (error.claim === 'iss') return 'wrong_issuer';
      if (error.claim === 'aud') return 'wrong_audience';
      return 'malformed';
    }
    if (error instanceof errors.JWKSNoMatchingKey) {
      // Another environment signs with its own keys, so the issuer explains more than "unknown key" would.
      try {
        if (decodeJwt(token).iss !== this.#issuer) return 'wrong_issuer';
      } catch {
        return 'malformed';
      }
      return 'unknown_key';
    }
    return 'malformed';
  }

  async #key(...args: Parameters<ReturnType<typeof createLocalJWKSet>>) {
    if (Date.now() - this.#fetchedAt > KEY_LIFETIME) await this.#refresh();
    if (!this.#keys) throw new KeysUnavailable();
    try {
      return await this.#keys(...args);
    } catch (error) {
      if (!(error instanceof errors.JWKSNoMatchingKey)) throw error;
      await this.#refresh();
      return this.#keys(...args);
    }
  }

  /** Keeps the keys it has when the issuer can't be reached, so an outage doesn't sign everyone out. */
  #refresh(): Promise<void> {
    if (this.#pending) return this.#pending;
    if (Date.now() - this.#triedAt < KEY_COOLDOWN) return Promise.resolve();
    this.#triedAt = Date.now();
    this.#pending = (async () => {
      try {
        const answer = await this.#fetch(this.#jwksUri, {
          headers: { accept: 'application/json' },
          redirect: 'error',
          signal: AbortSignal.timeout(KEY_TIMEOUT),
        });
        if (!answer.ok) return;
        this.#keys = createLocalJWKSet((await answer.json()) as JSONWebKeySet);
        this.#fetchedAt = Date.now();
      } catch {
        // Tried again after the cooldown.
      } finally {
        this.#pending = null;
      }
    })();
    return this.#pending;
  }
}

/** The token in an `Authorization` header, or null. */
export function bearer(header: string | null | undefined): string | null {
  return /^Bearer +([^\s]+)$/i.exec(header?.trim() ?? '')?.[1] ?? null;
}
