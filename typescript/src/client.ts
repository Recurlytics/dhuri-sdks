import type { CheckRequest, CheckResult, Operations, RecordResult, UsageRequest } from './api-types.js';
import { DhuriConfigError, DhuriError } from './errors.js';
import { serviceUrl } from './urls.js';

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
type PathsOf<M extends Method> = keyof Operations extends infer K ? (K extends `${M} ${infer P}` ? P : never) : never;
type Operation<M extends Method, P extends string> = `${M} ${P}` extends keyof Operations
  ? Operations[`${M} ${P}`]
  : never;
type Part<Name extends string, T> = [T] extends [undefined]
  ? unknown
  : Record<never, never> extends T ? { [K in Name]?: T } : { [K in Name]: T };
type Parts<O> = O extends { path: infer P; query: infer Q; body: infer B }
  ? Part<'path', P> & Part<'query', Q> & Part<'body', B>
  : never;
type Extras = { signal?: AbortSignal };
/** The options may be left out when the operation needs nothing. */
type Args<O> = Record<never, never> extends Parts<O> ? [options?: Parts<O> & Extras] : [options: Parts<O> & Extras];
type Answer<O> = O extends { response: infer R } ? R : never;

export interface DhuriOptions {
  /** A secret key from API keys, `sk_test_…` or `sk_live_…`. Default: `DHURI_SECRET_KEY`. */
  secretKey?: string;
  /** Default: `DHURI_API_URL`, then https://one-api.dhuritech.com/api/v1. */
  apiUrl?: string;
  /** Give up after this many milliseconds. Default 10000. */
  timeout?: number;
  fetch?: typeof fetch;
}

const DEFAULT_API = 'https://one-api.dhuritech.com/api/v1';

/**
 * The server API. Every documented endpoint is here under its own path, with its fields typed:
 *
 *     const dhuri = new Dhuri();
 *     const user = await dhuri.get('/users/{userId}', { path: { userId } });
 */
export class Dhuri {
  readonly #key: string;
  readonly #url: string;
  readonly #timeout: number;
  readonly #fetch: typeof fetch;

  constructor(options: DhuriOptions = {}) {
    if (typeof window !== 'undefined' && typeof document !== 'undefined') {
      throw new DhuriConfigError('The secret key must stay on your server. In the browser, use @dhuri/one/react.');
    }
    const env = typeof process === 'undefined' ? {} : process.env;
    const key = (options.secretKey ?? env.DHURI_SECRET_KEY)?.trim();
    if (!key) throw new DhuriConfigError('Set DHURI_SECRET_KEY to a secret key from API keys.');
    if (!/^sk_[\w-]+$/.test(key)) throw new DhuriConfigError('DHURI_SECRET_KEY must be a secret key. Those start with sk_.');
    this.#key = key;
    this.#url = serviceUrl((options.apiUrl ?? env.DHURI_API_URL)?.trim() || DEFAULT_API, 'DHURI_API_URL');
    this.#timeout = options.timeout ?? 10_000;
    this.#fetch = options.fetch ?? ((...args) => fetch(...args));
  }

  /** Whether someone may do something: a permission, a plan feature, or both. */
  check(request: CheckRequest): Promise<CheckResult> {
    return this.post('/check', { body: request });
  }

  /**
   * Counts use of a metered feature. Send an `idempotencyKey` so that a retry isn't counted twice.
   * @throws DhuriError with code `quota_exceeded` when the plan's limit is reached
   */
  recordUsage(request: UsageRequest): Promise<RecordResult> {
    return this.post('/usage', { body: request });
  }

  get<P extends PathsOf<'GET'>>(path: P, ...args: Args<Operation<'GET', P>>): Promise<Answer<Operation<'GET', P>>> {
    return this.#send('GET', path, args[0]);
  }

  post<P extends PathsOf<'POST'>>(path: P, ...args: Args<Operation<'POST', P>>): Promise<Answer<Operation<'POST', P>>> {
    return this.#send('POST', path, args[0]);
  }

  put<P extends PathsOf<'PUT'>>(path: P, ...args: Args<Operation<'PUT', P>>): Promise<Answer<Operation<'PUT', P>>> {
    return this.#send('PUT', path, args[0]);
  }

  patch<P extends PathsOf<'PATCH'>>(path: P, ...args: Args<Operation<'PATCH', P>>): Promise<Answer<Operation<'PATCH', P>>> {
    return this.#send('PATCH', path, args[0]);
  }

  delete<P extends PathsOf<'DELETE'>>(path: P, ...args: Args<Operation<'DELETE', P>>): Promise<Answer<Operation<'DELETE', P>>> {
    return this.#send('DELETE', path, args[0]);
  }

  async #send<T>(method: Method, template: string, options: object = {}): Promise<T> {
    const { path = {}, query = {}, body, signal } = options as {
      path?: Record<string, unknown>; query?: Record<string, unknown>; body?: unknown; signal?: AbortSignal;
    };
    const filled = template.replace(/\{(\w+)\}/g, (_, name: string) => {
      const value = path[name];
      // A segment of dots would be folded away by the URL parser and reach a different endpoint.
      if (value === undefined || value === null || /^\.*$/.test(String(value))) {
        throw new TypeError(`${method} ${template} needs a value for "${name}".`);
      }
      return encodeURIComponent(String(value));
    });
    const search = new URLSearchParams();
    for (const [name, value] of Object.entries(query)) {
      if (value !== undefined && value !== null) search.set(name, String(value));
    }
    const headers: Record<string, string> = {
      authorization: `Bearer ${this.#key}`,
      accept: 'application/json, application/problem+json, */*;q=0.5',
    };
    if (body !== undefined) headers['content-type'] = 'application/json';

    const timeout = AbortSignal.timeout(this.#timeout);
    let answer: Response;
    let raw: string;
    try {
      answer = await this.#fetch(`${this.#url}${filled}${search.size ? `?${search}` : ''}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        redirect: 'error',
        cache: 'no-store',
        signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      });
      raw = await answer.text();
    } catch (cause) {
      if (signal?.aborted) throw signal.reason;
      throw timeout.aborted
        ? new DhuriError(`No answer within ${this.#timeout / 1000} seconds.`, 0, 'timeout', null, {}, null, { cause })
        : new DhuriError('Could not reach Dhuri One.', 0, 'unreachable', null, {}, null, { cause });
    }
    if (!answer.ok) throw problem(answer, raw);
    if (!raw) return undefined as T;
    return (/\bjson\b/.test(answer.headers.get('content-type') ?? '') ? JSON.parse(raw) : raw) as T;
  }
}

function problem(answer: Response, raw: string): DhuriError {
  let body: Record<string, unknown> = {};
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') body = parsed as Record<string, unknown>;
  } catch {
    // A proxy in between may answer with a page of its own.
  }
  const text = (value: unknown) => (typeof value === 'string' && value ? value : null);
  const wait = Number(answer.headers.get('retry-after') ?? NaN);
  return new DhuriError(
    text(body.detail) ?? text(body.title) ?? `The request failed with status ${answer.status}.`,
    answer.status,
    text(body.code) ?? 'unexpected_response',
    text(body.requestId) ?? answer.headers.get('x-request-id'),
    (body.errors && typeof body.errors === 'object' ? body.errors : {}) as Record<string, string>,
    Number.isFinite(wait) ? wait : null,
  );
}
