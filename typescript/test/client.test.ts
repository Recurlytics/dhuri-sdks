import { describe, expect, it, vi } from 'vitest';
import { Dhuri, DhuriError } from '../src/index.js';

const answer = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  vi.fn<typeof fetch>(async () => new Response(body === null ? null : JSON.stringify(body), {
    status, headers: { 'content-type': 'application/json', ...headers },
  }));
const make = (fetch: typeof globalThis.fetch, extra = {}) =>
  new Dhuri({ secretKey: 'sk_test_x', apiUrl: 'https://api.example.com/api/v1/', fetch, ...extra });
const failure = (promise: Promise<unknown>) => promise.then(() => { throw new Error('expected a failure'); }, (e: DhuriError) => e);

describe('the API client', () => {
  it('sends the key, the path and the body', async () => {
    const fetch = answer(200, { allowed: true });
    await make(fetch).check({ user: 'usr_1', permission: 'invoices:read' });
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe('https://api.example.com/api/v1/check');
    expect(init).toMatchObject({ method: 'POST', redirect: 'error', body: '{"user":"usr_1","permission":"invoices:read"}' });
    expect(init!.headers).toMatchObject({ authorization: 'Bearer sk_test_x' });
  });

  it('keeps a value inside its own path segment', async () => {
    const fetch = answer(200, {});
    const dhuri = make(fetch);
    await dhuri.get('/users/{userId}', { path: { userId: '../plans?x=1' } });
    expect(fetch.mock.calls[0]![0]).toBe('https://api.example.com/api/v1/users/..%2Fplans%3Fx%3D1');
    await expect(dhuri.get('/users/{userId}', { path: { userId: '..' } })).rejects.toThrow(TypeError);
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('leaves out query values that are not set', async () => {
    const fetch = answer(200, { data: [], next: null });
    await make(fetch).get('/users', { query: { limit: 10, after: undefined } });
    expect(fetch.mock.calls[0]![0]).toBe('https://api.example.com/api/v1/users?limit=10');
  });

  it('explains a refusal', async () => {
    const error = await failure(make(answer(429, {
      code: 'rate_limited', detail: 'Too many requests.', requestId: 'req_1', errors: { a: 'b' },
    }, { 'retry-after': '7' })).get('/users'));
    expect(error).toBeInstanceOf(DhuriError);
    expect(error).toMatchObject({
      status: 429, code: 'rate_limited', message: 'Too many requests.', requestId: 'req_1', errors: { a: 'b' }, retryAfter: 7,
    });
  });

  it('copes with an answer that is not ours', async () => {
    const fetch = vi.fn<typeof globalThis.fetch>(async () => new Response('<h1>Bad gateway</h1>', { status: 502, headers: { 'x-request-id': 'req_2' } }));
    expect(await failure(make(fetch).get('/users'))).toMatchObject({ status: 502, code: 'unexpected_response', requestId: 'req_2' });
  });

  it('tells no answer from no connection', async () => {
    const hang: typeof fetch = (_, init) => new Promise((_, reject) => init!.signal!.addEventListener('abort', () => reject(init!.signal!.reason)));
    expect(await failure(make(hang, { timeout: 20 }).get('/users'))).toMatchObject({ code: 'timeout', status: 0 });
    expect(await failure(make(async () => { throw new TypeError('fetch failed'); }).get('/users'))).toMatchObject({ code: 'unreachable' });
  });

  it('accepts an empty answer', async () => {
    expect(await make(vi.fn<typeof fetch>(async () => new Response(null, { status: 204 }))).delete('/users/{userId}', { path: { userId: 'usr_1' } })).toBeUndefined();
  });

  it('needs a secret key and a safe address, and never repeats a wrong key', () => {
    expect(() => new Dhuri({ secretKey: '' })).toThrow(/DHURI_SECRET_KEY/);
    expect(() => new Dhuri({ secretKey: 'hunter2' })).toThrow(expect.not.objectContaining({ message: expect.stringContaining('hunter2') }));
    expect(() => new Dhuri({ secretKey: 'sk_test_x', apiUrl: 'http://api.example.com' })).toThrow(/https/);
  });
});
