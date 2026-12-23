import { generateKeyPair, SignJWT } from 'jose';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { bearer, DhuriTokenVerifier } from '../src/index.js';
import { CLIENT, startIssuer, type Issuer } from './issuer.js';

let issuer: Issuer;
let verifier: DhuriTokenVerifier;
beforeAll(async () => { issuer = await startIssuer(); });
afterAll(() => issuer.close());
beforeEach(() => {
  issuer.keyRequests = 0;
  issuer.keysDown = false;
  verifier = new DhuriTokenVerifier({ issuer: issuer.url, clientId: CLIENT });
});
afterEach(() => { vi.useRealTimers(); });

const now = () => Math.floor(Date.now() / 1000);
const refusal = async (token: string) => (await verifier.verifyDetailed(token)).failure;

describe('access tokens', () => {
  it('maps the claims', async () => {
    const user = await verifier.verify(await issuer.sign({ external_id: 'c-7', team_id: 'team_1', meta: { tier: 2 } }));
    expect(user).toMatchObject({
      id: 'usr_1', externalId: 'c-7', teamId: 'team_1', environmentId: 'env_1',
      roles: ['editor'], plans: ['pro'], permissions: ['invoices:*'], metadata: { tier: 2 }, accessOmitted: false,
    });
  });

  it('refuses a token made for another app', async () => {
    expect(await refusal(await issuer.sign({ aud: 'client_other' }))).toBe('wrong_audience');
  });

  it('refuses a token from another environment', async () => {
    expect(await refusal(await issuer.sign({ iss: `${issuer.url}2` }))).toBe('wrong_issuer');
    const { privateKey } = await generateKeyPair('RS256');
    expect(await refusal(await issuer.sign({ iss: `${issuer.url}2` }, { kid: 'k9', key: privateKey }))).toBe('wrong_issuer');
  });

  it('refuses a key the issuer never published', async () => {
    const { privateKey } = await generateKeyPair('RS256');
    expect(await refusal(await issuer.sign({}, { kid: 'k9', key: privateKey }))).toBe('unknown_key');
  });

  it('refuses a token signed by someone else under a published key id', async () => {
    const { privateKey } = await generateKeyPair('RS256');
    expect(await refusal(await issuer.sign({}, { key: privateKey }))).toBe('bad_signature');
  });

  it('refuses unsigned and symmetrically signed tokens', async () => {
    const part = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const claims = { iss: issuer.url, aud: CLIENT, sub: 'usr_1', iat: now(), exp: now() + 60, token_use: 'access' };
    expect(await refusal(`${part({ alg: 'none' })}.${part(claims)}.`)).toBe('malformed');
    const hmac = await new SignJWT(claims).setProtectedHeader({ alg: 'HS256', kid: 'k1' }).sign(new Uint8Array(32));
    expect(await refusal(hmac)).toBe('malformed');
  });

  it('refuses an ID token', async () => {
    expect(await refusal(await issuer.sign({ token_use: 'id' }))).toBe('not_an_access_token');
  });

  it('refuses an expired token, allowing for clocks that differ a little', async () => {
    expect(await refusal(await issuer.sign({ iat: now() - 700, exp: now() - 60 }))).toBe('expired');
    expect(await refusal(await issuer.sign({ iat: now() - 700, exp: now() - 10 }))).toBeNull();
  });

  it('refuses a token that is old even if it has not expired', async () => {
    verifier = new DhuriTokenVerifier({ issuer: issuer.url, clientId: CLIENT, maxTokenAge: 300 });
    expect(await refusal(await issuer.sign({ iat: now() - 400 }))).toBe('too_old');
    expect(await refusal(await issuer.sign({ iat: now() - 200 }))).toBeNull();
  });

  it('refuses a token from the future', async () => {
    expect(await refusal(await issuer.sign({ iat: now() + 300 }))).toBe('malformed');
  });

  it.each(['', 'nonsense', 'a.b.c'])('refuses %j', async (token) => {
    expect(await refusal(token)).toBe('malformed');
  });

  it('accepts nobody when it is not configured', async () => {
    for (const options of [{ issuer: undefined, clientId: CLIENT }, { issuer: issuer.url, clientId: ' ' }]) {
      verifier = new DhuriTokenVerifier(options);
      expect(await refusal(await issuer.sign())).toBe('not_configured');
    }
  });

  it('refuses an issuer on plain http, except on this computer', () => {
    expect(() => new DhuriTokenVerifier({ issuer: 'http://one.example.com', clientId: CLIENT })).toThrow(/https/);
  });
});

describe('signing keys', () => {
  it('are fetched once for many tokens', async () => {
    const token = await issuer.sign();
    await Promise.all(Array.from({ length: 10 }, () => verifier.verify(token)));
    await verifier.verify(token);
    expect(issuer.keyRequests).toBe(1);
  });

  it('are not fetched again for every made-up key', async () => {
    const { privateKey } = await generateKeyPair('RS256');
    for (let i = 0; i < 5; i++) await refusal(await issuer.sign({}, { kid: `x${i}`, key: privateKey }));
    expect(issuer.keyRequests).toBe(1);
  });

  it('survive an outage once known', async () => {
    expect(await refusal(await issuer.sign())).toBeNull();
    issuer.keysDown = true;
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 11 * 60_000);
    expect(await refusal(await issuer.sign())).toBeNull();
    expect(issuer.keyRequests).toBe(2);
  });

  it('accept nobody while they have never been fetched', async () => {
    issuer.keysDown = true;
    expect(await refusal(await issuer.sign())).toBe('keys_unavailable');
  });
});

describe('the header', () => {
  it('is read as a bearer token only', async () => {
    expect(bearer('Bearer abc')).toBe('abc');
    expect(bearer('bearer abc')).toBe('abc');
    for (const header of [null, '', 'Basic abc', 'Bearer', 'Bearer a b']) expect(bearer(header)).toBeNull();
    const headers = new Headers({ authorization: `Bearer ${await issuer.sign()}` });
    expect((await verifier.verifyRequest({ headers }))?.id).toBe('usr_1');
  });
});
