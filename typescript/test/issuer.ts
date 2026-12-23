import { exportJWK, generateKeyPair, SignJWT, type JWK, type JWTPayload } from 'jose';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

export const CLIENT = 'client_web';
export const SECRET = 'a-client-secret-only-used-by-these-tests';

export interface Issuer {
  url: string;
  keyRequests: number;
  refreshes: string[];
  revoked: string[];
  tokenRequests: Array<Record<string, string>>;
  /** Set to make an endpoint misbehave. */
  tokenFailure: { status: number; body: object } | null;
  keysDown: boolean;
  nonce: string;
  expiresIn: number;
  claims: JWTPayload;
  sign(claims?: JWTPayload, options?: { kid?: string; key?: CryptoKey }): Promise<string>;
  close(): Promise<void>;
}

export async function startIssuer(): Promise<Issuer> {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
  const jwk: JWK = { ...await exportJWK(publicKey), kid: 'k1', alg: 'RS256', use: 'sig' };
  let refreshNumber = 0;

  const server = createServer((request, response) => void answer(request, response));
  const issuer: Issuer = {
    url: '', keyRequests: 0, refreshes: [], revoked: [], tokenRequests: [], tokenFailure: null, keysDown: false,
    nonce: '', expiresIn: 600, claims: {},
    sign(claims = {}, { kid = 'k1', key = privateKey } = {}) {
      const at = Math.floor(Date.now() / 1000);
      return new SignJWT({
        iss: issuer.url, aud: CLIENT, sub: 'usr_1', env: 'env_1', iat: at, exp: at + issuer.expiresIn, token_use: 'access',
        roles: ['editor'], plans: ['pro'], permissions: ['invoices:*'], features: { export: true, seats: 5, sso: false },
        ...issuer.claims, ...claims,
      }).setProtectedHeader({ alg: 'RS256', kid }).sign(key);
    },
    close: () => new Promise((done) => { server.closeAllConnections(); server.close(() => done()); }),
  };

  async function answer(request: IncomingMessage, response: ServerResponse) {
    const path = new URL(request.url!, issuer.url).pathname;
    const json = (status: number, body: object) => {
      response.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    };
    let raw = '';
    for await (const chunk of request) raw += chunk;
    const form = Object.fromEntries(new URLSearchParams(raw));
    if (path.endsWith('/.well-known/openid-configuration')) {
      return json(200, {
        issuer: issuer.url,
        authorization_endpoint: `${issuer.url}/oauth2/authorize`,
        token_endpoint: `${issuer.url}/oauth2/token`,
        revocation_endpoint: `${issuer.url}/oauth2/revoke`,
        end_session_endpoint: `${issuer.url}/connect/logout`,
        jwks_uri: `${issuer.url}/oauth2/jwks`,
        response_types_supported: ['code'], subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256'],
      });
    }
    if (path.endsWith('/oauth2/jwks')) {
      issuer.keyRequests++;
      return issuer.keysDown ? json(503, {}) : json(200, { keys: [jwk] });
    }
    if (path.endsWith('/oauth2/revoke')) {
      issuer.revoked.push(form.token!);
      return json(200, {});
    }
    if (path.endsWith('/oauth2/token')) {
      issuer.tokenRequests.push(form);
      if (issuer.tokenFailure) return json(issuer.tokenFailure.status, issuer.tokenFailure.body);
      if (form.grant_type === 'refresh_token') issuer.refreshes.push(form.refresh_token!);
      return json(200, {
        token_type: 'Bearer', expires_in: issuer.expiresIn,
        access_token: await issuer.sign(),
        refresh_token: `refresh-${++refreshNumber}`,
        id_token: await issuer.sign({
          token_use: 'id', name: 'Asha', email: 'asha@example.com', email_verified: true,
          ...(form.grant_type === 'authorization_code' ? { nonce: issuer.nonce } : {}),
        }),
      });
    }
    if (path.endsWith('/me')) {
      return json(request.headers.authorization ? 200 : 401, { user: { id: 'usr_1' }, roles: ['admin'] });
    }
    json(404, {});
  }

  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
  issuer.url = `http://localhost:${(server.address() as AddressInfo).port}/oidc/env_1`;
  return issuer;
}
