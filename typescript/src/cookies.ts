import { EncryptJWT, jwtDecrypt } from 'jose';

const encoder = new TextEncoder();
/** Browsers drop a cookie past 4096 bytes, its name and attributes included. */
const CHUNK = 3600;
const MAX_CHUNKS = 5;

/** Encrypts small records into cookies. What was sealed for one purpose does not open for another. */
export class Sealer {
  #key: Promise<Uint8Array> | null = null;

  constructor(private readonly secret: string, private readonly context: string) {}

  async seal(purpose: string, value: object, lifetime: number): Promise<string> {
    return new EncryptJWT({ v: value })
      .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
      .setAudience(purpose)
      .setIssuedAt()
      .setExpirationTime(Math.floor(Date.now() / 1000) + lifetime)
      .encrypt(await this.#derive());
  }

  async open<T>(purpose: string, sealed: string | null | undefined): Promise<T | null> {
    if (!sealed) return null;
    try {
      const { payload } = await jwtDecrypt(sealed, await this.#derive(), {
        audience: purpose,
        requiredClaims: ['exp'],
        keyManagementAlgorithms: ['dir'],
        contentEncryptionAlgorithms: ['A256GCM'],
      });
      return payload.v as T;
    } catch {
      return null;
    }
  }

  #derive(): Promise<Uint8Array> {
    return (this.#key ??= (async () => {
      const secret = await crypto.subtle.importKey('raw', encoder.encode(this.secret), 'HKDF', false, ['deriveBits']);
      return new Uint8Array(await crypto.subtle.deriveBits({
        name: 'HKDF',
        hash: 'SHA-256',
        salt: encoder.encode('@dhuri/one cookies v1'),
        info: encoder.encode(this.context),
      }, secret, 256));
    })());
  }
}

/** The cookies that hold a value too long for one: `name.0`, `name.1`, … */
export function split(name: string, value: string): Array<{ name: string; value: string }> {
  const parts = [];
  for (let i = 0; i * CHUNK < value.length; i++) {
    parts.push({ name: `${name}.${i}`, value: value.slice(i * CHUNK, (i + 1) * CHUNK) });
  }
  if (parts.length > MAX_CHUNKS) throw new Error('This sign-in carries too much data for a cookie. Include fewer metadata fields in tokens.');
  return parts;
}

export function join(name: string, get: (name: string) => string | undefined): string | null {
  let value = '';
  for (let i = 0; i < MAX_CHUNKS; i++) {
    const part = get(`${name}.${i}`);
    if (part === undefined) break;
    value += part;
  }
  return value || null;
}

export function chunkNames(name: string): string[] {
  return Array.from({ length: MAX_CHUNKS }, (_, i) => `${name}.${i}`);
}
