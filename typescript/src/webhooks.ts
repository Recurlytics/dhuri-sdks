import { DhuriConfigError } from './errors.js';

/** A delivery that did not come from Dhuri One, or came too long ago. Answer it with 400. */
export class DhuriWebhookError extends Error {
  override readonly name = 'DhuriWebhookError';
}

export interface WebhookEvent<Data = Record<string, unknown>> {
  /** The same on every retry, so store it to skip a delivery you have already handled. */
  id: string;
  type: string;
  created_at: string;
  /** The environment it happened in, `env_…`. */
  environment: string;
  actor?: { type: string; id: string | null } | null;
  target?: { type: string; id: string | null } | null;
  data: Data;
}

export interface WebhookOptions {
  /** The endpoint's signing secret, `whsec_…`. */
  secret: string | undefined;
  /** How old or how far ahead a delivery may be, in seconds. Default 300. */
  tolerance?: number;
}

const HEADER = 'Dhuri-Signature';
const encoder = new TextEncoder();

export class DhuriWebhooks {
  readonly #secret: string;
  readonly #tolerance: number;
  #key: Promise<CryptoKey> | null = null;

  constructor(options: WebhookOptions) {
    if (!options.secret?.trim()) {
      throw new DhuriConfigError('Set the webhook signing secret. It is shown once, when you add the endpoint in Webhooks.');
    }
    this.#secret = options.secret.trim();
    this.#tolerance = options.tolerance ?? 300;
    if (!(this.#tolerance > 0)) throw new DhuriConfigError('tolerance must be more than zero seconds.');
  }

  /**
   * Checks a delivery and returns its event. Pass the request before anything else has read its body.
   * @throws DhuriWebhookError when the delivery must not be trusted
   */
  async read<Data = Record<string, unknown>>(request: Request): Promise<WebhookEvent<Data>> {
    return this.verify<Data>(new Uint8Array(await request.arrayBuffer()), request.headers.get(HEADER));
  }

  /**
   * The same check for frameworks that give you the raw body and header separately. The body must be the exact
   * bytes received; JSON that was parsed and written again will not match.
   */
  async verify<Data = Record<string, unknown>>(
    body: string | Uint8Array,
    signature: string | null | undefined,
  ): Promise<WebhookEvent<Data>> {
    const bytes = typeof body === 'string' ? encoder.encode(body) : body;
    const failure = await this.check(bytes, signature);
    if (failure) throw new DhuriWebhookError(failure);
    try {
      return JSON.parse(new TextDecoder().decode(bytes)) as WebhookEvent<Data>;
    } catch {
      throw new DhuriWebhookError('body is not JSON');
    }
  }

  /** Null when the delivery is genuine, otherwise the reason it was refused. */
  async check(body: string | Uint8Array, signature: string | null | undefined, now = new Date()): Promise<string | null> {
    if (!signature?.trim()) return `no ${HEADER} header`;
    let timestamp: number | null = null;
    let provided = '';
    for (const part of signature.split(',').map((p) => p.trim())) {
      if (part.startsWith('t=')) {
        if (!/^\d{1,12}$/.test(part.slice(2))) return 'malformed timestamp';
        timestamp = Number(part.slice(2));
      } else if (part.startsWith('v1=')) {
        provided = part.slice(3);
      }
    }
    if (timestamp === null) return 'no timestamp in signature header';
    if (!provided) return 'no v1 signature';
    const age = now.getTime() / 1000 - timestamp;
    if (Math.abs(age) > this.#tolerance) return `timestamp outside tolerance (${Math.trunc(age)}s)`;

    if (!/^[0-9a-f]{64}$/.test(provided)) return 'signature does not match';
    const mac = Uint8Array.from(provided.match(/../g)!, (hex) => parseInt(hex, 16));
    // WebCrypto compares in constant time.
    const genuine = await crypto.subtle.verify('HMAC', await this.#hmac(), mac, signed(timestamp, body));
    return genuine ? null : 'signature does not match';
  }

  /** The header Dhuri One would send, for your own tests. */
  async sign(body: string | Uint8Array, at = new Date()): Promise<string> {
    const timestamp = Math.floor(at.getTime() / 1000);
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', await this.#hmac(), signed(timestamp, body)));
    return `t=${timestamp},v1=${Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('')}`;
  }

  #hmac(): Promise<CryptoKey> {
    return (this.#key ??= crypto.subtle.importKey(
      'raw', encoder.encode(this.#secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'],
    ));
  }
}

function signed(timestamp: number, body: string | Uint8Array): Uint8Array<ArrayBuffer> {
  const head = encoder.encode(`${timestamp}.`);
  const rest = typeof body === 'string' ? encoder.encode(body) : body;
  const out = new Uint8Array(head.length + rest.length);
  out.set(head);
  out.set(rest, head.length);
  return out;
}
