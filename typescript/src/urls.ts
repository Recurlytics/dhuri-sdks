import { DhuriConfigError } from './errors.js';

const LOCAL = /^(localhost|127\.0\.0\.1|\[::1\]|.+\.localhost)$/;

export function isLocal(url: URL): boolean {
  return LOCAL.test(url.hostname);
}

/** An absolute https address without a trailing slash. Plain http is accepted for this computer only. */
export function serviceUrl(value: string, name: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new DhuriConfigError(`${name} must be a full address, such as https://one-api.dhuritech.com. It is "${value}".`);
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocal(url))) {
    throw new DhuriConfigError(`${name} must start with https://. Plain http works for localhost only.`);
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new DhuriConfigError(`${name} must be a plain address, without a user name, query or fragment.`);
  }
  return value.replace(/\/+$/, '');
}

/**
 * A path on this site, or the fallback. Anything that could leave the site, such as `//evil.example`,
 * `/\evil.example` or a full address, is refused.
 */
export function localPath(value: string | null | undefined, fallback = '/'): string {
  if (!value || !value.startsWith('/') || /[\\\u0000-\u001f]/.test(value)) return fallback;
  const base = 'http://site.invalid';
  try {
    const url = new URL(value, base);
    const path = url.pathname + url.search + url.hash;
    return url.origin === base && !path.startsWith('//') ? path : fallback;
  } catch {
    return fallback;
  }
}
