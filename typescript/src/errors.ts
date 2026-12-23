/** Something in your setup is missing or wrong. The message says what to change. */
export class DhuriConfigError extends Error {
  override readonly name = 'DhuriConfigError';
}

/** The API refused a request. `code` is stable, so branch on it rather than on the message. */
export class DhuriError extends Error {
  override readonly name = 'DhuriError';

  constructor(
    message: string,
    /** HTTP status, or 0 when no answer arrived. */
    readonly status: number,
    readonly code: string,
    /** Quote this when you ask for help with a failed request. */
    readonly requestId: string | null = null,
    /** The problem with each field, when the request body was wrong. */
    readonly errors: Readonly<Record<string, string>> = {},
    /** Seconds to wait, when `code` is `rate_limited`. */
    readonly retryAfter: number | null = null,
    options?: ErrorOptions,
  ) {
    super(message, options);
  }
}
