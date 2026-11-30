// Every refusal of the library, with the status a framework answers it with and a stable code a console can
// translate. The codes of an API key are the ones boilerplate-nest-nuxt already answers, so its consoles keep
// reading them.

export const ROUTE_AUTH_CODES = {
  /** 401: no key, no signature, and not the internal door. */
  API_KEY_MISSING: 401,
  /** 401: a key that is malformed, unknown, wrong, revoked, disabled, expired or used from an address it may not. */
  API_KEY_INVALID: 401,
  /** 403: the key's account is gone. */
  API_KEY_WITHOUT_ACCOUNT: 403,
  /** 403: the key lacks a right the route demands, or its account lacks an entry right. */
  ACCOUNT_RIGHT_MISSING: 403,
  /** 503: the rights of the key could not be read; nothing was done. */
  ACCOUNT_RIGHTS_UNAVAILABLE: 503,
  /** 401: a signature that does not verify (unknown client, bad signature, replay, clock skew, expired secret). */
  SIGNATURE_INVALID: 401,
  /** 403: a signature the verifier refuses on its own terms (an address the credential is not allowed from). */
  SIGNATURE_REFUSED: 403,
  /** 403: a valid signature from a client id that is not accepted. */
  SIGNED_CLIENT_NOT_ALLOWED: 403,
  /** 503: the signature could not be checked (its store does not answer); nothing was done. */
  SIGNATURE_UNAVAILABLE: 503,
  /** 403: the route is heard from inside the stack only. */
  INTERNAL_ONLY: 403,
  /** 403: the route does not open the door the call came through. */
  DOOR_NOT_ALLOWED: 403,
} as const;

export type RouteAuthCode = keyof typeof ROUTE_AUTH_CODES;

export class RouteAuthError extends Error {
  readonly status: number;

  constructor(
    readonly code: RouteAuthCode,
    message: string
  ) {
    super(message);
    this.name = "RouteAuthError";
    this.status = ROUTE_AUTH_CODES[code];
  }

  /** The body a framework answers with. */
  toJSON() {
    return { code: this.code, message: this.message };
  }
}

/**
 * Duck-typed rather than `instanceof`: two copies of the library in one process must still recognise each other.
 * A type predicate is the one annotation TypeScript cannot infer from these checks.
 */
// eslint-disable-next-line no-restricted-syntax
export function isRouteAuthError(error: unknown): error is RouteAuthError {
  return (
    error instanceof Error &&
    error.name === "RouteAuthError" &&
    typeof Reflect.get(error, "code") === "string" &&
    typeof Reflect.get(error, "status") === "number"
  );
}
