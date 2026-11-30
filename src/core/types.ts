// The shared contract of the library: what a request is to the core, what the application plugs in, and what a
// route is answered with. Framework-agnostic: nothing here imports an HTTP framework, a database or the
// signature library itself; their objects satisfy these shapes as they are.

/** The three ways into a route. */
export type Door = "api-key" | "hmac" | "internal";

export type HeaderBag = Record<string, string | string[] | undefined>;

/**
 * A request as the core reads it. The adapters build it from the framework's own request; an application without
 * an adapter builds it itself.
 */
export interface RouteAuthRequest {
  method: string;
  /** The path and the query exactly as the caller sent them (Express: `originalUrl`): what a signature covers. */
  path: string;
  headers: HeaderBag;
  /** The bytes of the body as received, or nothing for a request without one. Never a re-serialised object. */
  rawBody?: string | Uint8Array | null;
  /** The client address as the application resolves it, behind its proxies. */
  ip?: string;
  ips?: readonly string[];
  remoteAddress?: string;
  /** Set by the application when the request came through its internal door (the docker network, say). */
  internal?: boolean;
}

/** One API key as the application stores it. The secret itself is never stored: only its hash. */
export interface ApiKeyRecord {
  id: string;
  name: string;
  /** Everything before the last dot of the key, stored in the clear: what a lookup matches on. */
  prefix: string;
  secretHash: string;
  /** Addresses or IPv4 CIDR blocks the key may be used from; empty: anywhere. */
  allowedIps: readonly string[];
  /** The account the key acts for, or null once that account is gone: such a key may do nothing. */
  ownerId: string | null;
  revokedAt?: Date | number | null;
  disabledAt?: Date | number | null;
  expiresAt?: Date | number | null;
}

/** Where the application keeps its keys. Read at every call: a key revoked or changed bites at the next one. */
export interface ApiKeyStore {
  findByPrefix(prefix: string): Promise<ApiKeyRecord | null>;
}

/**
 * The rights of a key, both halves: what was ticked for the key, and what its account holds now. The library
 * keeps their intersection, so a key never holds more than its account.
 */
export interface KeyRights {
  granted: readonly string[];
  account: readonly string[];
}

export interface KeyRightsResolver {
  /** Null when the rights could not be read: the call is refused (503), never let through. */
  rightsOf(key: { keyId: string; accountId: string }): Promise<KeyRights | null>;
}

/**
 * What verifies a signed call: `initializeHmacHttpAuth(...)` of @naskot/node-hmac-auth-core satisfies it as it is.
 * It throws an error carrying `code` and `status` (HmacAuthError) when the signature is refused.
 */
export interface SignatureVerifier {
  verifyHttpSignature(input: {
    method: string;
    path: string;
    headers: HeaderBag;
    rawBody?: unknown;
    metadata?: unknown;
  }): Promise<{ clientId: string }>;
}

export interface ApiKeyDoorOptions {
  store: ApiKeyStore;
  /** How a secret is hashed before it is compared with `secretHash`: see `sha256PepperHasher`, `hmacSha256PepperHasher`. */
  hashSecret: (secret: string) => string;
  rights: KeyRightsResolver;
  /** Rights the key's ACCOUNT must hold on every keyed call, whatever the route demands (x-core's `access`, say). */
  entryRights?: readonly string[];
  /** How long rights that could not be read stand unreadable, without asking again. Default 5000 ms. */
  unreadableTtlMs?: number;
  /** Default `x-api-key`. */
  header?: string;
  /** The clock, for the tests. */
  now?: () => number;
}

export interface HmacDoorOptions {
  verifier: SignatureVerifier;
  /** The client ids a signed call is accepted from. A signed caller holds every right: list them on purpose. */
  allowedClientIds: readonly string[];
}

export interface RouteAuthOptions {
  /** The API-key door; absent: closed. */
  apiKeys?: ApiKeyDoorOptions;
  /** The signed-call door; absent: closed. */
  hmac?: HmacDoorOptions;
}

export interface ApiKeyCaller {
  via: "api-key";
  keyId: string;
  keyName: string;
  keyPrefix: string;
  accountId: string;
}

/** A signed caller holds every right: the signature and the list of accepted client ids are its only gates. */
export interface HmacCaller {
  via: "hmac";
  clientId: string;
  fullAccess: true;
}

/** A call the application let in through its internal door, on its own responsibility. */
export interface InternalCaller {
  via: "internal";
}

export type RouteCaller = ApiKeyCaller | HmacCaller | InternalCaller;

/** What a route demands. */
export interface RouteRule {
  /** Rights a key must hold, all of them; ignored for a signed or an internal caller. */
  rights?: readonly string[];
  /** The doors the route opens. Default: all three. `["internal"]`: heard from inside the stack only. */
  doors?: readonly Door[];
}

/** The service the adapters wrap and an application may call itself. */
export interface RouteAuth {
  /** Who is calling: the key first, then a signature, then the internal door. Throws RouteAuthError. */
  authenticate(request: RouteAuthRequest): Promise<RouteCaller>;
  /** Whether that caller may use the route. Throws RouteAuthError. */
  authorize(caller: RouteCaller, rule?: RouteRule): Promise<void>;
  /** Both, in that order: an unknown key is a 401 before the route says it is not for it. */
  check(request: RouteAuthRequest, rule?: RouteRule): Promise<RouteCaller>;
}
