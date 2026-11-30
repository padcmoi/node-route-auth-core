import { parseApiKey, secretMatches } from "./api-key.js";
import { RouteAuthError } from "./errors.js";
import { headerValue, isSignedRequest } from "./headers.js";
import { ipAllowed } from "./ip.js";
import { createRightsReader } from "./rights.js";
import { verifySignedCall } from "./signature.js";
import type {
  ApiKeyCaller,
  ApiKeyDoorOptions,
  Door,
  InternalCaller,
  RouteAuth,
  RouteAuthOptions,
  RouteAuthRequest,
  RouteCaller,
  RouteRule,
} from "./types.js";

/** The doors a route opens when its rule names none: all three. */
export const DEFAULT_DOORS: readonly Door[] = ["api-key", "hmac", "internal"];

const DEFAULT_API_KEY_HEADER = "x-api-key";

const epochMs = (value: Date | number) => (typeof value === "number" ? value : value.getTime());

// One answer for every way a key is wrong: a caller learns nothing about which keys exist or why one failed.
const invalidKey = () => new RouteAuthError("API_KEY_INVALID", "Invalid API key");

async function keyCallerOf(apiKeys: ApiKeyDoorOptions | undefined, presented: string, request: RouteAuthRequest) {
  if (!apiKeys) throw invalidKey();

  const parsed = parseApiKey(presented);
  if (!parsed) throw invalidKey();

  const record = await apiKeys.store.findByPrefix(parsed.prefix);
  if (!record || !secretMatches(parsed.secret, record.secretHash, apiKeys.hashSecret)) throw invalidKey();

  if ((record.revokedAt ?? null) !== null || (record.disabledAt ?? null) !== null) throw invalidKey();

  const expiresAt = record.expiresAt ?? null;
  if (expiresAt !== null && epochMs(expiresAt) <= (apiKeys.now?.() ?? Date.now())) throw invalidKey();

  if (!ipAllowed(request.ip ?? request.remoteAddress ?? "", record.allowedIps)) throw invalidKey();

  if (record.ownerId === null) throw new RouteAuthError("API_KEY_WITHOUT_ACCOUNT", "API key without account");

  const caller: ApiKeyCaller = {
    via: "api-key",
    keyId: record.id,
    keyName: record.name,
    keyPrefix: record.prefix,
    accountId: record.ownerId,
  };
  return caller;
}

export function createRouteAuth(options: RouteAuthOptions) {
  const { apiKeys, hmac } = options;
  const reader = apiKeys ? createRightsReader(apiKeys) : null;

  // The key first, then a signature, then the internal door: a call that presents a key is judged on it alone.
  async function authenticate(request: RouteAuthRequest) {
    const presented = (headerValue(request.headers, apiKeys?.header ?? DEFAULT_API_KEY_HEADER) ?? "").trim();
    if (presented !== "") return await keyCallerOf(apiKeys, presented, request);

    if (isSignedRequest(request.headers)) return await verifySignedCall(hmac, request);

    if (request.internal === true) {
      const caller: InternalCaller = { via: "internal" };
      return caller;
    }

    throw new RouteAuthError("API_KEY_MISSING", "Missing API key or signed call");
  }

  async function authorize(caller: RouteCaller, rule: RouteRule = {}) {
    const doors = rule.doors ?? DEFAULT_DOORS;
    if (!doors.includes(caller.via)) {
      if (doors.length > 0 && doors.every((door) => door === "internal")) {
        throw new RouteAuthError("INTERNAL_ONLY", "This route is heard from inside the stack only");
      }
      throw new RouteAuthError("DOOR_NOT_ALLOWED", `This route does not accept ${caller.via}`);
    }

    // A signed or an internal caller holds every right.
    if (caller.via !== "api-key") return;

    // A keyed caller while the key door is closed has no key this instance can vouch for.
    if (!reader) throw invalidKey();

    // Read at every keyed call, a route that demands nothing included: an account that lost its entry right opens
    // nothing at all.
    const rights = await reader.read({ keyId: caller.keyId, accountId: caller.accountId });
    if (rights === null) {
      throw new RouteAuthError(
        "ACCOUNT_RIGHTS_UNAVAILABLE",
        "The rights of the account behind this key could not be read: call again later"
      );
    }

    // A key never holds more than its account: what was ticked for it, and still held by the account now.
    const account = new Set(rights.account);
    const effective = new Set(rights.granted.filter((right) => account.has(right)));
    const missing = [
      ...(apiKeys?.entryRights ?? []).filter((right) => !account.has(right)),
      ...(rule.rights ?? []).filter((right) => !effective.has(right)),
    ];
    if (missing.length > 0) {
      throw new RouteAuthError(
        "ACCOUNT_RIGHT_MISSING",
        `This key does not hold ${missing.join(", ")}: its account lacks it, or it was not granted to the key`
      );
    }
  }

  // Authenticated first: an unknown key is a 401 before the route says it is not for it.
  async function check(request: RouteAuthRequest, rule?: RouteRule) {
    const caller = await authenticate(request);
    await authorize(caller, rule);
    return caller;
  }

  const routeAuth: RouteAuth = { authenticate, authorize, check };
  return routeAuth;
}
