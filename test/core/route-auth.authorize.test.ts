import { describe, expect, it, vi } from "vitest";
import { DEFAULT_DOORS, createRouteAuth, isRouteAuthError, sha256PepperHasher } from "../../src/index.js";
import type {
  ApiKeyCaller,
  ApiKeyRecord,
  ApiKeyStore,
  HmacCaller,
  InternalCaller,
  KeyRights,
  KeyRightsResolver,
  RouteAuthRequest,
} from "../../src/index.js";

const hashSecret = sha256PepperHasher("test-pepper");

const knownKey = {
  id: "key-1",
  name: "CI key",
  prefix: "rk_ci",
  secretHash: hashSecret("s3cret"),
  allowedIps: [],
  ownerId: "acc-1",
  revokedAt: null,
  disabledAt: null,
  expiresAt: null,
} satisfies ApiKeyRecord;

const keyCaller = {
  via: "api-key",
  keyId: "key-1",
  keyName: "CI key",
  keyPrefix: "rk_ci",
  accountId: "acc-1",
} satisfies ApiKeyCaller;

const signedCaller = { via: "hmac", clientId: "billing-worker", fullAccess: true } satisfies HmacCaller;

const internalCaller = { via: "internal" } satisfies InternalCaller;

const readableRights = { granted: ["docs:read"], account: ["access", "docs:read"] } satisfies KeyRights;

const UNREADABLE = {
  status: 503,
  code: "ACCOUNT_RIGHTS_UNAVAILABLE",
  message: "The rights of the account behind this key could not be read: call again later",
};

const START_MS = 1_700_000_000_000;

function setup(door: { entryRights?: readonly string[]; unreadableTtlMs?: number } = {}) {
  const clock = { now: START_MS };
  const rightsOf = vi.fn<KeyRightsResolver["rightsOf"]>(() => Promise.resolve(readableRights));
  const findByPrefix = vi.fn<ApiKeyStore["findByPrefix"]>((prefix) =>
    Promise.resolve(prefix === knownKey.prefix ? knownKey : null)
  );
  const routeAuth = createRouteAuth({
    apiKeys: {
      store: { findByPrefix },
      hashSecret,
      rights: { rightsOf },
      entryRights: door.entryRights,
      unreadableTtlMs: door.unreadableTtlMs,
      now: () => clock.now,
    },
    hmac: {
      verifier: { verifyHttpSignature: () => Promise.resolve({ clientId: "billing-worker" }) },
      allowedClientIds: ["billing-worker"],
    },
  });
  return { routeAuth, rightsOf, findByPrefix, clock };
}

function keyedRequest(presented: string) {
  return {
    method: "GET",
    path: "/v1/documents?page=1",
    headers: { "x-api-key": presented },
    ip: "203.0.113.7",
  } satisfies RouteAuthRequest;
}

// The refusal as a plain object, so one toEqual pins its status, code and message together.
async function refusal(pending: Promise<unknown>) {
  try {
    await pending;
  } catch (error) {
    if (isRouteAuthError(error)) return { status: error.status, code: error.code, message: error.message };
    throw error;
  }
  throw new Error("Expected a refusal, the call went through");
}

describe("authorize: doors", () => {
  it("opens the three doors when the rule names none", async () => {
    const { routeAuth } = setup();

    expect(DEFAULT_DOORS).toEqual(["api-key", "hmac", "internal"]);
    await routeAuth.authorize(keyCaller);
    await routeAuth.authorize(signedCaller, {});
    await routeAuth.authorize(internalCaller, { rights: [] });
  });

  it("answers INTERNAL_ONLY to a key or a signed call on a route heard from inside the stack only", async () => {
    const { routeAuth, rightsOf } = setup();
    const internalOnly = {
      status: 403,
      code: "INTERNAL_ONLY",
      message: "This route is heard from inside the stack only",
    };

    expect(await refusal(routeAuth.authorize(keyCaller, { doors: ["internal"] }))).toEqual(internalOnly);
    expect(await refusal(routeAuth.authorize(signedCaller, { doors: ["internal"] }))).toEqual(internalOnly);
    await routeAuth.authorize(internalCaller, { doors: ["internal"] });
    // The door is judged before any right is read.
    expect(rightsOf).not.toHaveBeenCalled();
  });

  it("answers DOOR_NOT_ALLOWED naming the caller's door when the route opens other doors", async () => {
    const { routeAuth, rightsOf } = setup();

    expect(await refusal(routeAuth.authorize(signedCaller, { doors: ["api-key"] }))).toEqual({
      status: 403,
      code: "DOOR_NOT_ALLOWED",
      message: "This route does not accept hmac",
    });
    expect(await refusal(routeAuth.authorize(keyCaller, { doors: ["hmac"] }))).toEqual({
      status: 403,
      code: "DOOR_NOT_ALLOWED",
      message: "This route does not accept api-key",
    });
    expect(await refusal(routeAuth.authorize(internalCaller, { doors: ["api-key", "hmac"] }))).toEqual({
      status: 403,
      code: "DOOR_NOT_ALLOWED",
      message: "This route does not accept internal",
    });
    // Internal among other doors is not an internal-only route.
    expect(await refusal(routeAuth.authorize(signedCaller, { doors: ["api-key", "internal"] }))).toEqual({
      status: 403,
      code: "DOOR_NOT_ALLOWED",
      message: "This route does not accept hmac",
    });
    expect(rightsOf).not.toHaveBeenCalled();
  });
});

describe("authorize: signed and internal callers", () => {
  it("lets a signed caller in whatever the rights demanded, without reading any", async () => {
    const { routeAuth, rightsOf } = setup({ entryRights: ["access"] });

    await routeAuth.authorize(signedCaller, { rights: ["docs:delete", "billing:refund"] });
    await routeAuth.authorize(signedCaller, { doors: ["api-key", "hmac"], rights: ["admin:everything"] });
    expect(rightsOf).not.toHaveBeenCalled();
  });

  it("lets an internal caller in whatever the rights demanded, without reading any", async () => {
    const { routeAuth, rightsOf } = setup({ entryRights: ["access"] });

    await routeAuth.authorize(internalCaller, { rights: ["docs:delete"] });
    await routeAuth.authorize(internalCaller, { doors: ["internal"], rights: ["admin:everything"] });
    expect(rightsOf).not.toHaveBeenCalled();
  });
});

describe("authorize: a key holds granted rights its account still holds", () => {
  it("asks the resolver with the key and its account", async () => {
    const { routeAuth, rightsOf } = setup();

    await routeAuth.authorize(keyCaller, { rights: ["docs:read"] });
    expect(rightsOf).toHaveBeenCalledTimes(1);
    expect(rightsOf).toHaveBeenCalledWith({ keyId: "key-1", accountId: "acc-1" });
  });

  it("refuses a right granted to the key that its account lost", async () => {
    const { routeAuth, rightsOf } = setup();
    rightsOf.mockResolvedValue({ granted: ["docs:read", "docs:write"], account: ["docs:read"] });

    expect(await refusal(routeAuth.authorize(keyCaller, { rights: ["docs:write"] }))).toEqual({
      status: 403,
      code: "ACCOUNT_RIGHT_MISSING",
      message: "This key does not hold docs:write: its account lacks it, or it was not granted to the key",
    });
    await routeAuth.authorize(keyCaller, { rights: ["docs:read"] });
  });

  it("refuses a right the account holds but was never granted to the key", async () => {
    const { routeAuth, rightsOf } = setup();
    rightsOf.mockResolvedValue({ granted: ["docs:read"], account: ["docs:read", "docs:write"] });

    expect(await refusal(routeAuth.authorize(keyCaller, { rights: ["docs:write"] }))).toEqual({
      status: 403,
      code: "ACCOUNT_RIGHT_MISSING",
      message: "This key does not hold docs:write: its account lacks it, or it was not granted to the key",
    });
  });

  it("lets the key in when every demanded right is both granted and held by the account", async () => {
    const { routeAuth, rightsOf } = setup();
    rightsOf.mockResolvedValue({ granted: ["docs:read", "docs:write"], account: ["docs:read", "docs:write", "billing:read"] });

    await routeAuth.authorize(keyCaller, { rights: ["docs:read", "docs:write"] });
  });

  it("checks entry rights on the account, not on what was granted to the key", async () => {
    const { routeAuth, rightsOf } = setup({ entryRights: ["access"] });
    rightsOf.mockResolvedValue({ granted: [], account: ["access"] });

    await routeAuth.authorize(keyCaller);

    rightsOf.mockResolvedValue({ granted: ["access", "docs:read"], account: ["docs:read"] });
    expect(await refusal(routeAuth.authorize(keyCaller))).toEqual({
      status: 403,
      code: "ACCOUNT_RIGHT_MISSING",
      message: "This key does not hold access: its account lacks it, or it was not granted to the key",
    });
  });

  it("names every missing right, entry rights first, in the order given", async () => {
    const { routeAuth, rightsOf } = setup({ entryRights: ["access", "portal"] });
    rightsOf.mockResolvedValue({
      granted: ["docs:read", "docs:write", "docs:delete"],
      account: ["portal", "docs:read"],
    });

    expect(await refusal(routeAuth.authorize(keyCaller, { rights: ["docs:write", "docs:read", "docs:delete"] }))).toEqual({
      status: 403,
      code: "ACCOUNT_RIGHT_MISSING",
      message: "This key does not hold access, docs:write, docs:delete: its account lacks it, or it was not granted to the key",
    });
  });
});

describe("authorize: rights read at every keyed call", () => {
  it("reads the rights even when the route demands nothing", async () => {
    const { routeAuth, rightsOf } = setup();

    await routeAuth.authorize(keyCaller);
    await routeAuth.authorize(keyCaller, {});
    expect(rightsOf).toHaveBeenCalledTimes(2);

    rightsOf.mockResolvedValueOnce(null);
    expect(await refusal(routeAuth.authorize(keyCaller))).toEqual(UNREADABLE);
    expect(rightsOf).toHaveBeenCalledTimes(3);
  });

  it("keeps nothing it read: a right the account loses bites at the very next call", async () => {
    const { routeAuth, rightsOf } = setup();
    rightsOf.mockResolvedValueOnce({ granted: ["docs:write"], account: ["docs:write"] });
    rightsOf.mockResolvedValueOnce({ granted: ["docs:write"], account: [] });

    await routeAuth.authorize(keyCaller, { rights: ["docs:write"] });
    expect(await refusal(routeAuth.authorize(keyCaller, { rights: ["docs:write"] }))).toEqual({
      status: 403,
      code: "ACCOUNT_RIGHT_MISSING",
      message: "This key does not hold docs:write: its account lacks it, or it was not granted to the key",
    });
    expect(rightsOf).toHaveBeenCalledTimes(2);
  });
});

describe("authorize: rights that could not be read", () => {
  it("remembers the failure for the default 5000 ms, then asks again", async () => {
    const { routeAuth, rightsOf, clock } = setup();
    rightsOf.mockResolvedValueOnce(null);

    expect(await refusal(routeAuth.authorize(keyCaller))).toEqual(UNREADABLE);
    expect(rightsOf).toHaveBeenCalledTimes(1);

    clock.now = START_MS + 4_999;
    expect(await refusal(routeAuth.authorize(keyCaller))).toEqual(UNREADABLE);
    expect(rightsOf).toHaveBeenCalledTimes(1);

    clock.now = START_MS + 5_001;
    await routeAuth.authorize(keyCaller, { rights: ["docs:read"] });
    expect(rightsOf).toHaveBeenCalledTimes(2);
  });

  it("follows unreadableTtlMs", async () => {
    const { routeAuth, rightsOf, clock } = setup({ unreadableTtlMs: 1_000 });
    rightsOf.mockResolvedValueOnce(null);

    expect(await refusal(routeAuth.authorize(keyCaller))).toEqual(UNREADABLE);
    clock.now = START_MS + 999;
    expect(await refusal(routeAuth.authorize(keyCaller))).toEqual(UNREADABLE);
    expect(rightsOf).toHaveBeenCalledTimes(1);

    clock.now = START_MS + 1_001;
    await routeAuth.authorize(keyCaller);
    expect(rightsOf).toHaveBeenCalledTimes(2);
  });

  it("forgets the failure once the rights are read again", async () => {
    const { routeAuth, rightsOf, clock } = setup();
    rightsOf.mockResolvedValueOnce(null);

    expect(await refusal(routeAuth.authorize(keyCaller))).toEqual(UNREADABLE);
    clock.now = START_MS + 5_001;
    await routeAuth.authorize(keyCaller);
    expect(rightsOf).toHaveBeenCalledTimes(2);

    // Back inside the first window: a failure still remembered would refuse without asking.
    clock.now = START_MS + 1_000;
    await routeAuth.authorize(keyCaller);
    expect(rightsOf).toHaveBeenCalledTimes(3);
  });

  it("reads a throwing resolver as unreadable rights and remembers it the same way", async () => {
    const { routeAuth, rightsOf, clock } = setup();
    rightsOf.mockRejectedValueOnce(new Error("rights store down"));

    expect(await refusal(routeAuth.authorize(keyCaller, { rights: ["docs:read"] }))).toEqual(UNREADABLE);
    clock.now = START_MS + 10;
    expect(await refusal(routeAuth.authorize(keyCaller, { rights: ["docs:read"] }))).toEqual(UNREADABLE);
    expect(rightsOf).toHaveBeenCalledTimes(1);
  });

  it("remembers the failure per key: another key of the same account is still asked", async () => {
    const { routeAuth, rightsOf } = setup();
    rightsOf.mockResolvedValueOnce(null);

    expect(await refusal(routeAuth.authorize(keyCaller))).toEqual(UNREADABLE);
    await routeAuth.authorize({ ...keyCaller, keyId: "key-2", keyName: "Backup key", keyPrefix: "rk_bk" });
    expect(rightsOf).toHaveBeenCalledTimes(2);
    expect(rightsOf).toHaveBeenLastCalledWith({ keyId: "key-2", accountId: "acc-1" });
  });
});

describe("check", () => {
  it("refuses an unknown key with a 401 before the route's doors are looked at", async () => {
    const { routeAuth, rightsOf, findByPrefix } = setup();
    const invalid = { status: 401, code: "API_KEY_INVALID", message: "Invalid API key" };

    expect(await refusal(routeAuth.check(keyedRequest("rk_gone.whatever"), { doors: ["internal"] }))).toEqual(invalid);
    expect(await refusal(routeAuth.check(keyedRequest("rk_gone.whatever"), { doors: ["hmac"], rights: ["docs:read"] }))).toEqual(
      invalid
    );
    expect(findByPrefix).toHaveBeenCalledWith("rk_gone");
    expect(rightsOf).not.toHaveBeenCalled();
  });

  it("holds a known key to the route once it is authenticated, and returns its caller", async () => {
    const { routeAuth } = setup();

    expect(await refusal(routeAuth.check(keyedRequest("rk_ci.s3cret"), { doors: ["internal"] }))).toEqual({
      status: 403,
      code: "INTERNAL_ONLY",
      message: "This route is heard from inside the stack only",
    });
    expect(await routeAuth.check(keyedRequest("rk_ci.s3cret"), { rights: ["docs:read"] })).toEqual(keyCaller);
  });
});
