// The API-key door of authenticate(): every way a key can be wrong answers the one same refusal, so whoever probes keys
// learns nothing about which check failed. A presented key is judged before a signature and before the internal door.
import { describe, expect, it, vi } from "vitest";
import { createRouteAuth, isRouteAuthError, RouteAuthError, sha256PepperHasher } from "../../src/index.js";
import type {
  ApiKeyDoorOptions,
  ApiKeyRecord,
  ApiKeyStore,
  HeaderBag,
  RouteAuth,
  RouteAuthRequest,
  SignatureVerifier,
} from "../../src/index.js";

const PEPPER = "route-auth-test-pepper";
const PREFIX = "nk_live_a1b2c3d4";
const SECRET = "q8Vt2mLxR4sN";
const KEY = `${PREFIX}.${SECRET}`;
const NOW = Date.UTC(2026, 10, 30, 12, 0, 0);
const CLIENT_IP = "203.0.113.10";
const SIGNER = "billing-worker";

const hashSecret = sha256PepperHasher(PEPPER);

const INVALID = { status: 401, code: "API_KEY_INVALID", message: "Invalid API key" };
const MISSING = { status: 401, code: "API_KEY_MISSING", message: "Missing API key or signed call" };
const WITHOUT_ACCOUNT = { status: 403, code: "API_KEY_WITHOUT_ACCOUNT", message: "API key without account" };

const SIGNED_HEADERS = {
  "x-client-id": SIGNER,
  "x-timestamp": String(NOW),
  "x-nonce": "5f0c9a1e-nonce",
  "x-signature": "3b9f2c7d0e41a8",
};

const CALLER = { via: "api-key", keyId: "key-1", keyName: "Invoices export", keyPrefix: PREFIX, accountId: "account-1" };

function keyRecord(overrides: Partial<ApiKeyRecord> = {}) {
  const record: ApiKeyRecord = {
    id: "key-1",
    name: "Invoices export",
    prefix: PREFIX,
    secretHash: hashSecret(SECRET),
    allowedIps: [],
    ownerId: "account-1",
    revokedAt: null,
    disabledAt: null,
    expiresAt: null,
    ...overrides,
  };
  return record;
}

function storeOf(...records: ApiKeyRecord[]) {
  return {
    findByPrefix: vi.fn((prefix: string) => Promise.resolve(records.find((record) => record.prefix === prefix) ?? null)),
  } satisfies ApiKeyStore;
}

// authenticate() never reads rights: the resolver is here only because the door requires one.
function apiKeyDoor(store: ApiKeyStore, extra: Partial<ApiKeyDoorOptions> = {}) {
  const door: ApiKeyDoorOptions = {
    store,
    hashSecret,
    rights: { rightsOf: () => Promise.resolve({ granted: [], account: [] }) },
    now: () => NOW,
    ...extra,
  };
  return door;
}

function keyedAuth(overrides: Partial<ApiKeyRecord> = {}, extra: Partial<ApiKeyDoorOptions> = {}) {
  return createRouteAuth({ apiKeys: apiKeyDoor(storeOf(keyRecord(overrides)), extra) });
}

function verifierOf(clientId: string) {
  return { verifyHttpSignature: vi.fn(() => Promise.resolve({ clientId })) } satisfies SignatureVerifier;
}

function requestOf(headers: HeaderBag, extra: Partial<RouteAuthRequest> = {}) {
  const request: RouteAuthRequest = { method: "GET", path: "/v1/invoices?page=2", headers, ip: CLIENT_IP, ...extra };
  return request;
}

function keyRequest(extra: Partial<RouteAuthRequest> = {}) {
  return requestOf({ "x-api-key": KEY }, extra);
}

async function refusalOf(pending: Promise<unknown>) {
  try {
    await pending;
  } catch (error) {
    if (isRouteAuthError(error)) return { status: error.status, ...error.toJSON() };
    throw error;
  }
  throw new Error("The call went through where a refusal was expected");
}

const sameRefusal: Array<[string, () => { auth: RouteAuth; request: RouteAuthRequest }]> = [
  ["a key without a dot", () => ({ auth: keyedAuth(), request: requestOf({ "x-api-key": PREFIX }) })],
  ["a key with an empty prefix", () => ({ auth: keyedAuth(), request: requestOf({ "x-api-key": `.${SECRET}` }) })],
  ["a key with an empty secret", () => ({ auth: keyedAuth(), request: requestOf({ "x-api-key": `${PREFIX}.` }) })],
  ["an unknown prefix", () => ({ auth: keyedAuth(), request: requestOf({ "x-api-key": `nk_live_ffffffff.${SECRET}` }) })],
  ["a wrong secret", () => ({ auth: keyedAuth(), request: requestOf({ "x-api-key": `${PREFIX}.not-the-secret` }) })],
  [
    "a secret hashed under another pepper",
    () => ({ auth: keyedAuth({ secretHash: sha256PepperHasher("another-pepper")(SECRET) }), request: keyRequest() }),
  ],
  ["a revoked key (Date)", () => ({ auth: keyedAuth({ revokedAt: new Date(NOW - 60_000) }), request: keyRequest() })],
  ["a revoked key (epoch ms)", () => ({ auth: keyedAuth({ revokedAt: NOW - 1 }), request: keyRequest() })],
  ["a disabled key (Date)", () => ({ auth: keyedAuth({ disabledAt: new Date(NOW - 60_000) }), request: keyRequest() })],
  ["a disabled key (epoch ms)", () => ({ auth: keyedAuth({ disabledAt: NOW - 1 }), request: keyRequest() })],
  [
    "a key expired by the injected clock (Date)",
    () => ({ auth: keyedAuth({ expiresAt: new Date(NOW - 1) }), request: keyRequest() }),
  ],
  ["a key expiring at this very millisecond", () => ({ auth: keyedAuth({ expiresAt: NOW }), request: keyRequest() })],
  ["an expired key (epoch ms)", () => ({ auth: keyedAuth({ expiresAt: NOW - 60_000 }), request: keyRequest() })],
  [
    "a key used from outside its allow-list",
    () => ({ auth: keyedAuth({ allowedIps: ["198.51.100.0/24", "192.0.2.7"] }), request: keyRequest() }),
  ],
  [
    "a key with an allow-list on a request without any address",
    () => ({
      auth: keyedAuth({ allowedIps: ["198.51.100.0/24"] }),
      request: keyRequest({ ip: undefined, remoteAddress: undefined }),
    }),
  ],
  // A size read as 0 would let every address in.
  [
    "a key whose allow-list holds a malformed CIDR size",
    () => ({ auth: keyedAuth({ allowedIps: ["203.0.113.0/"] }), request: keyRequest() }),
  ],
  // The account state is not told before the secret matches.
  [
    "an ownerless key with a wrong secret",
    () => ({ auth: keyedAuth({ ownerId: null }), request: requestOf({ "x-api-key": `${PREFIX}.not-the-secret` }) }),
  ],
  ["a key on a closed door", () => ({ auth: createRouteAuth({}), request: keyRequest() })],
];

describe("route auth - the API-key door", () => {
  it.each(sameRefusal)("refuses %s with the same API_KEY_INVALID", async (_label, setup) => {
    const { auth, request } = setup();

    expect(await refusalOf(auth.authenticate(request))).toEqual(INVALID);
  });

  it("throws a RouteAuthError carrying its status", async () => {
    const auth = keyedAuth({ revokedAt: NOW - 1 });

    await expect(auth.authenticate(keyRequest())).rejects.toBeInstanceOf(RouteAuthError);
    await expect(auth.authenticate(keyRequest())).rejects.toMatchObject({ status: 401, code: "API_KEY_INVALID" });
  });

  it("never asks the store about a malformed key", async () => {
    const store = storeOf(keyRecord());
    const auth = createRouteAuth({ apiKeys: apiKeyDoor(store) });

    for (const presented of [PREFIX, `.${SECRET}`, `${PREFIX}.`, "."]) {
      expect(await refusalOf(auth.authenticate(requestOf({ "x-api-key": presented })))).toEqual(INVALID);
    }
    expect(store.findByPrefix).not.toHaveBeenCalled();
  });

  it("lets a valid key in and names the caller by its key and its account", async () => {
    const store = storeOf(keyRecord());
    const auth = createRouteAuth({ apiKeys: apiKeyDoor(store) });

    await expect(auth.authenticate(keyRequest())).resolves.toEqual(CALLER);
    expect(store.findByPrefix).toHaveBeenCalledTimes(1);
    expect(store.findByPrefix).toHaveBeenCalledWith(PREFIX);
  });

  it("trims the presented key and reads the first value of a repeated header", async () => {
    const auth = keyedAuth();

    await expect(auth.authenticate(requestOf({ "x-api-key": `  ${KEY}  ` }))).resolves.toEqual(CALLER);
    await expect(auth.authenticate(requestOf({ "x-api-key": [KEY, `${PREFIX}.not-the-secret`] }))).resolves.toEqual(CALLER);
  });

  it("splits the key on its last dot, so a prefix may hold dots", async () => {
    const store = storeOf(keyRecord({ prefix: "nk.live.a1b2" }));
    const auth = createRouteAuth({ apiKeys: apiKeyDoor(store) });

    await expect(auth.authenticate(requestOf({ "x-api-key": `nk.live.a1b2.${SECRET}` }))).resolves.toMatchObject({
      via: "api-key",
      keyPrefix: "nk.live.a1b2",
    });
    expect(store.findByPrefix).toHaveBeenCalledWith("nk.live.a1b2");
  });

  it("treats a blank key header as no key at all", async () => {
    const auth = keyedAuth();

    expect(await refusalOf(auth.authenticate(requestOf({ "x-api-key": "   " })))).toEqual(MISSING);
    expect(await refusalOf(auth.authenticate(requestOf({})))).toEqual(MISSING);
  });

  it("judges expiry by the injected clock, Date or epoch ms alike", async () => {
    for (const expiresAt of [new Date(NOW + 1_000), NOW + 1_000]) {
      const clock = { now: NOW };
      const auth = keyedAuth({ expiresAt }, { now: () => clock.now });

      await expect(auth.authenticate(keyRequest())).resolves.toEqual(CALLER);
      clock.now = NOW + 999;
      await expect(auth.authenticate(keyRequest())).resolves.toEqual(CALLER);
      clock.now = NOW + 1_000;
      expect(await refusalOf(auth.authenticate(keyRequest()))).toEqual(INVALID);
    }
  });

  it("falls back on Date.now() when no clock is given", async () => {
    const live = keyedAuth({ expiresAt: Date.now() + 3_600_000 }, { now: undefined });
    const lapsed = keyedAuth({ expiresAt: new Date(Date.now() - 1_000) }, { now: undefined });

    await expect(live.authenticate(keyRequest())).resolves.toEqual(CALLER);
    expect(await refusalOf(lapsed.authenticate(keyRequest()))).toEqual(INVALID);
  });

  it("lets a key in from its allow-list: CIDR, Docker's ::ffff: form, IPv6 exact, the socket address as fallback", async () => {
    const auth = keyedAuth({ allowedIps: ["198.51.100.0/24", "2001:db8::7"] });

    await expect(auth.authenticate(keyRequest({ ip: "198.51.100.42" }))).resolves.toEqual(CALLER);
    await expect(auth.authenticate(keyRequest({ ip: "::ffff:198.51.100.42" }))).resolves.toEqual(CALLER);
    await expect(auth.authenticate(keyRequest({ ip: "2001:db8::7" }))).resolves.toEqual(CALLER);
    await expect(auth.authenticate(keyRequest({ ip: undefined, remoteAddress: "198.51.100.9" }))).resolves.toEqual(CALLER);
  });

  it("reads the address the application resolved before the socket's", async () => {
    const auth = keyedAuth({ allowedIps: ["198.51.100.0/24"] });

    expect(await refusalOf(auth.authenticate(keyRequest({ ip: CLIENT_IP, remoteAddress: "198.51.100.9" })))).toEqual(INVALID);
  });

  it("refuses a key whose account is gone", async () => {
    const auth = keyedAuth({ ownerId: null });

    expect(await refusalOf(auth.authenticate(keyRequest()))).toEqual(WITHOUT_ACCOUNT);
    await expect(auth.authenticate(keyRequest())).rejects.toBeInstanceOf(RouteAuthError);
  });

  it("reads the key from the header the application names, and only from it", async () => {
    const store = storeOf(keyRecord());
    const auth = createRouteAuth({ apiKeys: apiKeyDoor(store, { header: "X-Partner-Key" }) });

    await expect(auth.authenticate(requestOf({ "x-partner-key": KEY }))).resolves.toEqual(CALLER);
    expect(await refusalOf(auth.authenticate(requestOf({ "x-partner-key": `${PREFIX}.not-the-secret` })))).toEqual(INVALID);
    expect(await refusalOf(auth.authenticate(requestOf({ "x-api-key": KEY })))).toEqual(MISSING);
    expect(store.findByPrefix).toHaveBeenCalledTimes(2);
  });

  it("judges a presented key before a signature on the same request", async () => {
    const store = storeOf(keyRecord());
    const verifier = verifierOf(SIGNER);
    const auth = createRouteAuth({ apiKeys: apiKeyDoor(store), hmac: { verifier, allowedClientIds: [SIGNER] } });

    await expect(auth.authenticate(requestOf({ "x-api-key": KEY, ...SIGNED_HEADERS }))).resolves.toEqual(CALLER);
    // A bad key is not rescued by the signature beside it.
    expect(await refusalOf(auth.authenticate(requestOf({ "x-api-key": `${PREFIX}.not-the-secret`, ...SIGNED_HEADERS })))).toEqual(
      INVALID
    );
    expect(verifier.verifyHttpSignature).not.toHaveBeenCalled();

    // The same signature alone is accepted: only the key stood in its way above.
    await expect(auth.authenticate(requestOf(SIGNED_HEADERS))).resolves.toEqual({
      via: "hmac",
      clientId: SIGNER,
      fullAccess: true,
    });
    expect(verifier.verifyHttpSignature).toHaveBeenCalledTimes(1);
  });

  it("refuses a key on a closed door even beside a signature the hmac door would accept", async () => {
    const verifier = verifierOf(SIGNER);
    const auth = createRouteAuth({ hmac: { verifier, allowedClientIds: [SIGNER] } });

    expect(await refusalOf(auth.authenticate(requestOf({ "x-api-key": KEY, ...SIGNED_HEADERS })))).toEqual(INVALID);
    expect(verifier.verifyHttpSignature).not.toHaveBeenCalled();
  });

  it("judges a presented key even on the internal door", async () => {
    const auth = keyedAuth();

    await expect(auth.authenticate(keyRequest({ internal: true }))).resolves.toEqual(CALLER);
    expect(
      await refusalOf(auth.authenticate(requestOf({ "x-api-key": `${PREFIX}.not-the-secret` }, { internal: true })))
    ).toEqual(INVALID);
  });

  // A store that does not answer is not an invalid key: the application decides what that failure becomes.
  it("lets a store error through unchanged", async () => {
    const failure = new Error("connection refused");
    const store = { findByPrefix: vi.fn(() => Promise.reject(failure)) } satisfies ApiKeyStore;
    const auth = createRouteAuth({ apiKeys: apiKeyDoor(store) });

    await expect(auth.authenticate(keyRequest())).rejects.toBe(failure);
    expect(store.findByPrefix).toHaveBeenCalledWith(PREFIX);
  });
});
