import express from "express";
import { describe, expect, it, vi } from "vitest";
import { captureRawBody, expressRequestOf, routeAuthMiddleware } from "../../src/express/index.js";
import type { ExpressLikeRequest } from "../../src/express/index.js";
import { createRouteAuth } from "../../src/index.js";
import type { ApiKeyRecord, HeaderBag, KeyRights, RouteAuthCode, RouteRule, SignatureVerifier } from "../../src/index.js";

// A stand-in hash: the middleware is under test here, not the hashing of secrets.
const hashSecret = (secret: string) => `hashed:${secret}`;

const KEY = "nk_live_ab12.s3cret";

const record = {
  id: "key-1",
  name: "Reporting",
  prefix: "nk_live_ab12",
  secretHash: hashSecret("s3cret"),
  allowedIps: [],
  ownerId: "account-1",
} satisfies ApiKeyRecord;

const rights = { granted: ["ged.read"], account: ["ged.read", "ged.write"] } satisfies KeyRights;

const SIGNED_HEADERS = { "x-client-id": "x-ged", "x-timestamp": "1764500000000", "x-nonce": "nonce-1", "x-signature": "ab12" };

function setup(options: { findByPrefix?: (prefix: string) => Promise<ApiKeyRecord | null> } = {}) {
  const verifyHttpSignature = vi.fn((_input: Parameters<SignatureVerifier["verifyHttpSignature"]>[0]) =>
    Promise.resolve({ clientId: "x-ged" })
  );
  const findByPrefix = options.findByPrefix ?? ((prefix: string) => Promise.resolve(prefix === record.prefix ? record : null));
  const routeAuth = createRouteAuth({
    apiKeys: {
      store: { findByPrefix },
      hashSecret,
      rights: { rightsOf: () => Promise.resolve(rights) },
    },
    hmac: { verifier: { verifyHttpSignature }, allowedClientIds: ["x-ged"] },
  });
  return { routeAuth, verifyHttpSignature };
}

function fakeRequest(overrides: Partial<ExpressLikeRequest> = {}) {
  const request: ExpressLikeRequest = {
    method: "GET",
    url: "/documents?page=2",
    originalUrl: "/api/ged/documents?page=2",
    headers: {},
    ip: "203.0.113.7",
    ips: [],
    socket: { remoteAddress: "10.0.0.2" },
    ...overrides,
  };
  return request;
}

function fakeResponse() {
  const json = vi.fn((body: unknown) => body);
  const status = vi.fn((_code: number) => ({ json }));
  return { status, json };
}

const fakeNext = () => vi.fn((_error?: unknown) => undefined);

interface Refusal {
  title: string;
  headers: HeaderBag;
  rule?: RouteRule;
  status: number;
  code: RouteAuthCode;
  message: string;
}

describe("routeAuthMiddleware", () => {
  it("lets a valid key through: the caller lands on req.routeCaller and next is called once, with no error", async () => {
    const { routeAuth } = setup();
    const req = fakeRequest({ headers: { "x-api-key": KEY } });
    const res = fakeResponse();
    const next = fakeNext();

    await routeAuthMiddleware(routeAuth, { rights: ["ged.read"] })(req, res, next);

    expect(req.routeCaller).toEqual({
      via: "api-key",
      keyId: "key-1",
      keyName: "Reporting",
      keyPrefix: "nk_live_ab12",
      accountId: "account-1",
    });
    expect(next).toHaveBeenCalledTimes(1);
    expect(next).toHaveBeenCalledWith();
    expect(res.status).not.toHaveBeenCalled();
  });

  const refusals: Refusal[] = [
    {
      title: "a call with neither key nor signature",
      headers: {},
      status: 401,
      code: "API_KEY_MISSING",
      message: "Missing API key or signed call",
    },
    {
      title: "a wrong secret",
      headers: { "x-api-key": "nk_live_ab12.wrong" },
      status: 401,
      code: "API_KEY_INVALID",
      message: "Invalid API key",
    },
    {
      title: "a right the key was not granted",
      headers: { "x-api-key": KEY },
      rule: { rights: ["ged.write"] },
      status: 403,
      code: "ACCOUNT_RIGHT_MISSING",
      message: "This key does not hold ged.write: its account lacks it, or it was not granted to the key",
    },
  ];

  it.each(refusals)("answers $title with its status and { code, message }, without next", async (refusal) => {
    const { routeAuth } = setup();
    const req = fakeRequest({ headers: refusal.headers });
    const res = fakeResponse();
    const next = fakeNext();

    await routeAuthMiddleware(routeAuth, refusal.rule)(req, res, next);

    expect(res.status).toHaveBeenCalledTimes(1);
    expect(res.status).toHaveBeenCalledWith(refusal.status);
    expect(res.json).toHaveBeenCalledTimes(1);
    expect(res.json).toHaveBeenCalledWith({ code: refusal.code, message: refusal.message });
    expect(next).not.toHaveBeenCalled();
    expect(req.routeCaller).toBeUndefined();
  });

  it("hands any other error to next(error) and answers nothing itself", async () => {
    const failure = new Error("database unreachable");
    const { routeAuth } = setup({ findByPrefix: () => Promise.reject(failure) });
    const req = fakeRequest({ headers: { "x-api-key": KEY } });
    const res = fakeResponse();
    const next = fakeNext();

    await routeAuthMiddleware(routeAuth)(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
    expect(next.mock.calls[0]?.[0]).toBe(failure);
    expect(res.status).not.toHaveBeenCalled();
    expect(req.routeCaller).toBeUndefined();
  });

  it("calls next once even when the handlers after it throw: their error is not answered as a refusal", async () => {
    const { routeAuth } = setup();
    const req = fakeRequest({ headers: { "x-api-key": KEY } });
    const res = fakeResponse();
    const next = vi.fn((_error?: unknown) => {
      throw new Error("handler failed");
    });

    await expect(routeAuthMiddleware(routeAuth)(req, res, next)).rejects.toThrow("handler failed");

    expect(next).toHaveBeenCalledTimes(1);
    expect(next).toHaveBeenCalledWith();
    expect(res.status).not.toHaveBeenCalled();
  });

  it("asks isInternal whether the request came through the internal door", async () => {
    const { routeAuth } = setup();
    const isInternal = vi.fn((request: ExpressLikeRequest) => request.socket?.remoteAddress === "10.0.0.2");
    const middleware = routeAuthMiddleware(routeAuth, { doors: ["internal"] }, { isInternal });

    const inside = fakeRequest();
    const insideNext = fakeNext();
    await middleware(inside, fakeResponse(), insideNext);
    expect(isInternal).toHaveBeenCalledWith(inside);
    expect(inside.routeCaller).toEqual({ via: "internal" });
    expect(insideNext).toHaveBeenCalledTimes(1);
    expect(insideNext).toHaveBeenCalledWith();

    // A valid key from outside the stack still finds an internal-only route closed.
    const outside = fakeRequest({ headers: { "x-api-key": KEY }, socket: { remoteAddress: "198.51.100.9" } });
    const res = fakeResponse();
    const outsideNext = fakeNext();
    await middleware(outside, res, outsideNext);
    expect(res.status).toHaveBeenCalledWith(403);
    expect(res.json).toHaveBeenCalledWith({ code: "INTERNAL_ONLY", message: "This route is heard from inside the stack only" });
    expect(outsideNext).not.toHaveBeenCalled();
  });

  it("without isInternal, a call with no credentials is never taken for an internal one", async () => {
    const { routeAuth } = setup();
    const res = fakeResponse();
    const next = fakeNext();

    await routeAuthMiddleware(routeAuth, { doors: ["internal"] })(fakeRequest(), res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ code: "API_KEY_MISSING", message: "Missing API key or signed call" });
    expect(next).not.toHaveBeenCalled();
  });

  it("hands a signed call to the verifier with the full path and the body bytes captureRawBody kept", async () => {
    const { routeAuth, verifyHttpSignature } = setup();
    const body = '{"title":"Bail"}';
    const req = fakeRequest({ method: "POST", headers: SIGNED_HEADERS });
    const res = fakeResponse();
    const next = fakeNext();
    captureRawBody(req, res, Buffer.from(body));

    await routeAuthMiddleware(routeAuth)(req, res, next);

    expect(verifyHttpSignature).toHaveBeenCalledTimes(1);
    expect(verifyHttpSignature).toHaveBeenCalledWith(
      expect.objectContaining({ method: "POST", path: "/api/ged/documents?page=2", rawBody: Buffer.from(body) })
    );
    expect(req.routeCaller).toEqual({ via: "hmac", clientId: "x-ged", fullAccess: true });
    expect(next).toHaveBeenCalledTimes(1);
    expect(next).toHaveBeenCalledWith();
  });
});

describe("expressRequestOf", () => {
  it("reads the request as the core does: the full path, the raw body, the addresses and the internal door", () => {
    const rawBody = Buffer.from('{"title":"Bail"}');
    const req = fakeRequest({ method: "POST", headers: SIGNED_HEADERS, rawBody, ips: ["203.0.113.7", "10.0.0.1"] });

    expect(expressRequestOf(req, () => true)).toEqual({
      method: "POST",
      path: "/api/ged/documents?page=2",
      headers: SIGNED_HEADERS,
      rawBody,
      ip: "203.0.113.7",
      ips: ["203.0.113.7", "10.0.0.1"],
      remoteAddress: "10.0.0.2",
      internal: true,
    });
  });

  it("falls back on url without originalUrl, and is not internal unless told so", () => {
    const routeRequest = expressRequestOf(fakeRequest({ originalUrl: undefined }));

    expect(routeRequest.path).toBe("/documents?page=2");
    expect(routeRequest.internal).toBe(false);
  });
});

describe("captureRawBody", () => {
  it("keeps a copy of the body bytes on req.rawBody", () => {
    const req = fakeRequest();
    const buf = Buffer.from('{"title":"Bail"}');

    captureRawBody(req, fakeResponse(), buf);
    // A copy: what is written to the parser's buffer afterwards does not reach it.
    buf.fill(0);

    expect(Buffer.isBuffer(req.rawBody)).toBe(true);
    expect(req.rawBody).toEqual(Buffer.from('{"title":"Bail"}'));
  });

  it("fits express.json({ verify }) as it is", () => {
    expect(typeof express.json({ verify: captureRawBody })).toBe("function");
  });
});
