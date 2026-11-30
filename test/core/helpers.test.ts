import { createHash, createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  API_KEY_SCHEME,
  ROUTE_AUTH_CODES,
  RouteAuthError,
  SIGNED_CALL_SCHEME,
  headerValue,
  hmacSha256PepperHasher,
  ipAllowed,
  isRouteAuthError,
  isSignedRequest,
  parseApiKey,
  routeAuthSecuritySchemes,
  secretMatches,
  sha256PepperHasher,
} from "../../src/index.js";
import type { RouteAuthCode } from "../../src/index.js";

describe("parseApiKey", () => {
  it("splits a key into its prefix and its secret", () => {
    expect(parseApiKey("test_ab12cd.c2VjcmV0")).toEqual({ prefix: "test_ab12cd", secret: "c2VjcmV0" });
  });

  it("ignores the spaces around a key", () => {
    expect(parseApiKey("  test_ab12cd.c2VjcmV0\n")).toEqual({ prefix: "test_ab12cd", secret: "c2VjcmV0" });
  });

  it("splits on the last dot, so a prefix may hold dots", () => {
    expect(parseApiKey("live.ab12cd.c2VjcmV0")).toEqual({ prefix: "live.ab12cd", secret: "c2VjcmV0" });
  });

  it.each(["test_ab12cd", ".c2VjcmV0", "test_ab12cd.", "test_ab12cd.c2VjcmV0.", ".", " . ", "", "   "])(
    "refuses %j: no dot, no prefix or no secret",
    (presented) => {
      expect(parseApiKey(presented)).toBeNull();
    }
  );
});

describe("sha256PepperHasher", () => {
  it("is the sha256 of the pepper, a colon and the secret, in hexadecimal", () => {
    const hash = sha256PepperHasher("pepper")("secret");
    expect(hash).toBe(createHash("sha256").update("pepper:secret").digest("hex"));
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("changes with the secret and with the pepper", () => {
    expect(sha256PepperHasher("pepper")("another-secret")).not.toBe(sha256PepperHasher("pepper")("secret"));
    expect(sha256PepperHasher("another-pepper")("secret")).not.toBe(sha256PepperHasher("pepper")("secret"));
  });
});

describe("hmacSha256PepperHasher", () => {
  it("is the HMAC-SHA256 of the secret keyed by the pepper, in hexadecimal", () => {
    const hash = hmacSha256PepperHasher("pepper")("secret");
    expect(hash).toBe(createHmac("sha256", "pepper").update("secret").digest("hex"));
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("changes with the secret and with the pepper, and differs from the plain sha256 hasher", () => {
    expect(hmacSha256PepperHasher("pepper")("another-secret")).not.toBe(hmacSha256PepperHasher("pepper")("secret"));
    expect(hmacSha256PepperHasher("another-pepper")("secret")).not.toBe(hmacSha256PepperHasher("pepper")("secret"));
    expect(hmacSha256PepperHasher("pepper")("secret")).not.toBe(sha256PepperHasher("pepper")("secret"));
  });
});

describe("secretMatches", () => {
  const hashSecret = sha256PepperHasher("pepper");
  const stored = hashSecret("secret");

  it("accepts the secret behind a stored hash, whatever the hasher", () => {
    expect(secretMatches("secret", stored, hashSecret)).toBe(true);
    const hmacHasher = hmacSha256PepperHasher("pepper");
    expect(secretMatches("secret", hmacHasher("secret"), hmacHasher)).toBe(true);
  });

  it("refuses another secret, the right one under another pepper, or under another hasher", () => {
    expect(secretMatches("another-secret", stored, hashSecret)).toBe(false);
    expect(secretMatches("secret", stored, sha256PepperHasher("another-pepper"))).toBe(false);
    expect(secretMatches("secret", stored, hmacSha256PepperHasher("pepper"))).toBe(false);
  });

  // timingSafeEqual throws on buffers of different lengths: the length check must answer false first.
  it.each(["", stored.slice(0, 32), `${stored}00`])(
    "refuses a stored hash of another length (%j) without throwing",
    (expected) => {
      expect(secretMatches("secret", expected, hashSecret)).toBe(false);
    }
  );
});

describe("ipAllowed", () => {
  it("lets every address in when the list is empty", () => {
    expect(ipAllowed("203.0.113.7", [])).toBe(true);
    expect(ipAllowed("2001:db8::1", [])).toBe(true);
    expect(ipAllowed("", [])).toBe(true);
  });

  it("matches an exact IPv4 address", () => {
    expect(ipAllowed("203.0.113.7", ["203.0.113.7"])).toBe(true);
    expect(ipAllowed("203.0.113.8", ["203.0.113.7"])).toBe(false);
  });

  it("refuses an unknown address once the list is not empty", () => {
    expect(ipAllowed("", ["203.0.113.7"])).toBe(false);
    expect(ipAllowed("", ["0.0.0.0/0"])).toBe(false);
  });

  it("is in when any entry matches", () => {
    expect(ipAllowed("10.0.0.42", ["203.0.113.7", "10.0.0.0/24"])).toBe(true);
    expect(ipAllowed("10.0.1.42", ["203.0.113.7", "10.0.0.0/24"])).toBe(false);
  });

  // Docker hands an IPv4 address over as ::ffff:a.b.c.d.
  it("reads ::ffff:a.b.c.d as the plain IPv4 address, on both sides", () => {
    expect(ipAllowed("::ffff:203.0.113.7", ["203.0.113.7"])).toBe(true);
    expect(ipAllowed("203.0.113.7", ["::ffff:203.0.113.7"])).toBe(true);
    expect(ipAllowed("::ffff:10.0.0.42", ["10.0.0.0/24"])).toBe(true);
    expect(ipAllowed("::ffff:10.0.1.42", ["10.0.0.0/24"])).toBe(false);
  });

  it("matches an IPv4 CIDR block, in and out", () => {
    expect(ipAllowed("192.168.1.20", ["192.168.1.0/24"])).toBe(true);
    expect(ipAllowed("192.168.2.20", ["192.168.1.0/24"])).toBe(false);
    expect(ipAllowed("10.200.3.4", ["10.0.0.0/8"])).toBe(true);
    expect(ipAllowed("11.0.0.1", ["10.0.0.0/8"])).toBe(false);
    expect(ipAllowed("203.0.113.7", ["203.0.113.7/32"])).toBe(true);
    expect(ipAllowed("203.0.113.8", ["203.0.113.7/32"])).toBe(false);
  });

  it("lets every IPv4 address into /0, but no IPv6 one", () => {
    expect(ipAllowed("203.0.113.7", ["0.0.0.0/0"])).toBe(true);
    expect(ipAllowed("10.0.0.1", ["192.168.0.0/0"])).toBe(true);
    expect(ipAllowed("2001:db8::1", ["0.0.0.0/0"])).toBe(false);
  });

  // A lenient parse would read these sizes as /0, or as a block they do not say, and widen the list.
  it.each(["10.0.0.0/", "10.0.0.0/x", "10.0.0.0/33", "10.0.0.0/-1", "10.0.0.0/8.5", "10.0.0.0/123"])(
    "refuses the malformed block %s",
    (entry) => {
      expect(ipAllowed("203.0.113.7", [entry])).toBe(false);
      expect(ipAllowed("10.0.0.1", [entry])).toBe(false);
    }
  );

  it("refuses a block whose network is not an IPv4 address", () => {
    expect(ipAllowed("10.0.0.1", ["10.0.0/8"])).toBe(false);
    expect(ipAllowed("10.0.0.1", ["10.0.0.256/8"])).toBe(false);
    expect(ipAllowed("2001:db8::1", ["2001:db8::/32"])).toBe(false);
  });

  it("compares an IPv6 address exactly, whatever its case", () => {
    expect(ipAllowed("2001:db8::1", ["2001:db8::1"])).toBe(true);
    expect(ipAllowed("2001:DB8::1", ["2001:db8::1"])).toBe(true);
    expect(ipAllowed("2001:db8::2", ["2001:db8::1"])).toBe(false);
  });
});

describe("headerValue", () => {
  it("reads a header whatever the casing of the name asked for", () => {
    const headers = { "x-api-key": "test_ab12cd.c2VjcmV0" };
    expect(headerValue(headers, "x-api-key")).toBe("test_ab12cd.c2VjcmV0");
    expect(headerValue(headers, "X-Api-Key")).toBe("test_ab12cd.c2VjcmV0");
    expect(headerValue(headers, "X-API-KEY")).toBe("test_ab12cd.c2VjcmV0");
  });

  it("takes the first value of a repeated header", () => {
    expect(headerValue({ "x-forwarded-for": ["203.0.113.7", "10.0.0.1"] }, "X-Forwarded-For")).toBe("203.0.113.7");
  });

  it("answers null for a missing header", () => {
    expect(headerValue({}, "x-api-key")).toBeNull();
    expect(headerValue({ "x-api-key": undefined }, "x-api-key")).toBeNull();
    expect(headerValue({ "x-client-id": "billing" }, "x-api-key")).toBeNull();
  });
});

describe("isSignedRequest", () => {
  it("is true when both the client id and the signature are present", () => {
    const signed = { "x-client-id": "billing", "x-timestamp": "1764518400000", "x-nonce": "n-1", "x-signature": "c2ln" };
    expect(isSignedRequest(signed)).toBe(true);
    expect(isSignedRequest({ "x-client-id": "billing", "x-signature": "c2ln" })).toBe(true);
    expect(isSignedRequest({ "x-client-id": ["billing"], "x-signature": ["c2ln"] })).toBe(true);
  });

  it("is false when either is missing or empty", () => {
    expect(isSignedRequest({})).toBe(false);
    expect(isSignedRequest({ "x-api-key": "test_ab12cd.c2VjcmV0" })).toBe(false);
    expect(isSignedRequest({ "x-client-id": "billing" })).toBe(false);
    expect(isSignedRequest({ "x-signature": "c2ln" })).toBe(false);
    expect(isSignedRequest({ "x-client-id": "", "x-signature": "c2ln" })).toBe(false);
    expect(isSignedRequest({ "x-client-id": "billing", "x-signature": "" })).toBe(false);
  });
});

describe("routeAuthSecuritySchemes", () => {
  it("names the two schemes", () => {
    expect(API_KEY_SCHEME).toBe("apiKey");
    expect(SIGNED_CALL_SCHEME).toBe("signedCall");
    expect(new Set(Object.keys(routeAuthSecuritySchemes()))).toEqual(new Set([API_KEY_SCHEME, SIGNED_CALL_SCHEME]));
  });

  it("documents the API key in the X-Api-Key header by default", () => {
    for (const { apiKey } of [routeAuthSecuritySchemes(), routeAuthSecuritySchemes({})]) {
      expect(apiKey).toMatchObject({ type: "apiKey", in: "header", name: "X-Api-Key" });
      expect(typeof apiKey.description).toBe("string");
      expect(apiKey.description).not.toBe("");
    }
  });

  it("documents the API key in the header given, and leaves the signed call alone", () => {
    const schemes = routeAuthSecuritySchemes({ apiKeyHeader: "X-Service-Key" });
    expect(schemes.apiKey).toMatchObject({ type: "apiKey", in: "header", name: "X-Service-Key" });
    expect(schemes.signedCall).toMatchObject({ type: "apiKey", in: "header", name: "x-client-id" });
  });

  it("documents a signed call under x-client-id, with its four headers", () => {
    const { signedCall } = routeAuthSecuritySchemes();
    expect(signedCall).toMatchObject({ type: "apiKey", in: "header", name: "x-client-id" });
    for (const header of ["x-client-id", "x-timestamp", "x-nonce", "x-signature"]) {
      expect(signedCall.description).toContain(header);
    }
  });
});

describe("RouteAuthError", () => {
  const statuses: [RouteAuthCode, number][] = [
    ["API_KEY_MISSING", 401],
    ["API_KEY_INVALID", 401],
    ["API_KEY_WITHOUT_ACCOUNT", 403],
    ["ACCOUNT_RIGHT_MISSING", 403],
    ["ACCOUNT_RIGHTS_UNAVAILABLE", 503],
    ["SIGNATURE_INVALID", 401],
    ["SIGNATURE_REFUSED", 403],
    ["SIGNED_CLIENT_NOT_ALLOWED", 403],
    ["SIGNATURE_UNAVAILABLE", 503],
    ["INTERNAL_ONLY", 403],
    ["DOOR_NOT_ALLOWED", 403],
  ];

  it.each(statuses)("%s answers %i", (code, status) => {
    const error = new RouteAuthError(code, "refused");
    expect(error.code).toBe(code);
    expect(error.status).toBe(status);
  });

  // A code added without its status here fails, so every refusal keeps a known answer.
  it("covers every code of the library", () => {
    expect(new Set(statuses.map(([code]) => code))).toEqual(new Set(Object.keys(ROUTE_AUTH_CODES)));
  });

  it("is an Error whose JSON body is its code and its message", () => {
    const error = new RouteAuthError("API_KEY_INVALID", "Invalid API key");
    expect(error).toBeInstanceOf(Error);
    expect(error.name).toBe("RouteAuthError");
    expect(error.message).toBe("Invalid API key");
    expect(error.toJSON()).toEqual({ code: "API_KEY_INVALID", message: "Invalid API key" });
    expect(JSON.stringify(error)).toBe(JSON.stringify({ code: "API_KEY_INVALID", message: "Invalid API key" }));
  });
});

describe("isRouteAuthError", () => {
  it("recognises its own errors", () => {
    expect(isRouteAuthError(new RouteAuthError("API_KEY_MISSING", "Missing API key or signed call"))).toBe(true);
  });

  // Two copies of the library in one process throw two classes: only the shape is shared.
  it("recognises the error of another copy of the library by its shape", () => {
    const foreign = Object.assign(new Error("Invalid API key"), { name: "RouteAuthError", code: "API_KEY_INVALID", status: 401 });
    expect(foreign).not.toBeInstanceOf(RouteAuthError);
    expect(isRouteAuthError(foreign)).toBe(true);
  });

  it("refuses anything else", () => {
    const others: unknown[] = [
      new Error("boom"),
      Object.assign(new Error("refused"), { name: "HmacAuthError", code: "INVALID_SIGNATURE", status: 401 }),
      Object.assign(new Error("refused"), { name: "RouteAuthError", code: "API_KEY_INVALID" }),
      Object.assign(new Error("refused"), { name: "RouteAuthError", code: 401, status: 401 }),
      Object.assign(new Error("refused"), { name: "RouteAuthError", code: "API_KEY_INVALID", status: "401" }),
      { name: "RouteAuthError", code: "API_KEY_INVALID", status: 401, message: "refused" },
      "RouteAuthError",
      null,
      undefined,
    ];
    for (const other of others) {
      expect(isRouteAuthError(other)).toBe(false);
    }
  });
});
