import { describe, expect, it } from "vitest";
import { createRouteAuth, RouteAuthError } from "../../src/index.js";
import type { HeaderBag, RouteAuthRequest, SignatureVerifier } from "../../src/index.js";

// The signed door of authenticate(): what the verifier is handed, how its refusals read, which client ids pass,
// and where it stands against the internal door. The signature itself is checked by @naskot/node-hmac-auth-core,
// tested there: a fake verifier stands in for it.

type VerifyInput = Parameters<SignatureVerifier["verifyHttpSignature"]>[0];

/** Shaped like HmacAuthError but another class: the core must read it by its code and status, never instanceof. */
class FakeHmacAuthError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number
  ) {
    super(message);
    this.name = "HmacAuthError";
  }
}

/** Answers every call with the same outcome and keeps what it was handed. */
class FakeVerifier implements SignatureVerifier {
  readonly calls: VerifyInput[] = [];

  constructor(private readonly outcome: { clientId: string } | Error) {}

  verifyHttpSignature(input: VerifyInput) {
    this.calls.push(input);
    return this.outcome instanceof Error ? Promise.reject(this.outcome) : Promise.resolve(this.outcome);
  }
}

const SIGNED_HEADERS = {
  "x-client-id": "x-core",
  "x-timestamp": "1764518400000",
  "x-nonce": "0f1e2d3c4b5a6978",
  "x-signature": "9b2c6f1e7a3d5c4b8e0f1a2b3c4d5e6f",
} satisfies HeaderBag;

const MISSING = { code: "API_KEY_MISSING", status: 401, message: "Missing API key or signed call" };
const UNAVAILABLE = { code: "SIGNATURE_UNAVAILABLE", status: 503, message: "The signature could not be checked" };
const CLOSED = { code: "SIGNATURE_INVALID", status: 401, message: "Signed calls are not accepted here" };

function signedRequest(extra: Partial<RouteAuthRequest> = {}) {
  const request: RouteAuthRequest = { method: "POST", path: "/v1/documents?draft=1", headers: { ...SIGNED_HEADERS }, ...extra };
  return request;
}

function signedDoor(verifier: SignatureVerifier, allowedClientIds: readonly string[] = ["x-core"]) {
  return createRouteAuth({ hmac: { verifier, allowedClientIds } });
}

/** The refusal a call ends in, as a framework answers it; a call that goes through fails the test. */
function refusalOf(call: Promise<unknown>) {
  return call.then(
    () => {
      throw new Error("The call went through where a refusal was expected");
    },
    (error: unknown) => {
      if (!(error instanceof RouteAuthError)) throw error;
      return { code: error.code, status: error.status, message: error.message };
    }
  );
}

describe("route auth - the signed door", () => {
  it("lets in a valid signature from an accepted client id, with every right", async () => {
    const verifier = new FakeVerifier({ clientId: "x-core" });

    const caller = await signedDoor(verifier).authenticate(signedRequest());

    expect(caller).toEqual({ via: "hmac", clientId: "x-core", fullAccess: true });
    expect(verifier.calls).toHaveLength(1);
  });

  it("hands the verifier the method, the path with its query, the headers and where the call came from", async () => {
    const verifier = new FakeVerifier({ clientId: "x-core" });
    const headers = { ...SIGNED_HEADERS, "x-forwarded-for": "203.0.113.7, 10.0.0.2" };

    await signedDoor(verifier).authenticate(
      signedRequest({ headers, ip: "203.0.113.7", ips: ["203.0.113.7", "10.0.0.2"], remoteAddress: "10.0.0.2" })
    );

    expect(verifier.calls).toHaveLength(1);
    expect(verifier.calls[0]).toMatchObject({ method: "POST", path: "/v1/documents?draft=1", headers });
    expect(verifier.calls[0].metadata).toEqual({
      ip: "203.0.113.7",
      ips: ["203.0.113.7", "10.0.0.2"],
      remoteAddress: "10.0.0.2",
      forwardedFor: "203.0.113.7, 10.0.0.2",
    });
  });

  it("hands the verifier an empty body when the request has none", async () => {
    const verifier = new FakeVerifier({ clientId: "x-core" });
    const auth = signedDoor(verifier);

    await auth.authenticate(signedRequest());
    await auth.authenticate(signedRequest({ rawBody: null }));

    expect(verifier.calls.map((call) => call.rawBody)).toEqual(["", ""]);
  });

  it("hands the verifier the body exactly as received, bytes or text", async () => {
    const verifier = new FakeVerifier({ clientId: "x-core" });
    const auth = signedDoor(verifier);
    const bytes = Buffer.from('{"name":"lease","rooms":3}');
    const text = '{"name":"lease","rooms":3}';

    await auth.authenticate(signedRequest({ rawBody: bytes }));
    await auth.authenticate(signedRequest({ rawBody: text }));

    // The very bytes signed by the caller: a re-serialised body would not verify.
    expect(verifier.calls[0].rawBody).toBe(bytes);
    expect(verifier.calls[1].rawBody).toBe(text);
  });

  it("refuses a signed call when the signed door is closed", async () => {
    expect(await refusalOf(createRouteAuth({}).authenticate(signedRequest()))).toEqual(CLOSED);
  });
});

describe("route auth - a signature the verifier refuses", () => {
  it.each([
    {
      label: "a 401 HmacAuthError as SIGNATURE_INVALID",
      thrown: new FakeHmacAuthError("BAD_SIGNATURE", "Invalid HMAC signature", 401),
      refusal: { code: "SIGNATURE_INVALID", status: 401, message: "Invalid signed call (BAD_SIGNATURE)" },
    },
    {
      label: "a 400 HmacAuthError as SIGNATURE_INVALID",
      thrown: new FakeHmacAuthError("MISSING_CLIENT_ID", "clientId cannot be empty", 400),
      refusal: { code: "SIGNATURE_INVALID", status: 401, message: "Invalid signed call (MISSING_CLIENT_ID)" },
    },
    {
      label: "a 403 HmacAuthError as SIGNATURE_REFUSED, without its detail",
      thrown: new FakeHmacAuthError(
        "CLIENT_IP_NOT_ALLOWED",
        "Client IP '198.51.100.9' is not allowed for clientId 'x-core'",
        403
      ),
      refusal: { code: "SIGNATURE_REFUSED", status: 403, message: "Signed call refused (CLIENT_IP_NOT_ALLOWED)" },
    },
    {
      label: "a 500 HmacAuthError as SIGNATURE_UNAVAILABLE",
      thrown: new FakeHmacAuthError("INTERNAL_ERROR", "Internal auth error", 500),
      refusal: UNAVAILABLE,
    },
    {
      label: "a 503 HmacAuthError as SIGNATURE_UNAVAILABLE",
      thrown: new FakeHmacAuthError("STORE_UNAVAILABLE", "The credential store does not answer", 503),
      refusal: UNAVAILABLE,
    },
    {
      label: "a plain Error as SIGNATURE_UNAVAILABLE",
      thrown: new Error("Connection is closed."),
      refusal: UNAVAILABLE,
    },
    {
      label: "a system error with a code but no status as SIGNATURE_UNAVAILABLE",
      thrown: Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:6379"), { code: "ECONNREFUSED" }),
      refusal: UNAVAILABLE,
    },
  ])("answers $label", async ({ thrown, refusal }) => {
    const verifier = new FakeVerifier(thrown);

    expect(await refusalOf(signedDoor(verifier).authenticate(signedRequest()))).toEqual(refusal);
    expect(verifier.calls).toHaveLength(1);
  });
});

describe("route auth - the accepted client ids", () => {
  it("refuses a valid signature from a client id that is not on the list", async () => {
    const verifier = new FakeVerifier({ clientId: "billing" });
    const request = signedRequest({ headers: { ...SIGNED_HEADERS, "x-client-id": "billing" } });

    expect(await refusalOf(signedDoor(verifier, ["x-core", "parcours"]).authenticate(request))).toEqual({
      code: "SIGNED_CLIENT_NOT_ALLOWED",
      status: 403,
      message: "billing may not call this API",
    });
  });

  it("accepts no signed client at all when the list is empty", async () => {
    const verifier = new FakeVerifier({ clientId: "x-core" });

    expect(await refusalOf(signedDoor(verifier, []).authenticate(signedRequest()))).toEqual({
      code: "SIGNED_CLIENT_NOT_ALLOWED",
      status: 403,
      message: "x-core may not call this API",
    });
  });
});

describe("route auth - the signed door before the internal one", () => {
  it("answers a signed call from inside the stack as the signed client", async () => {
    const verifier = new FakeVerifier({ clientId: "x-core" });

    const caller = await signedDoor(verifier).authenticate(signedRequest({ internal: true }));

    expect(caller).toEqual({ via: "hmac", clientId: "x-core", fullAccess: true });
    expect(verifier.calls).toHaveLength(1);
  });

  // A forged signature must not fall back to the internal door it happens to come through.
  it("does not let a bad signature in through the internal door", async () => {
    const verifier = new FakeVerifier(new FakeHmacAuthError("BAD_SIGNATURE", "Invalid HMAC signature", 401));

    expect(await refusalOf(signedDoor(verifier).authenticate(signedRequest({ internal: true })))).toEqual({
      code: "SIGNATURE_INVALID",
      status: 401,
      message: "Invalid signed call (BAD_SIGNATURE)",
    });
  });

  it("does not let a signed call in through the internal door when the signed door is closed", async () => {
    expect(await refusalOf(createRouteAuth({}).authenticate(signedRequest({ internal: true })))).toEqual(CLOSED);
  });
});

describe("route auth - the internal door and nothing at all", () => {
  it("lets in a request the application marked internal", async () => {
    const verifier = new FakeVerifier({ clientId: "x-core" });

    const caller = await signedDoor(verifier).authenticate({ method: "GET", path: "/v1/health", headers: {}, internal: true });

    expect(caller).toEqual({ via: "internal" });
    expect(verifier.calls).toHaveLength(0);
  });

  it("stays shut unless the application set internal to true", async () => {
    const verifier = new FakeVerifier({ clientId: "x-core" });
    const auth = signedDoor(verifier);

    for (const internal of [false, undefined]) {
      expect(await refusalOf(auth.authenticate({ method: "GET", path: "/v1/health", headers: {}, internal }))).toEqual(MISSING);
    }
    expect(verifier.calls).toHaveLength(0);
  });

  it("answers API_KEY_MISSING to no key, no signature and no internal mark", async () => {
    const verifier = new FakeVerifier({ clientId: "x-core" });
    const request: RouteAuthRequest = { method: "GET", path: "/v1/documents", headers: {} };

    expect(await refusalOf(signedDoor(verifier).authenticate(request))).toEqual(MISSING);
    expect(await refusalOf(createRouteAuth({}).authenticate(request))).toEqual(MISSING);
    expect(verifier.calls).toHaveLength(0);
  });

  it("does not take half a signature for a signed call", async () => {
    const verifier = new FakeVerifier({ clientId: "x-core" });
    const auth = signedDoor(verifier);
    const halves: HeaderBag[] = [
      { "x-client-id": "x-core" },
      { "x-signature": SIGNED_HEADERS["x-signature"] },
      { "x-client-id": "x-core", "x-signature": "" },
      { "x-client-id": "", "x-signature": SIGNED_HEADERS["x-signature"] },
    ];

    for (const headers of halves) {
      expect(await refusalOf(auth.authenticate({ method: "GET", path: "/v1/documents", headers }))).toEqual(MISSING);
    }
    expect(verifier.calls).toHaveLength(0);
  });
});
