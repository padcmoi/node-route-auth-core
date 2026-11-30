import { RouteAuthError } from "./errors.js";
import { headerValue } from "./headers.js";
import type { HmacCaller, HmacDoorOptions, RouteAuthRequest } from "./types.js";

// Duck-typed rather than `instanceof`: the verifier may come from another copy of the signature library.
function refusalOf(error: unknown) {
  if (typeof error === "object" && error !== null && "code" in error && "status" in error) {
    const { code, status } = error;
    if (typeof code === "string" && typeof status === "number") {
      if (status === 403) return new RouteAuthError("SIGNATURE_REFUSED", `Signed call refused (${code})`);
      if (status >= 500) return new RouteAuthError("SIGNATURE_UNAVAILABLE", "The signature could not be checked");
      return new RouteAuthError("SIGNATURE_INVALID", `Invalid signed call (${code})`);
    }
  }
  // Anything else means the check itself failed (its store does not answer): nothing is let through.
  return new RouteAuthError("SIGNATURE_UNAVAILABLE", "The signature could not be checked");
}

/** A signed caller holds every right: a valid signature and the list of accepted client ids are its only gates. */
export async function verifySignedCall(hmac: HmacDoorOptions | undefined, request: RouteAuthRequest) {
  if (!hmac) throw new RouteAuthError("SIGNATURE_INVALID", "Signed calls are not accepted here");

  let clientId: string;
  try {
    const verified = await hmac.verifier.verifyHttpSignature({
      method: request.method,
      path: request.path,
      headers: request.headers,
      rawBody: request.rawBody ?? "",
      metadata: {
        ip: request.ip,
        ips: request.ips,
        remoteAddress: request.remoteAddress,
        forwardedFor: headerValue(request.headers, "x-forwarded-for"),
      },
    });
    clientId = verified.clientId;
  } catch (error) {
    throw refusalOf(error);
  }

  if (!hmac.allowedClientIds.includes(clientId)) {
    throw new RouteAuthError("SIGNED_CLIENT_NOT_ALLOWED", `${clientId} may not call this API`);
  }

  const caller: HmacCaller = { via: "hmac", clientId, fullAccess: true };
  return caller;
}
