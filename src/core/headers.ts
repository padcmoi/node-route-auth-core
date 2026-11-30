import type { HeaderBag } from "./types.js";

// Node lower-cases the names of incoming headers; a header sent twice arrives as a list, of which the first counts.
export function headerValue(headers: HeaderBag, name: string) {
  const value = headers[name.toLowerCase()];
  if (typeof value === "string") return value;
  if (Array.isArray(value) && typeof value[0] === "string") return value[0];
  return null;
}

function present(value: string | null) {
  return value !== null && value.trim().length > 0;
}

// A call is signed once it carries a client id and a signature; whether they hold is the verifier's business.
export function isSignedRequest(headers: HeaderBag) {
  return present(headerValue(headers, "x-client-id")) && present(headerValue(headers, "x-signature"));
}
