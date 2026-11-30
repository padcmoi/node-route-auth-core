import { createHash, createHmac, timingSafeEqual } from "node:crypto";

// A key is `<prefix>.<secret>`. The prefix is stored in the clear and is what a lookup matches on; the secret is
// only ever stored hashed.

// Split on the last dot: a mangled value fails rather than looking up a truncated prefix.
export function parseApiKey(presented: string) {
  const trimmed = presented.trim();
  const separator = trimmed.lastIndexOf(".");
  if (separator <= 0 || separator === trimmed.length - 1) return null;
  return { prefix: trimmed.slice(0, separator), secret: trimmed.slice(separator + 1) };
}

// A single sha256 over pepper + secret, and not a slow KDF: a random secret of 256 bits cannot be guessed, and a
// KDF on this path would only cost latency on every call. The same hash as the keys the boilerplate mints.
export function sha256PepperHasher(pepper: string) {
  return (secret: string) => createHash("sha256").update(`${pepper}:${secret}`).digest("hex");
}

// The pepper as the HMAC key, for an application whose keys were minted that way.
export function hmacSha256PepperHasher(pepper: string) {
  return (secret: string) => createHmac("sha256", pepper).update(secret).digest("hex");
}

// Constant time, so a wrong key cannot be refined byte by byte from response timings.
export function secretMatches(secret: string, expectedHash: string, hashSecret: (secret: string) => string) {
  const candidate = Buffer.from(hashSecret(secret), "utf8");
  const expected = Buffer.from(expectedHash, "utf8");
  if (candidate.length !== expected.length) return false;
  return timingSafeEqual(candidate, expected);
}
