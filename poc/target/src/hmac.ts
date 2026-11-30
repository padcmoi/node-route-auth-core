import { hashClientSecret, initializeHmacHttpAuth } from "@naskot/node-hmac-auth-core";
import type { RedisLikeClient } from "@naskot/node-hmac-auth-core";
import { createClient } from "redis";

import { requiredEnv } from "./env.js";

/** The token of the signature verifier: `initializeHmacHttpAuth(...)` as it is. */
export const HMAC_HTTP_AUTH = Symbol("HMAC_HTTP_AUTH");

// The signature library only uses the node-redis form of SET ({ EX } or { EX, NX }) with this client.
function setOptionsOf(options: unknown) {
  if (typeof options === "object" && options !== null && "EX" in options && typeof options.EX === "number") {
    return "NX" in options && options.NX === true ? { EX: options.EX, NX: true as const } : { EX: options.EX };
  }
  throw new Error("Only SET with { EX } or { EX, NX } is wired in this POC");
}

async function connectRedis(url: string) {
  const client = createClient({ url });
  client.on("error", (error: unknown) => console.error("[target] redis error", error));
  await client.connect();
  return {
    hGet: async (key: string, field: string) => (await client.hGet(key, field)) ?? null,
    hSet: (key: string, field: string, value: string) => client.hSet(key, field, value),
    hDel: (key: string, field: string) => client.hDel(key, field),
    hKeys: (key: string) => client.hKeys(key),
    get: (key: string) => client.get(key),
    set: (key: string, value: string, options?: unknown) => client.set(key, value, setOptionsOf(options)),
    del: (key: string | string[]) => client.del(key),
  } satisfies RedisLikeClient;
}

/** Connects Redis and writes both signed-call credentials, as the hash of their secret, before the first call. */
export async function createHmacHttpAuth() {
  const secretToken = requiredEnv("HMAC_SECRET_TOKEN");
  const hmacAuth = initializeHmacHttpAuth({
    redis: await connectRedis(requiredEnv("REDIS_URL")),
    namespace: requiredEnv("HMAC_NAMESPACE"),
    secretToken,
  });
  // Both verify: other_app is refused only because allowedClientIds does not list it.
  await hmacAuth.clients.setSecretHash("svc_app", hashClientSecret(requiredEnv("SVC_APP_SECRET"), secretToken));
  await hmacAuth.clients.setSecretHash("other_app", hashClientSecret(requiredEnv("OTHER_APP_SECRET"), secretToken));
  console.info("[target] signed-call credentials svc_app and other_app written to Redis");
  return hmacAuth;
}
