import { Injectable } from "@nestjs/common";
import { parseApiKey, sha256PepperHasher } from "@naskot/node-route-auth-core";
import type { ApiKeyRecord, ApiKeyStore } from "@naskot/node-route-auth-core";

import { requiredEnv } from "./env.js";
import { CREATE_DATABASES, VIEW_SERVERS } from "./rights.js";

// Each key was created by an account, which ticked rights for it. The keys themselves come from docker-compose.yml.
const KEYS = [
  { id: "key-same", name: "KEY_SAME", variable: "POC_KEY_SAME", ownerId: "alice", granted: [VIEW_SERVERS, CREATE_DATABASES] },
  { id: "key-less", name: "KEY_LESS", variable: "POC_KEY_LESS", ownerId: "alice", granted: [VIEW_SERVERS] },
  // Ticked for a right bob does not hold: it gives nothing.
  { id: "key-more", name: "KEY_MORE", variable: "POC_KEY_MORE", ownerId: "bob", granted: [VIEW_SERVERS, CREATE_DATABASES] },
  // carol's: her account was deleted and the record's ownerId set to null. Refused before its rights are read.
  { id: "key-orphan", name: "KEY_ORPHAN", variable: "POC_KEY_ORPHAN", ownerId: null, granted: [VIEW_SERVERS] },
];

/**
 * The application's key table: the prefix and the hash of the secret, never the key itself, and what was ticked for
 * each key beside it.
 */
@Injectable()
export class ApiKeyRepository implements ApiKeyStore {
  /** The hash the keys were minted with, so the one the library checks a presented secret with. */
  readonly hashSecret = sha256PepperHasher(requiredEnv("API_KEY_PEPPER"));

  private readonly rows = KEYS.map(({ variable, granted, ...key }) => {
    const parsed = parseApiKey(requiredEnv(variable));
    if (!parsed) throw new Error(`${variable} must read <prefix>.<secret>`);
    const record: ApiKeyRecord = { ...key, prefix: parsed.prefix, secretHash: this.hashSecret(parsed.secret), allowedIps: [] };
    return { record, granted };
  });

  findByPrefix(prefix: string) {
    return Promise.resolve(this.rows.find(({ record }) => record.prefix === prefix)?.record ?? null);
  }

  /** What was ticked for the key when its account created it. */
  grantedTo(keyId: string) {
    return this.rows.find(({ record }) => record.id === keyId)?.granted ?? [];
  }
}
