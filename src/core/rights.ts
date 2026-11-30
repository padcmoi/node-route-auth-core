import type { ApiKeyDoorOptions } from "./types.js";

// Rights are read at every keyed call and nothing read is kept: a right taken from an account is taken from its keys
// at their very next call. The one thing remembered is a failure, so a resolver that hangs is not dialled by every
// call; it only ever refuses.

const DEFAULT_UNREADABLE_TTL_MS = 5000;

// Bounded, so a flood of keys of as many accounts cannot grow the memo without limit.
const MAX_UNREADABLE_ENTRIES = 5000;

export function createRightsReader(options: ApiKeyDoorOptions) {
  const unreadableUntilMs = new Map<string, number>();
  const ttlMs = options.unreadableTtlMs ?? DEFAULT_UNREADABLE_TTL_MS;
  const now = () => options.now?.() ?? Date.now();

  // A resolver that throws has not read the rights either: the call is refused, never let through.
  async function answerOf(key: { keyId: string; accountId: string }) {
    try {
      return await options.rights.rightsOf({ keyId: key.keyId, accountId: key.accountId });
    } catch {
      return null;
    }
  }

  async function read(key: { keyId: string; accountId: string }) {
    const memo = `${key.accountId}:${key.keyId}`;
    const until = unreadableUntilMs.get(memo);
    if (until !== undefined && until > now()) return null;

    const rights = await answerOf(key);
    unreadableUntilMs.delete(memo);
    if (rights !== null) return rights;

    // A Map iterates in insertion order: the oldest failure is the first one let go.
    if (unreadableUntilMs.size >= MAX_UNREADABLE_ENTRIES) {
      const oldest = unreadableUntilMs.keys().next();
      if (!oldest.done) unreadableUntilMs.delete(oldest.value);
    }
    unreadableUntilMs.set(memo, now() + ttlMs);

    return null;
  }

  return { read };
}
