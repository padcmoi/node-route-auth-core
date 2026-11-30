import { Injectable } from "@nestjs/common";

import { ACCESS, CREATE_DATABASES, VIEW_SERVERS } from "./rights.js";

/**
 * The POC's stand-in for x-core: the accounts, and the rights each one holds now. KeyRightsService reads it at every
 * keyed call, and the /poc/accounts routes change it while the POC runs.
 */
@Injectable()
export class AccountDirectory {
  private readonly accounts = new Map([
    ["alice", new Set([ACCESS, VIEW_SERVERS, CREATE_DATABASES])],
    ["bob", new Set([ACCESS, VIEW_SERVERS])],
    // carol was deleted: she has no entry, and the record of her key now reads ownerId null (api-keys.ts).
  ]);

  /** What the account holds at this moment; nothing for an account that does not exist. */
  rightsOf(accountId: string) {
    return [...(this.accounts.get(accountId) ?? [])];
  }

  /** The rights the account holds after the change, or null when there is no such account. */
  grant(accountId: string, right: string) {
    return this.change(accountId, (rights) => rights.add(right));
  }

  /** The rights the account holds after the change, or null when there is no such account. */
  revoke(accountId: string, right: string) {
    return this.change(accountId, (rights) => rights.delete(right));
  }

  private change(accountId: string, apply: (rights: Set<string>) => void) {
    const rights = this.accounts.get(accountId);
    if (!rights) return null;
    apply(rights);
    console.info(`[target] ${accountId} now holds ${[...rights].join(", ")}`);
    return [...rights];
  }
}
