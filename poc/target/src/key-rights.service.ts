import { Inject, Injectable } from "@nestjs/common";
import type { KeyRightsResolver } from "@naskot/node-route-auth-core";

import { AccountDirectory } from "./accounts.js";
import { ApiKeyRepository } from "./api-keys.js";

/**
 * Both halves of a key's rights, read at every keyed call and kept nowhere: what was ticked for the key, and what its
 * account holds now. The library keeps their intersection.
 */
@Injectable()
export class KeyRightsService implements KeyRightsResolver {
  // Explicit tokens: tsx compiles with esbuild, which emits no decorator metadata.
  constructor(
    @Inject(ApiKeyRepository) private readonly keys: ApiKeyRepository,
    @Inject(AccountDirectory) private readonly accounts: AccountDirectory
  ) {}

  rightsOf(key: { keyId: string; accountId: string }) {
    return Promise.resolve({ granted: this.keys.grantedTo(key.keyId), account: this.accounts.rightsOf(key.accountId) });
  }
}
