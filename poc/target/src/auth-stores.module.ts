import { Module } from "@nestjs/common";

import { AccountDirectory } from "./accounts.js";
import { ApiKeyRepository } from "./api-keys.js";
import { createHmacHttpAuth, HMAC_HTTP_AUTH } from "./hmac.js";
import { KeyRightsService } from "./key-rights.service.js";

/** The application's own services the library is given: the key store, the rights resolver, the signature verifier. */
@Module({
  providers: [AccountDirectory, ApiKeyRepository, KeyRightsService, { provide: HMAC_HTTP_AUTH, useFactory: createHmacHttpAuth }],
  exports: [AccountDirectory, ApiKeyRepository, KeyRightsService, HMAC_HTTP_AUTH],
})
export class AuthStoresModule {}
