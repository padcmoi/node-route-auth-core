import { Module } from "@nestjs/common";
import type { SignatureVerifier } from "@naskot/node-route-auth-core";
import { RouteAuthModule } from "@naskot/node-route-auth-core/nestjs";
import type { RouteAuthNestOptions } from "@naskot/node-route-auth-core/nestjs";

import { ApiKeyRepository } from "./api-keys.js";
import { AuthStoresModule } from "./auth-stores.module.js";
import { HMAC_HTTP_AUTH } from "./hmac.js";
import { internalRequests } from "./internal-door.js";
import { KeyRightsService } from "./key-rights.service.js";
import { PocController } from "./poc.controller.js";
import { ReportsController } from "./reports.controller.js";
import { ACCESS } from "./rights.js";

@Module({
  imports: [
    // The controller changes the accounts: AccountDirectory is injected from here.
    AuthStoresModule,
    RouteAuthModule.forRootAsync({
      imports: [AuthStoresModule],
      inject: [ApiKeyRepository, KeyRightsService, HMAC_HTTP_AUTH],
      useFactory: (keys: ApiKeyRepository, rights: KeyRightsService, hmacAuth: SignatureVerifier) => {
        const options: RouteAuthNestOptions = {
          apiKeys: { store: keys, hashSecret: keys.hashSecret, rights, entryRights: [ACCESS] },
          // other_app holds a valid credential too: it is refused because it is not listed.
          hmac: { verifier: hmacAuth, allowedClientIds: ["svc_app"] },
          // Marked by the internal listener of main.ts.
          isInternal: (request) => internalRequests.has(request),
        };
        return options;
      },
    }),
  ],
  controllers: [PocController, ReportsController],
})
export class AppModule {}
