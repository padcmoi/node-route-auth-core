# NestJS integration

`@naskot/node-route-auth-core/nestjs` gives a global module, an injectable service, a guard and four decorators. A
route is opened by an **API key** (held to the rights ticked for it, never above the account that created it), by an
**HMAC signed call** (every right, from the accepted client ids only), or by the application's **internal door**.

The library stores nothing and never reads `process.env`. The application hands it three providers of its own (a key
store, a rights resolver, a signature verifier) and its configuration, through Nest's dependency injection. Most of
this guide is that wiring.

```sh
npm install @naskot/node-route-auth-core @naskot/node-hmac-auth-core
# Swagger helpers only: npm install @nestjs/swagger
```

## The five rules

What the wiring below guarantees on every guarded route:

1. **A route is protected by an API key OR an HMAC signed call: both doors open it.**
2. **A right the key was not given: the key is refused, the signed call passes.**
3. **A right the key was given: the key passes, and the signed call passes too.**
4. **Every API key belongs to an account; a signed caller belongs to none and is root.** A key whose account is gone
   opens nothing (403 `API_KEY_WITHOUT_ACCOUNT`). A signed caller holds every right, even one no account holds.
5. **A key holds the rights of the account that created it, or fewer, never more.** Ticking a right for a key that its
   account does not hold gives nothing. When the account loses a right, its keys lose it at their very next call.

| Rule    | How the library makes it hold                                                                                                                                                                                              |
| ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1       | `@RouteAuth()` opens the three doors of `DEFAULT_DOORS`. A request that carries a key is judged on the key alone; one that carries a signature and no key, on the signature.                                               |
| 2, 3, 5 | A key holds `granted ∩ account`: what was ticked for it, intersected with what its account holds now. The resolver reads both halves at every keyed call; nothing successful is cached.                                    |
| 4       | A key record with `ownerId: null` answers `API_KEY_WITHOUT_ACCOUNT`. A signed caller is `{ via: "hmac", clientId, fullAccess: true }`: no account, no right read, its only gates a valid signature and `allowedClientIds`. |

Section 5 plays every rule on a controller, call by call.

## 1) The providers your application gives

| The library needs    | Contract, from `@naskot/node-route-auth-core`                                 | Provider in this guide                          | Its module                           |
| -------------------- | ----------------------------------------------------------------------------- | ----------------------------------------------- | ------------------------------------ |
| A key store          | `ApiKeyStore`: `findByPrefix(prefix)`, the key record or null                 | `TypeOrmApiKeyStore`, over a TypeORM repository | `ApiKeysModule`                      |
| A rights resolver    | `KeyRightsResolver`: `rightsOf({ keyId, accountId })`, `{ granted, account }` | `HttpKeyRightsResolver`, asking the ACL's owner | `ApiKeysModule`                      |
| A signature verifier | `SignatureVerifier`: `verifyHttpSignature(...)`, the client id or a throw     | `HmacService.httpAuth`, or `HMAC_HTTP_AUTH`     | `HmacModule` or `HmacHttpAuthModule` |

Nest injects classes and tokens, never interfaces: each provider is a class that `implements` the contract (checked at
compile time), or a value under a token of its own. Each lives in a module of the application that **exports** it, so
that `RouteAuthModule.forRootAsync` can import that module and inject it (section 2).

Give every constructor dependency an explicit `@Inject(...)` (or `@InjectRepository(...)`): the injection then does
not rest on decorator metadata, and works under tsc, swc, esbuild or tsx alike. The library's own providers do the same.

### 1.1 The key store, over a TypeORM repository

```ts
// src/database/entities/api-key.entity.ts
import { Column, Entity, PrimaryGeneratedColumn } from "typeorm";

// One row per key, written by the app that mints the keys. The secret itself is never stored: only its hash.
@Entity("api_keys")
export class ApiKeyEntity {
  @PrimaryGeneratedColumn("uuid")
  id!: string;

  @Column({ type: "varchar" })
  name!: string;

  // Everything before the last dot of the key, in the clear: what a lookup matches on.
  @Column({ type: "varchar", unique: true })
  prefix!: string;

  @Column({ name: "secret_hash", type: "varchar" })
  secretHash!: string;

  @Column({ name: "allowed_ips", type: "simple-json" })
  allowedIps!: string[];

  // The account that created the key, set to null when that account is deleted.
  @Column({ name: "created_by", type: "varchar", nullable: true })
  createdBy!: string | null;

  @Column({ name: "revoked_at", type: "timestamp", nullable: true })
  revokedAt!: Date | null;

  @Column({ name: "disabled_at", type: "timestamp", nullable: true })
  disabledAt!: Date | null;

  @Column({ name: "expires_at", type: "timestamp", nullable: true })
  expiresAt!: Date | null;
}
```

```ts
// src/auth/typeorm-api-key.store.ts
import { Injectable } from "@nestjs/common";
import { InjectRepository } from "@nestjs/typeorm";
import type { Repository } from "typeorm";
import type { ApiKeyRecord, ApiKeyStore } from "@naskot/node-route-auth-core";
import { ApiKeyEntity } from "../database/entities/api-key.entity.js";

// Read in the database at every call, never from a memory: a key revoked, disabled, expired or rotated, an
// allow-list or an owner changed, bites at the very next call.
@Injectable()
export class TypeOrmApiKeyStore implements ApiKeyStore {
  constructor(@InjectRepository(ApiKeyEntity) private readonly keys: Repository<ApiKeyEntity>) {}

  async findByPrefix(prefix: string) {
    const row = await this.keys.findOne({ where: { prefix } });
    if (!row) return null;

    return {
      id: row.id,
      name: row.name,
      prefix: row.prefix,
      secretHash: row.secretHash,
      allowedIps: row.allowedIps,
      // Every key belongs to the account that created it. Null once that account is gone: the key opens nothing.
      ownerId: row.createdBy,
      revokedAt: row.revokedAt,
      disabledAt: row.disabledAt,
      expiresAt: row.expiresAt,
    } satisfies ApiKeyRecord;
  }
}
```

The store answers the record as it stands; judging it is the library's job: the secret compared in constant time,
then revoked, disabled, expired, the allowed IPs, and last the owner (rule 4).

Rule 4 rests on `created_by`: `ownerId: null` is the only way the library learns that an account is gone. Null it
when the account is deleted: a foreign key `ON DELETE SET NULL` to the accounts table where both live in one database
(boilerplate-nest-nuxt's `fk_api_keys_created_by`), otherwise in the deletion itself, by the app that owns the
accounts. A key whose column still names a deleted account is not refused `API_KEY_WITHOUT_ACCOUNT`: it is judged on
the resolver's answer for that account, and without entry rights an empty `account` still opens a route that demands
no right.

### 1.2 The rights resolver

The service that owns the ACL (the manager app, x-core) answers both halves of a key's rights: `granted`, what was
ticked for that key, and `account`, what the account that created it holds **now** (`access` included). The library
intersects them itself (rule 5): a resolver never computes the effective rights, and the library never trusts one to.

```ts
// src/auth/http-key-rights.resolver.ts
import { Inject, Injectable, Logger } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import type { KeyRights, KeyRightsResolver } from "@naskot/node-route-auth-core";

// This call sits on the path of every keyed call: a service that hangs must not hang them all behind it.
const TIMEOUT_MS = 5000;

function stringsIn(value: unknown) {
  if (!Array.isArray(value)) return null;

  const list: unknown[] = value;
  const strings = list.filter((item) => typeof item === "string");
  return strings.length === list.length ? strings : null;
}

// Another shape is no answer, rather than a list nobody checked.
function keyRightsIn(body: unknown) {
  if (typeof body !== "object" || body === null) return null;

  const granted = stringsIn(Reflect.get(body, "granted"));
  const account = stringsIn(Reflect.get(body, "account"));
  if (granted === null || account === null) return null;

  return { granted, account } satisfies KeyRights;
}

@Injectable()
export class HttpKeyRightsResolver implements KeyRightsResolver {
  private readonly logger = new Logger(HttpKeyRightsResolver.name);
  private readonly url: string;
  private readonly token: string;

  constructor(@Inject(ConfigService) config: ConfigService) {
    // Read once, at boot: a value missing stops the application, not every keyed call.
    this.url = config.getOrThrow<string>("ACCOUNT_RIGHTS_URL");
    this.token = config.getOrThrow<string>("ACCOUNT_RIGHTS_TOKEN");
  }

  // Null when the rights could not be read: the library refuses the call with a 503, never lets it through.
  async rightsOf(key: { keyId: string; accountId: string }) {
    const url = new URL(this.url);
    url.searchParams.set("accountId", key.accountId);
    url.searchParams.set("apiKeyId", key.keyId);

    try {
      const answer = await fetch(url, {
        headers: { "x-internal-token": this.token },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (answer.status !== 200) {
        this.logger.error(`The rights of ${key.accountId} were answered ${answer.status}`);
        return null;
      }

      const body: unknown = await answer.json();
      const rights = keyRightsIn(body);
      if (rights === null) this.logger.error(`The rights of ${key.accountId} came in another shape`);

      return rights;
    } catch (error) {
      this.logger.error(
        `The rights of ${key.accountId} could not be read: ${error instanceof Error ? error.message : String(error)}`
      );
      return null;
    }
  }
}
```

For `KEY_MORE` of section 5, created by bob and ticked for two rights of which bob holds one, the service answers:

```json
{ "granted": ["servers:::view-servers", "databases:::create-databases"], "account": ["access", "servers:::view-servers"] }
```

The key then holds `servers:::view-servers` alone. A resolver that answers null, or throws, has not read the rights:
the call is refused 503 `ACCOUNT_RIGHTS_UNAVAILABLE`, and the same key is refused without asking again for
`unreadableTtlMs` (5000 ms by default).

### 1.3 The signature verifier

An application that already has an `HmacService` (boilerplate-nest-nuxt's `core/auth/hmac`) has its verifier:
`HmacService.httpAuth` is `initializeHmacHttpAuth(...)` of `@naskot/node-hmac-auth-core`, and satisfies
`SignatureVerifier` as it is. Its module already exports the service:

```ts
// src/hmac/hmac.module.ts, already in the application
import { Module } from "@nestjs/common";
import { HmacService } from "./hmac.service.js";

@Module({
  providers: [HmacService],
  exports: [HmacService],
})
export class HmacModule {}
```

Without one, provide the verifier itself, under a token:

```ts
// src/hmac/hmac-http-auth.module.ts
import { Logger, Module } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { initializeHmacHttpAuth } from "@naskot/node-hmac-auth-core";
import { createClient } from "redis";

/** The verifier of the signed calls: what `initializeHmacHttpAuth(...)` returns. */
export const HMAC_HTTP_AUTH = Symbol("HMAC_HTTP_AUTH");

const logger = new Logger("HmacHttpAuth");

@Module({
  providers: [
    {
      provide: HMAC_HTTP_AUTH,
      inject: [ConfigService],
      // The Redis that holds the signed-call credentials, connected before the application takes its first call.
      useFactory: async (config: ConfigService) => {
        const redis = createClient({ url: config.getOrThrow<string>("REDIS_URL") });
        redis.on("error", (error: unknown) => logger.error(`HMAC store: ${String(error)}`));
        await redis.connect();

        return initializeHmacHttpAuth({
          redis,
          namespace: config.getOrThrow<string>("HMAC_NAMESPACE"),
          secretToken: config.getOrThrow<string>("HMAC_SECRET_TOKEN"),
        });
      },
    },
  ],
  exports: [HMAC_HTTP_AUTH],
})
export class HmacHttpAuthModule {}
```

The factory is async: Nest waits for Redis before it builds anything that injects `HMAC_HTTP_AUTH`, the route-auth
options included. A node-redis 5 (or later) client fits the `RedisLikeClient` of `@naskot/node-hmac-auth-core` as it
is; node-redis 4 answers `hGet` with `undefined` and needs a small adapter object. The credentials themselves reach
that Redis through x-core's propagation (`@naskot/node-hmac-auth-core-propagation`) or `httpAuth.clients`: the route
library only verifies.

### 1.4 The module that exports them

```ts
// src/auth/api-keys.module.ts
import { Module } from "@nestjs/common";
import { TypeOrmModule } from "@nestjs/typeorm";
import { ApiKeyEntity } from "../database/entities/api-key.entity.js";
import { HttpKeyRightsResolver } from "./http-key-rights.resolver.js";
import { TypeOrmApiKeyStore } from "./typeorm-api-key.store.js";

// The two providers of the key door, exported: RouteAuthModule.forRootAsync imports this module to inject them.
@Module({
  imports: [TypeOrmModule.forFeature([ApiKeyEntity])],
  providers: [TypeOrmApiKeyStore, HttpKeyRightsResolver],
  exports: [TypeOrmApiKeyStore, HttpKeyRightsResolver],
})
export class ApiKeysModule {}
```

`HttpKeyRightsResolver` injects `ConfigService` without importing anything: `ConfigModule` is global (section 2).

## 2) `RouteAuthModule.forRootAsync`

```ts
// src/app.module.ts
import { Module } from "@nestjs/common";
import { ConfigModule, ConfigService } from "@nestjs/config";
import { sha256PepperHasher } from "@naskot/node-route-auth-core";
import { RouteAuthModule } from "@naskot/node-route-auth-core/nestjs";
import type { RouteAuthNestOptions } from "@naskot/node-route-auth-core/nestjs";
import { ApiKeysModule } from "./auth/api-keys.module.js";
import { HttpKeyRightsResolver } from "./auth/http-key-rights.resolver.js";
import { TypeOrmApiKeyStore } from "./auth/typeorm-api-key.store.js";
import { HmacModule } from "./hmac/hmac.module.js";
import { HmacService } from "./hmac/hmac.service.js";
import { MetricsModule } from "./metrics/metrics.module.js";
import { ServersModule } from "./servers/servers.module.js";

// "a, b" -> ["a", "b"]; unset or empty -> [].
const listOf = (value: string | undefined) =>
  (value ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item !== "");

@Module({
  imports: [
    ConfigModule.forRoot({ isGlobal: true }),
    // TypeOrmModule.forRootAsync(...), as the application already has it.
    RouteAuthModule.forRootAsync({
      // The modules that export what the factory injects. ConfigService needs none: ConfigModule is global.
      imports: [ApiKeysModule, HmacModule],
      // One token per parameter of the factory, in the same order.
      inject: [ConfigService, TypeOrmApiKeyStore, HttpKeyRightsResolver, HmacService],
      useFactory: (config: ConfigService, store: TypeOrmApiKeyStore, rights: HttpKeyRightsResolver, hmac: HmacService) =>
        ({
          apiKeys: {
            store,
            rights,
            // The pepper of the app that mints the keys: both must hash a secret the same way.
            hashSecret: sha256PepperHasher(config.getOrThrow<string>("API_KEY_PEPPER")),
            // Rights the key's ACCOUNT must hold on every keyed call, whatever the route demands ("access").
            entryRights: listOf(config.get<string>("API_KEY_ENTRY_RIGHTS")),
          },
          hmac: {
            // initializeHmacHttpAuth(...) of @naskot/node-hmac-auth-core, as the HmacService holds it.
            verifier: hmac.httpAuth,
            // A signed caller holds every right: list the client ids on purpose. Empty: every signed call refused.
            allowedClientIds: listOf(config.get<string>("HMAC_ALLOWED_CLIENT_IDS")),
          },
          // Stamped by the internal listener (main.ts): nothing a caller sends can set it.
          isInternal: (request) => Reflect.get(request, "arrivedInside") === true,
        }) satisfies RouteAuthNestOptions,
    }),
    ServersModule,
    MetricsModule,
  ],
})
export class AppModule {}
```

How Nest resolves the factory:

- **`imports`** lists the modules whose exports the factory injects. `RouteAuthModule` imports them itself: a module
  imported elsewhere, even by the root module, is not visible to the factory. One forgotten (here `ApiKeysModule`)
  fails at boot:
  `Nest can't resolve dependencies of the Symbol(ROUTE_AUTH_NEST_OPTIONS) (ConfigService, ?, HttpKeyRightsResolver, HmacService). Please make sure that the argument TypeOrmApiKeyStore at index [1] is available in the RouteAuthModule module.`
- **`inject`** gives one token per parameter of `useFactory`, in the same order. A class is its own token
  (`TypeOrmApiKeyStore`); a value comes by its token (`HMAC_HTTP_AUTH`, below).
- **`ConfigService`** needs no entry in `imports`: `ConfigModule.forRoot({ isGlobal: true })` makes it visible
  everywhere. Without `isGlobal`, add `ConfigModule` to `imports`.
- **`useFactory`** runs once, at boot, and may return a promise. It returns `RouteAuthNestOptions`: the core's
  `RouteAuthOptions` (`apiKeys`, `hmac`) plus `isInternal`. `forRootAsync` is generic over the factory's parameters:
  they are typed as written, without `any`.
- **Scope.** The providers the factory receives are singletons, called at every request. Keep them in the default
  scope: a request-scoped one would make the options, the core, the service and the guard request-scoped too, rebuilt
  at every call, and the memo of unreadable rights lost with each.

| Option                  | Here                                 | What it is                                                                                     |
| ----------------------- | ------------------------------------ | ---------------------------------------------------------------------------------------------- |
| `apiKeys.store`         | `TypeOrmApiKeyStore`                 | The key record by prefix, read at every keyed call.                                            |
| `apiKeys.rights`        | `HttpKeyRightsResolver`              | `{ granted, account }`, read at every keyed call.                                              |
| `apiKeys.hashSecret`    | `sha256PepperHasher(API_KEY_PEPPER)` | Must hash a secret exactly as the app that mints the keys did.                                 |
| `apiKeys.entryRights`   | `API_KEY_ENTRY_RIGHTS`, `access`     | Rights the key's account must hold on every keyed call, a route that demands nothing included. |
| `apiKeys.*` others      | defaults                             | `unreadableTtlMs` 5000, `header` `x-api-key`, `now` the clock (tests).                         |
| `hmac.verifier`         | `HmacService.httpAuth`               | `initializeHmacHttpAuth(...)`: throws when the signature does not verify.                      |
| `hmac.allowedClientIds` | `HMAC_ALLOWED_CLIENT_IDS`, `svc_app` | The client ids a signed call is accepted from. Each one is root: list them on purpose.         |
| `isInternal`            | the stamp of the internal listener   | Whether the request came through the internal door (section 6).                                |

The same wiring with the `HMAC_HTTP_AUTH` provider of section 1.3 instead of an `HmacService`:

```ts
RouteAuthModule.forRootAsync({
  imports: [ApiKeysModule, HmacHttpAuthModule],
  inject: [ConfigService, TypeOrmApiKeyStore, HttpKeyRightsResolver, HMAC_HTTP_AUTH],
  useFactory: (config: ConfigService, store: TypeOrmApiKeyStore, rights: HttpKeyRightsResolver, verifier: SignatureVerifier) => ({
    apiKeys: {
      store,
      rights,
      hashSecret: sha256PepperHasher(config.getOrThrow<string>("API_KEY_PEPPER")),
      entryRights: listOf(config.get<string>("API_KEY_ENTRY_RIGHTS")),
    },
    hmac: { verifier, allowedClientIds: listOf(config.get<string>("HMAC_ALLOWED_CLIENT_IDS")) },
    isInternal: (request) => Reflect.get(request, "arrivedInside") === true,
  }),
});
```

It takes the place of the `RouteAuthModule.forRootAsync(...)` of `app.module.ts`, with `HMAC_HTTP_AUTH` and
`HmacHttpAuthModule` imported from `./hmac/hmac-http-auth.module.js`, and `SignatureVerifier` from
`@naskot/node-route-auth-core` (`import type`): the factory types its parameter by the contract alone, the token
decides what is injected.

Leave `apiKeys` or `hmac` out to close that door: a key presented to an application without `apiKeys` is a 401
`API_KEY_INVALID`, a signed call to one without `hmac` a 401 `SIGNATURE_INVALID`. Without `isInternal`, the internal
door never opens.

Options known up front need no factory: `RouteAuthModule.forRoot({ apiKeys, hmac, isInternal })` registers the same
providers from a plain value (a test module over in-memory fakes, say).

## 3) What the module provides and exports

| Token                     | What it holds                                                                                                                 | Built from                              |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| `ROUTE_AUTH_NEST_OPTIONS` | The `RouteAuthNestOptions` the factory returned (`forRoot`'s value).                                                          | `useFactory`, `inject`                  |
| `ROUTE_AUTH`              | The core, `createRouteAuth(options)`, typed `RouteAuth`: one per application, with its unreadable memo.                       | `ROUTE_AUTH_NEST_OPTIONS`               |
| `RouteAuthService`        | The core, injectable: `requestOf(request)`, `authenticate`, `authorize`, `check`.                                             | `ROUTE_AUTH`, `ROUTE_AUTH_NEST_OPTIONS` |
| `RouteAuthGuard`          | The guard the decorators apply: reads the rule, authenticates the call, leaves the caller on the request, then authorizes it. | `Reflector`, `RouteAuthService`         |

All four are exported, and the module is **global** (`global: true`): register it once, in the root module, and any
module injects them without importing `RouteAuthModule`. The decorators rely on it: `@RouteAuth()` writes the route's
rule and adds `UseGuards(RouteAuthGuard)`; Nest builds that guard in the module of the controller and finds
`RouteAuthService` there only because the module is global.

```text
AppModule
  ConfigModule.forRoot({ isGlobal: true })   ConfigService, global
  RouteAuthModule.forRootAsync(...)          global
    imports  ApiKeysModule                   exports TypeOrmApiKeyStore, HttpKeyRightsResolver
             HmacModule                      exports HmacService
    ROUTE_AUTH_NEST_OPTIONS                  useFactory(ConfigService, TypeOrmApiKeyStore, HttpKeyRightsResolver, HmacService)
    ROUTE_AUTH                               createRouteAuth(ROUTE_AUTH_NEST_OPTIONS)
    RouteAuthService                         injects ROUTE_AUTH, ROUTE_AUTH_NEST_OPTIONS
    RouteAuthGuard                           injects Reflector, RouteAuthService
  ServersModule                              imports nothing from the library
    ServersController                        @RouteAuth(), @RequireRights(...): RouteAuthGuard, built here
    ServerActionsService                     @Inject(ROUTE_AUTH)
  MetricsModule                              imports nothing from the library
    MetricsMiddleware                        @Inject(RouteAuthService)
```

## 4) `RouteAuthService` and the raw core in your own providers

The guard covers the routes of controllers. A provider checks a call itself in two cases: the call never reaches a
controller, or the right it demands is known at run time only. Both inject what they need from the global module.

A refusal is a `RouteAuthError` (`status`, `code`, `toJSON()`). The guard turns it into
`HttpException({ code, message }, status)`; outside the guard, do the same, or Nest answers it 500:

```ts
// src/auth/http-refusal.ts
import { HttpException } from "@nestjs/common";
import { isRouteAuthError } from "@naskot/node-route-auth-core";

// What the guard does with a refusal, for a check made outside it: the same status, the same { code, message }.
// Any other error (a key store that throws) goes on as it is.
export function httpRefusalOf(error: unknown) {
  return isRouteAuthError(error) ? new HttpException(error.toJSON(), error.status) : error;
}
```

### 4.1 `RouteAuthService`: a call that does not go through a controller

A path a middleware answers itself (metrics for a scraper, a proxy, a file stream) runs no guard. Inject
`RouteAuthService` into the middleware, a provider like any other, and check the call there:

```ts
// src/metrics/metrics.middleware.ts
import type { ServerResponse } from "node:http";
import { Inject, Injectable } from "@nestjs/common";
import type { NestMiddleware } from "@nestjs/common";
import { RouteAuthService } from "@naskot/node-route-auth-core/nestjs";
import type { NestHttpRequest } from "@naskot/node-route-auth-core/nestjs";
import { httpRefusalOf } from "../auth/http-refusal.js";

// GET /metrics is answered by this middleware, not by a controller: no guard runs, so the call is checked here.
@Injectable()
export class MetricsMiddleware implements NestMiddleware<NestHttpRequest, ServerResponse> {
  constructor(@Inject(RouteAuthService) private readonly routeAuth: RouteAuthService) {}

  async use(request: NestHttpRequest, response: ServerResponse) {
    try {
      // requestOf: the path as sent, the raw body, the addresses and isInternal, exactly as the guard reads them.
      await this.routeAuth.check(this.routeAuth.requestOf(request), { rights: ["metrics:::read"] });
    } catch (error) {
      // Thrown from a middleware, an HttpException is answered by Nest's exception filters.
      throw httpRefusalOf(error);
    }

    response.setHeader("content-type", "text/plain; charset=utf-8");
    response.end(`process_uptime_seconds ${process.uptime()}\n`);
  }
}
```

```ts
// src/metrics/metrics.module.ts
import { Module, RequestMethod } from "@nestjs/common";
import type { MiddlewareConsumer, NestModule } from "@nestjs/common";
import { MetricsMiddleware } from "./metrics.middleware.js";

// Imports nothing from the library: RouteAuthService reaches the middleware because RouteAuthModule is global.
@Module({})
export class MetricsModule implements NestModule {
  configure(consumer: MiddlewareConsumer) {
    consumer.apply(MetricsMiddleware).forRoutes({ path: "metrics", method: RequestMethod.GET });
  }
}
```

The rule is the one a decorator would set, and the five rules hold the same: nothing is a 401 `API_KEY_MISSING`, a
key that does not hold `metrics:::read` (not ticked for it, or its account lacks it) a 403 `ACCOUNT_RIGHT_MISSING`,
`svc_app` signed passes, and so does a scraper inside the stack, through the internal port.

### 4.2 `@Inject(ROUTE_AUTH)`: the raw core

`ROUTE_AUTH` is the core itself, `createRouteAuth(options)`, typed `RouteAuth` (`authenticate`, `authorize`,
`check`): the instance `RouteAuthService` wraps. A provider that injects it depends on that framework-agnostic
interface alone: it works with a caller it is handed or a `RouteAuthRequest` it builds itself, and a test hands it any
`RouteAuth` (`createRouteAuth(...)` over in-memory fakes).

```ts
// src/servers/server-actions.service.ts
import { BadRequestException, Inject, Injectable } from "@nestjs/common";
import type { RouteAuth, RouteCaller } from "@naskot/node-route-auth-core";
import { ROUTE_AUTH } from "@naskot/node-route-auth-core/nestjs";
import { httpRefusalOf } from "../auth/http-refusal.js";

// The right each action demands: known once the body is read, so no decorator can name it.
const RIGHT_OF_ACTION = new Map([
  ["restart", "servers:::restart-servers"],
  ["shutdown", "system:::shutdown"],
]);

@Injectable()
export class ServerActionsService {
  // The raw core: the framework-agnostic RouteAuth, the same instance the guard calls through RouteAuthService.
  constructor(@Inject(ROUTE_AUTH) private readonly routeAuth: RouteAuth) {}

  async run(caller: RouteCaller, server: string, action: string) {
    const right = RIGHT_OF_ACTION.get(action);
    if (right === undefined) throw new BadRequestException(`Unknown action ${action}`);

    try {
      // The verdict a decorator would give: a key passes when it and its account both hold the right, now.
      await this.routeAuth.authorize(caller, { rights: [right] });
    } catch (error) {
      throw httpRefusalOf(error);
    }

    return { server, action, done: true };
  }
}
```

`ServersController` (section 5) lets any caller into `POST /servers/:server/actions` with `@RouteAuth()`, then hands
the caller and the action to `run`. `KEY_SAME` (alice) asking `{ "action": "shutdown" }` is refused 403
`ACCOUNT_RIGHT_MISSING`: no account holds `system:::shutdown`. `svc_app` signed passes: root. The guard read the key's
rights once, for its account's entry rights; `authorize` reads them again for the action's right, at that very call.

`@Inject(ROUTE_AUTH_NEST_OPTIONS)` gives the options themselves, to reuse `isInternal` elsewhere, say.

## 5) Controllers: the decorators and the five rules

| Decorator                       | Rule it sets              | Who passes                                                                                                         |
| ------------------------------- | ------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `@RouteAuth()`                  | `{}`                      | A valid key (its account holding the entry rights), a signed call from an accepted client id, the internal door.   |
| `@RequireRights("a", "b")`      | `{ rights: ["a", "b"] }`  | The same, and a key must hold `a` and `b`: ticked for it, and held by its account now.                             |
| `@InternalOnly()`               | `{ doors: ["internal"] }` | The internal door only. A valid key or signature: 403 `INTERNAL_ONLY`.                                             |
| `@RouteAuth({ rights, doors })` | as written                | `doors: ["api-key", "hmac"]` closes the internal door, `["hmac"]` keeps signed calls only: 403 `DOOR_NOT_ALLOWED`. |
| `@CurrentCaller()`              | parameter decorator       | The caller the guard left on `request.routeCaller`.                                                                |

```ts
// src/servers/servers.controller.ts
import { Body, Controller, Get, HttpCode, Inject, Param, Post } from "@nestjs/common";
import type { RouteCaller } from "@naskot/node-route-auth-core";
import { CurrentCaller, InternalOnly, RequireRights, RouteAuth } from "@naskot/node-route-auth-core/nestjs";
import { ServerActionsService } from "./server-actions.service.js";

@Controller()
export class ServersController {
  constructor(@Inject(ServerActionsService) private readonly actions: ServerActionsService) {}

  // No decorator, no guard: open to anyone (a healthcheck).
  @Get("health")
  health() {
    return { ok: true };
  }

  // Rule 1: a key or a signed call opens it (and the internal door); no right demanded.
  @Get("protected")
  @RouteAuth()
  protectedRoute(@CurrentCaller() caller: RouteCaller) {
    return { ok: true, via: caller.via };
  }

  // Rules 2, 3 and 5: a key must hold the right, ticked for it AND held by its account now. A signed call passes.
  @Get("servers")
  @RequireRights("servers:::view-servers")
  servers() {
    return { servers: ["alpha", "beta"] };
  }

  @Post("databases")
  @HttpCode(200)
  @RequireRights("databases:::create-databases")
  createDatabase(@Body() body: unknown, @CurrentCaller() caller: RouteCaller) {
    return { created: body, by: caller.via };
  }

  // Rule 4: a right no account holds, so no key can hold it: a signed caller, root, passes, and so does the internal door.
  @Post("system/shutdown")
  @HttpCode(200)
  @RequireRights("system:::shutdown")
  shutdown() {
    return { shutdown: "simulated" };
  }

  // Rule 4: a key answers with the account it belongs to, a signed call with its client id and no account.
  @Get("me")
  @RouteAuth()
  me(@CurrentCaller() caller: RouteCaller) {
    return caller;
  }

  // Heard from inside the stack only: a valid key or signature is refused 403 INTERNAL_ONLY.
  @Get("internal/ping")
  @InternalOnly()
  ping() {
    return { pong: true };
  }

  // Any caller is let in here; the right depends on the action, checked by ServerActionsService (section 4).
  @Post("servers/:server/actions")
  @HttpCode(200)
  @RouteAuth()
  runAction(@Param("server") server: string, @Body("action") action: string, @CurrentCaller() caller: RouteCaller) {
    return this.actions.run(caller, server, action);
  }
}
```

```ts
// src/servers/servers.module.ts
import { Module } from "@nestjs/common";
import { ServerActionsService } from "./server-actions.service.js";
import { ServersController } from "./servers.controller.js";

// Imports nothing from the library: the guard and ROUTE_AUTH come from the global RouteAuthModule.
@Module({
  controllers: [ServersController],
  providers: [ServerActionsService],
})
export class ServersModule {}
```

`@CurrentCaller()` is the caller the guard left on `request.routeCaller` (`undefined` on a route without a guard);
narrow it on `via`:

| `via`        | Fields                                                                       |
| ------------ | ---------------------------------------------------------------------------- |
| `"api-key"`  | `keyId`, `keyName`, `keyPrefix`, `accountId`: the account the key belongs to |
| `"hmac"`     | `clientId`, `fullAccess: true`; no account                                   |
| `"internal"` | none: the application let it in, on its own responsibility                   |

Put one decorator per route, or one on the class. The rule of a method replaces the rule of its class
(`getAllAndOverride`), they are not merged. A class decorator plus a method decorator makes Nest run the guard twice
(the method's rule both times), and the library checks the request once: the second run lets through the request the
first one let in, so the key is looked up and its rights read once, and a signed call is verified once (a second
verification would spend its nonce again: 401 `SIGNATURE_INVALID`, `REPLAYED_NONCE`). POC section H plays it.

### The rules, call by call

The accounts, as the resolver reads them, with `entryRights: ["access"]` and `allowedClientIds: ["svc_app"]`:

| Account | Holds now                                                          |
| ------- | ------------------------------------------------------------------ |
| alice   | `access`, `servers:::view-servers`, `databases:::create-databases` |
| bob     | `access`, `servers:::view-servers`                                 |
| carol   | deleted                                                            |

| Key          | Prefix      | Created by                      | Ticked for the key                                       | Holds (ticked ∩ account)                                   |
| ------------ | ----------- | ------------------------------- | -------------------------------------------------------- | ---------------------------------------------------------- |
| `KEY_SAME`   | `pk_same`   | alice                           | `servers:::view-servers`, `databases:::create-databases` | both: the same as alice                                    |
| `KEY_LESS`   | `pk_less`   | alice                           | `servers:::view-servers`                                 | `servers:::view-servers`: fewer than alice                 |
| `KEY_MORE`   | `pk_more`   | bob                             | `servers:::view-servers`, `databases:::create-databases` | `servers:::view-servers`: the tick bob lacks gives nothing |
| `KEY_ORPHAN` | `pk_orphan` | carol, deleted: `ownerId: null` | whatever                                                 | nothing: 403 `API_KEY_WITHOUT_ACCOUNT`                     |

Signed callers: `svc_app`, accepted, root; `other_app`, a valid credential whose client id is not accepted. No
account holds `system:::shutdown` nor `poc:::manage-accounts`.

**Rule 1.** `GET /protected`, `@RouteAuth()`:

| Caller     | Answer                             | Why                                                                          |
| ---------- | ---------------------------------- | ---------------------------------------------------------------------------- |
| nothing    | 401 `API_KEY_MISSING`              | No key, no signature, not the internal door.                                 |
| `KEY_SAME` | 200 `{ ok: true, via: "api-key" }` | A valid key of alice, who holds the entry right; the route demands no other. |
| `svc_app`  | 200 `{ ok: true, via: "hmac" }`    | A valid signature from an accepted client id.                                |

**Rule 2.** `POST /databases` `{ "name": "orders" }`, `@RequireRights("databases:::create-databases")`:

| Caller     | Answer                                            | Why                                                        |
| ---------- | ------------------------------------------------- | ---------------------------------------------------------- |
| `KEY_LESS` | 403 `ACCOUNT_RIGHT_MISSING`                       | alice holds the right, but it was not ticked for this key. |
| `svc_app`  | 200 `{ created: { name: "orders" }, by: "hmac" }` | A signed caller holds every right.                         |

**Rule 3.** The same route:

| Caller     | Answer                                               | Why                                    |
| ---------- | ---------------------------------------------------- | -------------------------------------- |
| `KEY_SAME` | 200 `{ created: { name: "orders" }, by: "api-key" }` | Ticked for the key, and held by alice. |
| `svc_app`  | 200 `{ created: { name: "orders" }, by: "hmac" }`    | Every right.                           |

**Rule 4.**

| Call                               | Answer                                                                             | Why                                                             |
| ---------------------------------- | ---------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| `KEY_SAME` `GET /me`               | 200 `{ via: "api-key", keyId, keyName, keyPrefix: "pk_same", accountId: "alice" }` | The key acts for the account that created it.                   |
| `KEY_ORPHAN` `GET /protected`      | 403 `API_KEY_WITHOUT_ACCOUNT`                                                      | Its secret is right, but its account is gone (`ownerId: null`). |
| `svc_app` `GET /me`                | 200 `{ via: "hmac", clientId: "svc_app", fullAccess: true }`                       | No account behind a signed call.                                |
| `svc_app` `POST /system/shutdown`  | 200 `{ shutdown: "simulated" }`                                                    | Root: even a right no account holds.                            |
| `KEY_SAME` `POST /system/shutdown` | 403 `ACCOUNT_RIGHT_MISSING`                                                        | No account holds it, so no key can.                             |

**Rule 5.** In the POC, x-core's part is played in memory: `POST /poc/accounts/revoke` and `POST /poc/accounts/grant`,
body `{ account, right }`, guarded by `@RequireRights("poc:::manage-accounts")` (a right no account holds, so no key
changes an account: a signed caller does, as would a call through the internal port), change what an account holds
now. In production that change happens in x-core,
and the resolver reads it the same way.

| Call                                                                                          | Answer                      | Why                                                                   |
| --------------------------------------------------------------------------------------------- | --------------------------- | --------------------------------------------------------------------- |
| `KEY_MORE` `GET /servers`                                                                     | 200                         | Ticked, and held by bob.                                              |
| `KEY_MORE` `POST /databases`                                                                  | 403 `ACCOUNT_RIGHT_MISSING` | Ticked for the key, but bob does not hold it: the tick gives nothing. |
| `KEY_SAME` `POST /databases`                                                                  | 200                         | The same rights as alice.                                             |
| `KEY_LESS` `GET /servers`                                                                     | 200                         | Fewer rights than alice, this one among them.                         |
| `KEY_LESS` `POST /databases`                                                                  | 403 `ACCOUNT_RIGHT_MISSING` | Fewer rights than alice, not this one.                                |
| `KEY_SAME` `POST /poc/accounts/revoke`                                                        | 403 `ACCOUNT_RIGHT_MISSING` | No account holds `poc:::manage-accounts`.                             |
| `svc_app` `POST /poc/accounts/revoke` `{ account: "alice", right: "servers:::view-servers" }` | 200                         | Root. alice no longer holds the right.                                |
| `KEY_SAME` `GET /servers`                                                                     | 403 `ACCOUNT_RIGHT_MISSING` | At its very next call: still ticked, no longer held by alice.         |
| `svc_app` `POST /poc/accounts/grant`, the same body                                           | 200                         | alice holds it again.                                                 |
| `KEY_SAME` `GET /servers`                                                                     | 200                         | Back at the next call, nobody touched the key.                        |

**Calls that do not verify, and the internal door.**

| Call                                             | Answer                          | Why                                                           |
| ------------------------------------------------ | ------------------------------- | ------------------------------------------------------------- |
| `other_app` signed, any guarded route            | 403 `SIGNED_CLIENT_NOT_ALLOWED` | A valid signature from a client id not in `allowedClientIds`. |
| `svc_app`, the body changed after signing        | 401 `SIGNATURE_INVALID`         | The signature covers the sha256 of the raw body.              |
| `pk_same.<a wrong secret>`, any guarded route    | 401 `API_KEY_INVALID`           | One answer for every way a key is wrong.                      |
| `KEY_SAME` `GET /internal/ping`                  | 403 `INTERNAL_ONLY`             | A valid key, through a door the route does not open.          |
| nothing, the internal port, `GET /internal/ping` | 200                             | The internal listener stamped the request.                    |

The POC ([`poc/README.md`](../poc/README.md)) plays these calls against a NestJS target, its providers in memory,
and prints each answer next to the one expected.

## 6) Bootstrap: the raw body and the internal listener

```ts
// src/main.ts
import { createServer } from "node:http";
import type { RequestListener } from "node:http";
import { ConfigService } from "@nestjs/config";
import { NestFactory } from "@nestjs/core";
import { ExpressAdapter } from "@nestjs/platform-express";
import type { NestExpressApplication } from "@nestjs/platform-express";
import { DocumentBuilder, SwaggerModule } from "@nestjs/swagger";
import { addRouteAuthSecuritySchemes } from "@naskot/node-route-auth-core/nestjs/swagger";
import { AppModule } from "./app.module.js";

async function bootstrap() {
  const adapter = new ExpressAdapter();
  // rawBody: true keeps the body bytes as received on request.rawBody: what a signature covers.
  const app = await NestFactory.create<NestExpressApplication>(AppModule, adapter, { rawBody: true });
  const config = app.get(ConfigService);

  // Behind a reverse proxy, request.ip must be the client, not the proxy: the keys' allowed IPs read it.
  const trustProxy = config.get<string>("TRUST_PROXY");
  if (trustProxy) app.set("trust proxy", trustProxy);

  const builder = new DocumentBuilder().setTitle("Servers API").setVersion("1.0.0");
  SwaggerModule.setup("docs", app, SwaggerModule.createDocument(app, addRouteAuthSecuritySchemes(builder).build()));

  await app.listen(Number(config.getOrThrow<string>("PORT")), "0.0.0.0");

  // The internal door: the same application on a second port, reached by the docker network only and never published
  // to a host. This listener alone stamps a request as having come from inside.
  const handle = adapter.getInstance<RequestListener>();
  const internal = createServer((request, response) => handle(Object.assign(request, { arrivedInside: true }), response));
  internal.listen(Number(config.getOrThrow<string>("INTERNAL_PORT")), "0.0.0.0");
}

void bootstrap();
```

- **`rawBody: true`.** Nest keeps the bytes its JSON and URL-encoded parsers read on `request.rawBody`, and the guard
  hands them to the verifier. A body parsed then serialised again is not those bytes: without the option, a signed
  call with a body answers 401 `SIGNATURE_INVALID`. A parser added with `app.useBodyParser(...)` keeps them too.
- **A file upload.** A multipart body has no parser that keeps it, and a `FileInterceptor` reads it after the guard: a
  signed call there is verified as one without a body, so its signature covers none of the file. Give such a route
  `@RouteAuth({ rights: [...], doors: ["api-key", "internal"] })` beside its
  `@UseInterceptors(FileInterceptor("file"))`: a key and the internal door open it, a signed call is refused (401
  `SIGNATURE_INVALID` when it signed the file, 403 `DOOR_NOT_ALLOWED` when it signed no body).
- **The internal listener** serves the same Express instance on `INTERNAL_PORT` and stamps each request it hears;
  `isInternal` reads that stamp, which no header can set. A key or a signature presented through it is still judged
  as such: the internal door opens to a call that presents nothing.
- **A custom key header** goes to both sides: `apiKeys.header: "x-my-key"` in the options, and
  `addRouteAuthSecuritySchemes(builder, { apiKeyHeader: "x-my-key" })` for the documentation.

## 7) Swagger

Import the documented decorators from `@naskot/node-route-auth-core/nestjs/swagger`, the only entry that needs
`@nestjs/swagger`. Each applies the guard and documents the route from the same rule, for the API key alone: the
`apiKey` requirement when the rule opens the key door, and the 401, 403 and 503 a key may get there, led by their
codes, the route's rights named under its 403 `ACCOUNT_RIGHT_MISSING`. A call cannot be signed from Swagger UI: a
signed call is accepted wherever the rule lets it in, and left out of the OpenAPI document.

```ts
import { Controller, Get, HttpCode, Post } from "@nestjs/common";
import { ApiRouteAuth, DocumentedRequireRights, DocumentedRouteAuth } from "@naskot/node-route-auth-core/nestjs/swagger";
import { RouteAuth } from "@naskot/node-route-auth-core/nestjs";

@Controller()
export class DocumentedServersController {
  // Security: apiKey. 403 names servers:::view-servers under ACCOUNT_RIGHT_MISSING.
  @Get("servers")
  @DocumentedRequireRights("servers:::view-servers")
  servers() {
    return { servers: ["alpha", "beta"] };
  }

  // No security requirement (no outside door), and 403 INTERNAL_ONLY.
  @Get("internal/ping")
  @DocumentedRouteAuth({ doors: ["internal"] })
  ping() {
    return { pong: true };
  }

  // Guarded and documented separately, the same rule given to both. No security requirement: a key is answered
  // 403 DOOR_NOT_ALLOWED.
  @Post("system/shutdown")
  @HttpCode(200)
  @RouteAuth({ rights: ["system:::shutdown"], doors: ["hmac"] })
  @ApiRouteAuth({ rights: ["system:::shutdown"], doors: ["hmac"] })
  shutdown() {
    return { shutdown: "simulated" };
  }
}
```

`DocumentedRouteAuth(rule)` is `RouteAuth(rule)` plus `ApiRouteAuth(rule)`, `DocumentedRequireRights(...rights)` is
`RequireRights(...rights)` plus `ApiRouteAuth({ rights })`: a route cannot be guarded without being documented as
guarded. `addRouteAuthSecuritySchemes(builder)` (section 6) registers the one scheme the routes point at, `apiKey`
(the `X-Api-Key` header).

A route that documents its own 401, 403 or 503 keeps its model: the refusals of the rule are added to its description.
Put the documented decorator above the route's own response decorators (TypeScript applies a method's decorators from
the bottom up, so it runs last), where this holds on every version of `@nestjs/swagger`; below them, it holds from
`@nestjs/swagger` 11.3, which merges two answers of one status (before 11.3, the route's answer replaces the refusals
of the rule).

## 8) Refusals

The guard turns every refusal into `HttpException({ code, message }, status)`, so a caller reads a stable `code`:

| Status | Code                         | When                                                                                     |
| ------ | ---------------------------- | ---------------------------------------------------------------------------------------- |
| 401    | `API_KEY_MISSING`            | No key, no signature, not the internal door.                                             |
| 401    | `API_KEY_INVALID`            | Malformed, unknown, wrong, revoked, disabled, expired key, or an address it may not use. |
| 403    | `API_KEY_WITHOUT_ACCOUNT`    | The key's account is gone.                                                               |
| 403    | `ACCOUNT_RIGHT_MISSING`      | The key or its account lacks a right; the message names them, entry rights first.        |
| 503    | `ACCOUNT_RIGHTS_UNAVAILABLE` | The resolver answered null or threw; refused again without asking for `unreadableTtlMs`. |
| 401    | `SIGNATURE_INVALID`          | Bad signature, unknown client, replay, clock skew, expired credential, or no `hmac`.     |
| 403    | `SIGNATURE_REFUSED`          | The verifier refused it on its own terms (an address the credential may not use).        |
| 403    | `SIGNED_CLIENT_NOT_ALLOWED`  | A valid signature from a client id not in `allowedClientIds`.                            |
| 503    | `SIGNATURE_UNAVAILABLE`      | The signature could not be checked (its store does not answer).                          |
| 403    | `INTERNAL_ONLY`              | An `@InternalOnly()` route reached by a key or a signature.                              |
| 403    | `DOOR_NOT_ALLOWED`           | The route's `doors` do not open the door the call came through.                          |

Every reason a key fails is the same 401 on purpose: telling an unknown prefix from a wrong address hands a probe half
of a key. A key store that throws (the database is down) is not a refusal: the guard rethrows it and Nest answers 500,
or what the application's exception filter decides.

## 9) From boilerplate-nest-nuxt

| Before                                         | After                                                                          |
| ---------------------------------------------- | ------------------------------------------------------------------------------ |
| `@RequireApiKey(...rights)`                    | `@DocumentedRequireRights(...rights)`, or `@RequireRights(...rights)`          |
| `@RequireInternalCall()`                       | `@DocumentedRouteAuth({ doors: ["internal"] })`, or `@InternalOnly()`          |
| `ApiKeyService` + `parseKey` + `secretMatches` | An `ApiKeyStore` over the `api_keys` repository + `sha256PepperHasher(pepper)` |
| `AccountRightsClient` answering `{ rights }`   | A `KeyRightsResolver` answering `{ granted, account }`                         |
| `ApiKeyGuard` setting `request.internal`       | `isInternal` reading the internal listener's stamp                             |
| `request.apiKey`                               | `@CurrentCaller()` / `request.routeCaller`                                     |

`sha256PepperHasher` hashes exactly as the boilerplate did, so the keys already minted keep working. File by file:
[`boilerplate-nest-nuxt.md`](./boilerplate-nest-nuxt.md).

## 10) Production notes

- Config the application resolves and passes in: `API_KEY_PEPPER` (the same as the app that mints the keys),
  `API_KEY_ENTRY_RIGHTS`, `ACCOUNT_RIGHTS_URL`, `ACCOUNT_RIGHTS_TOKEN`, `HMAC_ALLOWED_CLIENT_IDS`, the HMAC store
  (`REDIS_URL`, `HMAC_NAMESPACE`, `HMAC_SECRET_TOKEN`), `PORT`, `INTERNAL_PORT`, `TRUST_PROXY`. The library reads none
  of them.
- `rawBody: true` is required as soon as a signed call carries a JSON or URL-encoded body; a route that takes a file
  closes the signed door (`doors: ["api-key", "internal"]`, section 6).
- `isInternal` must come from a stamp the internal listener sets, never from a header; the internal port is never
  published to a host.
- Keys and rights are read at every keyed call; give the resolver a timeout. A failed read is remembered for
  `unreadableTtlMs` (5000 ms by default) per account and key, so a service that is down is not hammered; a success
  clears it.
- A signed caller holds every right: keep `allowedClientIds` short and explicit.
- Changing `hashSecret` (to `hmacSha256PepperHasher`, say) invalidates every key minted with the previous hasher.
- Every provider and guard of the adapter uses an explicit `@Inject(...)`, and so does every example here: the
  injection works under tsc, swc, esbuild or tsx alike.
