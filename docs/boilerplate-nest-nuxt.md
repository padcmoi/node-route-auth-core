# Migrating boilerplate-nest-nuxt

`@naskot/node-route-auth-core` replaces the `api-key`, `account-rights` and `internal-call` parts of
`api/src/core/auth` in boilerplate-nest-nuxt. The codes and messages a console reads stay the same (one exception
below), the rights stay those of the manager app, and the keys already minted keep working: the hash is the same.
What the library adds is the signed-call door: a service of the platform listed by its client id, `svc_app`, opens
every route with every right.

Paths below are relative to `api/src` unless they start with `app_manager/`.

## The five rules in the boilerplate

Each rule is played end to end by the [POC](../poc/README.md), in the section named under it.

### 1. A route is protected by an API key or by a signed call: both doors open it

A route guarded by `@DocumentedRequireRights(...)` (the former `@RequireApiKey(...)`) keeps the default doors. A key
created in the manager app, sent in `X-Api-Key` to the published port (3000), opens it; so does a call signed by
`svc_app`. A call to the published port with neither is refused `401 API_KEY_MISSING`. The manager app itself still
calls through the internal port (3333) that the docker network alone reaches, without a key: the third door,
unchanged.

POC: section A, `GET /protected` with nothing, with a key, and signed by `svc_app`.

### 2. A route demands a right the key was not given: the key is refused, a signed call passes

The key's owner left that right unticked in the manager app: the key is refused `403 ACCOUNT_RIGHT_MISSING`, the
message naming the right. No right is read for `svc_app`: it passes.

POC: section B, `KEY_LESS` and `svc_app` on `POST /databases`.

### 3. A route demands a right the key was given: the key passes, and a signed call too

Ticked for the key and still held by its account, the right lets the key through; `svc_app` passes as everywhere.

POC: section C, `KEY_SAME` and `svc_app` on `POST /databases`.

### 4. Every key belongs to an account; a signed caller belongs to none and is root

- A key is created in the manager app by the signed-in account (`POST /api/keys`, behind `keys:::create-keys`), its
  owner from then on: `api_keys.createdBy`, which `TypeOrmApiKeyStore` hands the library as `ownerId` and the guard
  leaves on the caller as `accountId`.
- Deleting the account empties `createdBy` (`ON DELETE SET NULL`): the key stays and opens nothing,
  `403 API_KEY_WITHOUT_ACCOUNT`, before any right is read. The manager app ticks nothing more for it
  (`409 key_without_owner`).
- `svc_app` belongs to no account: `@CurrentCaller()` is `{ via: "hmac", clientId: "svc_app", fullAccess: true }`,
  with no `accountId`. It holds every right, `access` included, even one no account holds: a route that demands such a
  right refuses every key and still opens to `svc_app`.

POC: section D, `GET /me` for a key and for `svc_app`, `KEY_ORPHAN`, and `POST /system/shutdown`, a right no account
holds.

### 5. A key holds the rights of its account or fewer, never more

- In the manager app, a key is ticked among the rights its account holds (`grantableBy`), all of them when its
  creation names none: the same as its account, or fewer. A right the account does not hold is refused when ticked,
  `403 right_not_held`.
- At every keyed call, `AccountRightsClient` asks the manager app for both halves, `{ granted, account }`
  ([below](#what-the-manager-app-must-answer)), and the library keeps the rights of `granted` that `account` also
  holds: a grant of a right the account does not hold gives nothing, whatever the tables say. `access` is checked on
  `account`.
- When x-core takes a right from the account, the manager app's next answer leaves it out of `account`: every key of
  that account loses it at its very next call. The API keeps no answer, only a failed read, for 5 s, and that memo
  only refuses.
- The manager app also deletes a key's grant with its account's right (`api_key_rights` references `account_rights`,
  `ON DELETE CASCADE`): when the account gets the right back, its keys get it back only once their owner ticks it
  again. The POC's stand-in keeps what was ticked, so there the key gets it back with its account.

POC: section E, `KEY_MORE` ticked for a right bob does not hold, `KEY_LESS` and `KEY_SAME`, then a right taken from
alice and given back, both by `svc_app`.

Sections F and G prove the rest: a client id that verifies but is not listed (`other_app`) is refused
`403 SIGNED_CLIENT_NOT_ALLOWED`, a body changed after signing `401 SIGNATURE_INVALID` (hence `rawBody: true` in
`main.ts`), a wrong secret `401 API_KEY_INVALID`; an `@InternalOnly()` route refuses a key `403 INTERNAL_ONLY` and
answers the internal port.

## Dependency injection

The library stores nothing and reads no environment. The boilerplate hands it a key store, a rights resolver and a
signature verifier through `RouteAuthCoreModule` (`core/auth/route-auth/route-auth-core.module.ts`), a global module of
its own that registers `RouteAuthModule.forRootAsync(...)` once. `AppModule` imports it in place of the global
`ApiKeyModule` and `AccountRightsModule` it imported until now: `core/auth/api-key/`, `core/auth/account-rights/` and
`core/auth/internal-call/` are gone (the rights client and its constants moved to `route-auth/`), and `core/auth`
keeps `hmac/` and `route-auth/`.

| The library needs                         | Option           | Provider                                                                             | Provided and exported by                         |
| ----------------------------------------- | ---------------- | ------------------------------------------------------------------------------------ | ------------------------------------------------ |
| A key store, `ApiKeyStore`                | `apiKeys.store`  | `TypeOrmApiKeyStore`, over the `api_keys` repository                                 | `RouteAuthProvidersModule`, private to that file |
| A rights resolver, `KeyRightsResolver`    | `apiKeys.rights` | `ManagerKeyRightsResolver`, which asks the manager app through `AccountRightsClient` | `RouteAuthProvidersModule`                       |
| A signature verifier, `SignatureVerifier` | `hmac.verifier`  | `HmacService.httpAuth`, over the `<app>-hmac` register of the persistent Redis       | `HmacModule`                                     |

The other options are plain values the factory builds: `hashSecret` from `API_KEY_PEPPER` and `allowedClientIds` from
`HMAC_ALLOWED_CLIENT_IDS` (`svc_app` while the variable is not set), both read by `buildRouteAuthOptions()`
(`core/auth/route-auth/route-auth.options.ts`), `entryRights: ["access"]`, written in the factory, and `isInternal`,
which reads the stamp of the internal listener.

```ts
// core/auth/route-auth/route-auth-core.module.ts
import { Global, Module } from "@nestjs/common";
import { TypeOrmModule } from "@nestjs/typeorm";
import { sha256PepperHasher } from "@naskot/node-route-auth-core";
import { RouteAuthModule } from "@naskot/node-route-auth-core/nestjs";
import type { RouteAuthNestOptions } from "@naskot/node-route-auth-core/nestjs";
import type { HttpRequestLike } from "../../../common/http/http-request.js";
import { ApiKeyEntity } from "../../database/mariadb/entities/api-keys/api-key.entity.js";
import { AppSsoAccountEntity } from "../../database/mariadb/entities/app-sso/app-sso-account.entity.js";
import { HmacModule } from "../hmac/hmac.module.js";
import { HmacService } from "../hmac/hmac.service.js";
import { AccountRightsClient } from "./account-rights.client.js";
import { TypeOrmApiKeyStore } from "./api-key.store.js";
import { ManagerKeyRightsResolver } from "./key-rights.resolver.js";
import { buildRouteAuthOptions } from "./route-auth.options.js";

// What the key door reads: the keys the manager app writes, and the rights it answers for them. Its own module, so
// that the factory below can import it. The accounts are loaded beside the keys: a key points at the account that
// created it, and TypeORM maps no key without that account's entity.
@Module({
  imports: [TypeOrmModule.forFeature([ApiKeyEntity, AppSsoAccountEntity])],
  providers: [TypeOrmApiKeyStore, AccountRightsClient, ManagerKeyRightsResolver],
  exports: [TypeOrmApiKeyStore, AccountRightsClient, ManagerKeyRightsResolver],
})
class RouteAuthProvidersModule {}

// The way in, for every route: an API key, held to what was ticked for it within what its account holds now, or a
// call signed by an accepted client id, which holds every right and belongs to no account. Through the internal port,
// which the docker network alone reaches, a call that presents neither is the manager app's; a key presented there is
// checked all the same. Global, like the library's module it registers: any module reaches the guard and the providers
// of the key door without importing anything.
@Global()
@Module({
  imports: [
    RouteAuthProvidersModule,
    RouteAuthModule.forRootAsync({
      imports: [RouteAuthProvidersModule, HmacModule],
      inject: [TypeOrmApiKeyStore, ManagerKeyRightsResolver, HmacService],
      useFactory: (store: TypeOrmApiKeyStore, rights: ManagerKeyRightsResolver, hmac: HmacService) => {
        const options = buildRouteAuthOptions();

        return {
          apiKeys: {
            store,
            // The hash the manager app mints its keys with: the keys already minted keep working.
            hashSecret: sha256PepperHasher(options.pepper),
            rights,
            // x-core's entry right, demanded of the account on every keyed call: without it, its keys open nothing.
            entryRights: ["access"],
          },
          // Verified over the register x-core propagates the credentials of the platform into.
          hmac: { verifier: hmac.httpAuth, allowedClientIds: options.allowedClientIds },
          // Stamped by the listener of the internal port alone: nothing a caller sends can set it.
          isInternal: (request: HttpRequestLike) => request.arrivedInside === true,
        } satisfies RouteAuthNestOptions;
      },
    }),
  ],
  exports: [RouteAuthProvidersModule],
})
export class RouteAuthCoreModule {}
```

`HmacModule` is unchanged: it provides `HmacService` and `HmacPropagationService` and exports `HmacService`.
`RabbitMqModule` imports it too; Nest builds a module once, so both share one `HmacService` and one Redis client.

```ts
// app.module.ts
import { Module } from "@nestjs/common";
import { ApiModule } from "./api/api.module.js";
import { AuditModule } from "./core/audit/audit.module.js";
import { RouteAuthCoreModule } from "./core/auth/route-auth/route-auth-core.module.js";
import { DatabaseModule } from "./core/database/database.module.js";
import { RabbitMqModule } from "./core/rabbitmq/rabbitmq.module.js";
import { StorageModule } from "./core/storage/storage.module.js";
import { TlsModule } from "./core/tls/tls.module.js";
import { DelayedTasksModule } from "./jobs/delayed-task/delayed-tasks.module.js";

@Module({
  imports: [
    DatabaseModule,
    TlsModule,
    StorageModule,
    RabbitMqModule,
    DelayedTasksModule,
    RouteAuthCoreModule,
    AuditModule,
    ApiModule,
  ],
})
export class AppModule {}
```

In return `RouteAuthModule` is global, and provides and exports `RouteAuthGuard`, `RouteAuthService`, `ROUTE_AUTH`
(the core) and `ROUTE_AUTH_NEST_OPTIONS`; `RouteAuthCoreModule`, global too, exports the providers of the key door. A
feature module such as `ApiModule` imports nothing to put `@DocumentedRouteAuth(...)` or `@DocumentedRequireRights(...)`
on its routes, and a provider that checks a request itself, against a rule decided at run time, injects
`RouteAuthService` (see [`nestjs.md`](./nestjs.md)).

## File by file

### `core/auth/api-key/`

| File                             | Becomes                                                                                                                                                                                                                                                                                                                                                                                 |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `api-key.service.ts`             | `core/auth/route-auth/api-key.store.ts`: `TypeOrmApiKeyStore`, the `ApiKeyStore` over the `api_keys` repository (below). Parsing, the constant-time comparison, revoked, disabled, expired and the IP allow-list move to the library, same order, same single `API_KEY_INVALID`.                                                                                                        |
| `api-key.hash.ts`                | Deleted. `parseKey` -> `parseApiKey`; `hashSecret(secret, pepper)` -> `sha256PepperHasher(pepper)(secret)`, byte for byte the same `sha256(pepper + ":" + secret)` hex, so no key is re-minted; `secretMatches` -> the library's `secretMatches(secret, expectedHash, hashSecret)` (arguments in another order).                                                                        |
| `api-key.options.ts`             | Deleted: `buildRouteAuthOptions()` (`core/auth/route-auth/route-auth.options.ts`) reads `API_KEY_PEPPER` in its place, for the hasher and for the token of the rights call.                                                                                                                                                                                                             |
| `api-key.guard.ts`               | Deleted: `RouteAuthGuard` (`@naskot/node-route-auth-core/nestjs`).                                                                                                                                                                                                                                                                                                                      |
| `api-key.types.ts`               | Deleted: `ResolvedApiKey` -> `ApiKeyRecord` for the store, `ApiKeyCaller` on the request.                                                                                                                                                                                                                                                                                               |
| `api-key.module.ts`              | Deleted: `RouteAuthCoreModule` provides the store ([dependency injection](#dependency-injection)).                                                                                                                                                                                                                                                                                      |
| `require-api-key.decorator.ts`   | Deleted: `@RequireApiKey(...rights)` -> `@DocumentedRouteAuth(rule?)` or `@DocumentedRequireRights(...rights)` of `core/auth/route-auth/route-auth.openapi.ts`, the guard and its documentation in one decorator as before; `@RequireRights(...rights)` where no documentation is wanted. `API_KEY_SECURITY` -> `API_KEY_SCHEME` (`@naskot/node-route-auth-core`), the same `"apiKey"`. |
| `*.spec.ts` of the deleted files | Deleted with them: the library's tests cover that behaviour. `api-key.options.spec.ts` goes with its file: `core/auth/route-auth/route-auth.options.spec.ts` reads the pepper and the client ids in its place. `core/auth/route-auth/api-key.store.spec.ts` covers the row-to-record mapping.                                                                                           |

```ts
// core/auth/route-auth/api-key.store.ts
import { Injectable } from "@nestjs/common";
import { InjectRepository } from "@nestjs/typeorm";
import type { ApiKeyRecord, ApiKeyStore } from "@naskot/node-route-auth-core";
import { Repository } from "typeorm";
import { ApiKeyEntity } from "../../database/mariadb/entities/api-keys/api-key.entity.js";

// What the library reads of a key, in the table the manager app writes, and nothing else: judging it (the secret,
// revoked, disabled, expired, the allowed addresses, the owner) is the library's. Read in the base at every call, never
// from a memory: a key revoked, disabled, rotated or expired, an allow-list or an owner changed, bite at the very next
// call.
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
      // The account that created the key, emptied when that account is deleted: such a key opens nothing.
      ownerId: row.createdBy,
      revokedAt: row.revokedAt,
      disabledAt: row.disabledAt,
      expiresAt: row.expiresAt,
    } satisfies ApiKeyRecord;
  }
}
```

### `core/auth/account-rights/`

| File                          | Becomes                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `account-rights.client.ts`    | Moved to `core/auth/route-auth/`, `rightsOf(accountId, apiKeyId)`, URL, token, 5 s timeout and logs kept; `ManagerKeyRightsResolver` (`key-rights.resolver.ts`) implements `KeyRightsResolver` over it. It reads `{ granted, account }`, or `rights` for both halves from a manager app that answers `{ rights }` alone ([below](#what-the-manager-app-must-answer)); any other status or shape answers null (a throw would read as null too). |
| `account-rights.service.ts`   | Deleted. The intersection, the entry right, the refusal messages and the memo of unreadable rights are the library's: same codes, same messages, same memo (`accountId:keyId`, 5 s, 5000 entries, oldest dropped). `UNREADABLE_TTL_SECONDS = 5` -> `unreadableTtlMs` left at its default 5000.                                                                                                                                                 |
| `account-rights.guard.ts`     | Deleted: the authorize step of `RouteAuthGuard`. `DemandedRights` -> the rule the decorators write under `ROUTE_RULE_METADATA`; `keyAccountOf` -> the `ApiKeyCaller`.                                                                                                                                                                                                                                                                          |
| `account-rights.constants.ts` | Moved to `core/auth/route-auth/`: `AccountRight` and `ACCOUNT_RIGHTS` (the e2e sweep). `ENTRY_RIGHT = "access"` goes with the service: the factory writes `entryRights: ["access"]`.                                                                                                                                                                                                                                                           |
| `account-rights.openapi.ts`   | Deleted: `ApiKeyAuthDoc` (`core/auth/route-auth/route-auth.openapi.ts`) names the route's rights under its 403 `ACCOUNT_RIGHT_MISSING` and documents the 503 `ACCOUNT_RIGHTS_UNAVAILABLE`, for the API key alone; a route that closes the key door documents its 403 `INTERNAL_ONLY` alone.                                                                                                                                                    |
| `account-rights.module.ts`    | Deleted: `RouteAuthCoreModule` provides `AccountRightsClient` beside the store and the resolver, and the e2e support replaces it with `overrideProvider`.                                                                                                                                                                                                                                                                                      |
| `*.spec.ts`                   | `account-rights.client.spec.ts` moves with its file and follows the new shape; the guard, service and openapi specs are deleted with their files.                                                                                                                                                                                                                                                                                              |

The parts of `account-rights.client.ts` that change; `MANAGER_BASE`, `TOKEN_MESSAGE`, `TIMEOUT_MS`, `describe` and
`accountRightsTokenOf` stay:

```ts
import type { KeyRights } from "@naskot/node-route-auth-core";
import { buildRouteAuthOptions } from "./route-auth.options.js";

// A list of rights, or null for anything else.
function rightsListOf(value: unknown) {
  if (!Array.isArray(value)) return null;

  const list: unknown[] = value;
  return list.every((right) => typeof right === "string") ? list : null;
}

// Both halves a 200 carries, or null for a body of any other shape. A manager app that predates them answers only
// what the key may do, `rights`, which then stands for both: the library keeps the same rights.
function keyRightsIn(body: unknown) {
  if (typeof body !== "object" || body === null) return null;

  const granted: unknown = Reflect.get(body, "granted");
  const account: unknown = Reflect.get(body, "account");
  if (granted === undefined && account === undefined) {
    const rights: unknown = Reflect.get(body, "rights");
    const held = rightsListOf(rights);
    return held === null ? null : ({ granted: held, account: held } satisfies KeyRights);
  }

  const grantedList = rightsListOf(granted);
  const accountList = rightsListOf(account);
  if (grantedList === null || accountList === null) return null;

  return { granted: grantedList, account: accountList } satisfies KeyRights;
}

@Injectable()
export class AccountRightsClient {
  private readonly logger = new Logger(AccountRightsClient.name);
  private readonly token = accountRightsTokenOf(buildRouteAuthOptions().pepper);

  // What the manager app says of a key: the actions ticked for it, and the actions its account holds now, or null
  // when that could not be read. An account it does not know, or one that may not enter this application at all,
  // holds nothing: an empty list, which is an answer.
  //
  // It never throws, and never answers "everything". A refusal, a network failure, a timeout and a body of
  // another shape all read as null, which the library turns into a refusal of its own.
  async rightsOf(accountId: string, apiKeyId: string) {
    const query = `accountId=${encodeURIComponent(accountId)}&apiKeyId=${encodeURIComponent(apiKeyId)}`;
    try {
      const answer = await fetch(`${MANAGER_BASE}/account-rights?${query}`, {
        headers: { "x-internal-token": this.token },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (answer.status !== 200) {
        this.logger.error(`The manager app answered ${answer.status} for the rights of ${accountId}`);
        return null;
      }

      // `json()` answers `any`: narrowed here, so that another shape is no answer rather than a list nobody checked.
      const body: unknown = await answer.json();
      const rights = keyRightsIn(body);
      if (rights === null) this.logger.error(`The manager app answered the rights of ${accountId} in another shape`);

      return rights;
    } catch (error) {
      this.logger.error(`The rights of ${accountId} could not be read from the manager app: ${describe(error)}`);
      return null;
    }
  }
}
```

And the resolver the library is handed:

```ts
// core/auth/route-auth/key-rights.resolver.ts
import { Injectable } from "@nestjs/common";
import type { KeyRightsResolver } from "@naskot/node-route-auth-core";
import { AccountRightsClient } from "./account-rights.client.js";

// The rights of a key as the library asks for them, read from the manager app at every keyed call. Null stays null:
// the library then refuses the call, it never lets it through.
@Injectable()
export class ManagerKeyRightsResolver implements KeyRightsResolver {
  constructor(private readonly client: AccountRightsClient) {}

  rightsOf({ keyId, accountId }: { keyId: string; accountId: string }) {
    return this.client.rightsOf(accountId, keyId);
  }
}
```

### `core/auth/internal-call/`

| File                                 | Becomes                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `internal-call.guard.ts`             | Deleted: `authorize` with `doors: ["internal"]` answers the same 403 `INTERNAL_ONLY`, same message.                                                                                                                                                                                                                                                |
| `require-internal-call.decorator.ts` | Deleted: `@RequireInternalCall()` -> `@DocumentedRouteAuth({ doors: ["internal"] })` of `core/auth/route-auth/route-auth.openapi.ts`, or `@InternalOnly()` without documentation. As before, a key presented through the internal port is checked first (401 when wrong), then refused 403 `INTERNAL_ONLY`; a signed call is refused the same way. |
| `internal-call.guard.spec.ts`        | Deleted with it.                                                                                                                                                                                                                                                                                                                                   |

### `core/auth/hmac/`

Unchanged. `HmacService.httpAuth` is the result of `initializeHmacHttpAuth(...)` on the `<app>-hmac` namespace, the
register x-core propagates the credentials of the platform into, and satisfies `SignatureVerifier` as it is: it is
the verifier of the signed-call door. `RouteAuthCoreModule`'s factory imports `HmacModule` and injects `HmacService`.

### `core/auth/route-auth/`

| File                                                      | What it holds                                                                                                                                       |
| --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `route-auth-core.module.ts`                               | `RouteAuthCoreModule`, global, and `RouteAuthProvidersModule` ([dependency injection](#dependency-injection)).                                      |
| `route-auth.options.ts`                                   | `buildRouteAuthOptions()`: the pepper and the accepted client ids (below).                                                                          |
| `api-key.store.ts`                                        | `TypeOrmApiKeyStore` ([above](#coreauthapi-key)).                                                                                                   |
| `account-rights.client.ts`, `account-rights.constants.ts` | Moved from `core/auth/account-rights/` ([above](#coreauthaccount-rights)).                                                                          |
| `key-rights.resolver.ts`                                  | `ManagerKeyRightsResolver`, the `KeyRightsResolver` over `AccountRightsClient` ([above](#coreauthaccount-rights)).                                  |
| `route-auth.openapi.ts`                                   | `ApiKeyAuthDoc`, `DocumentedRouteAuth` and `DocumentedRequireRights`: the library's guard and the documentation of the API key alone, written here. |
| `*.spec.ts`                                               | One beside each file but `account-rights.constants.ts` and `route-auth.openapi.ts`.                                                                 |

`ApiKeyAuthDoc` writes its 401, 403 and 503 without a model: on a route that documents its own 401, 403 or 503 with
one, write `@DocumentedRouteAuth(...)` or `@DocumentedRequireRights(...)` below the route's own response decorators,
or the route's model is dropped.

`route-auth.options.ts` reads the pepper and the accepted client ids; the library itself never reads the environment.

```ts
// What the route auth reads of the environment: the library itself reads none of it.
//
// The pepper is shared with the manager app, which mints the keys: both hash a secret the same way, and the token of
// the rights call is drawn from it. A signed caller holds every right of this API and belongs to no account, so the
// client ids a signed call is accepted from are listed on purpose: svc_app while the variable is not set at all (the
// dev stack sets none), and none, every signed call refused, when it is set empty.
export function buildRouteAuthOptions(env: NodeJS.ProcessEnv = process.env) {
  const allowedClientIds = (env.HMAC_ALLOWED_CLIENT_IDS ?? "svc_app")
    .split(",")
    .map((clientId) => clientId.trim())
    .filter((clientId) => clientId.length > 0);

  return { pepper: env.API_KEY_PEPPER ?? "", allowedClientIds };
}
```

`.env.sample` gains, beside `API_KEY_PEPPER`:

```
# The client ids an HMAC signed call is accepted from, comma separated. Each one holds
# every right of the API, with no account behind it. Left empty, every signed call is refused.
HMAC_ALLOWED_CLIENT_IDS=svc_app
```

A call signed by any other credential of the register verifies, then is refused `403 SIGNED_CLIENT_NOT_ALLOWED`, as
`other_app` is in the POC. Not set at all, the variable stands for `svc_app`; set empty, it refuses every signed call.

### Outside `core/auth`

| File                                                | Change                                                                                                                                                                                                                                                                                                                                                                     |
| --------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `main.ts`                                           | `NestFactory.create(AppModule, adapter, { httpsOptions: {...}, rawBody: true })`: a signature covers the body bytes as received, and Nest keeps them on `request.rawBody` for both ports, for a JSON or urlencoded body only: a multipart upload is verified as if the call had none, so a route that takes a file is guarded `doors: ["api-key", "internal"]`.            |
| `config/http.setup.ts`                              | Unchanged: `internalListenerOf` still stamps `arrivedInside`, which `isInternal` reads; `stampArrival` stays.                                                                                                                                                                                                                                                              |
| `config/openapi.setup.ts`                           | `.addApiKey({...}, API_KEY_SECURITY)` -> `.addApiKey(routeAuthSecuritySchemes().apiKey, API_KEY_SCHEME)`, both from `@naskot/node-route-auth-core`: the `apiKey` scheme alone, same name, same `X-Api-Key` (Authorize keeps the key across reloads), with the library's description. A call cannot be signed from Swagger UI: the signed call is accepted, not documented. |
| `common/http/http-request.ts`                       | `apiKey?: ResolvedApiKey` and `internal?: boolean` -> `routeCaller?: RouteCaller` (set by `RouteAuthGuard`); add `rawBody?: string \| Uint8Array`. `arrivedAt`, `arrivedInside`, `clientIpOf`, `routeOf`, `headerOf` stay. The interface then satisfies `NestHttpRequest` as it is.                                                                                        |
| `core/audit/audit.entry.ts`                         | Reads `request.routeCaller` instead of `request.apiKey` and `request.internal`, and writes a signed caller under `hmac:<clientId>` (`SIGNED_CALLER_PREFIX`): a client id is never read as the name of a key (below).                                                                                                                                                       |
| `core/audit/audit.service.ts`                       | Skips a row from an internal address only when it names neither a key nor a signer: `entry.apiKeyId === null && !entry.keyName.startsWith(SIGNED_CALLER_PREFIX) && isInternalAddress(entry.clientIp)`.                                                                                                                                                                     |
| `api/api.controller.ts`, `api/v1/app.controller.ts` | `@RequireApiKey()` -> `@DocumentedRouteAuth()` of `core/auth/route-auth/route-auth.openapi.ts`.                                                                                                                                                                                                                                                                            |
| `app.module.ts`                                     | `ApiKeyModule`, `AccountRightsModule` -> `RouteAuthCoreModule` ([dependency injection](#dependency-injection)).                                                                                                                                                                                                                                                            |
| `app.module.spec.ts`                                | Follows `AppModule`: the `ApiKeyModule` and `AccountRightsModule` imports and expected entries go, and the expected list holds `RouteAuthCoreModule` between `DelayedTasksModule` and `AuditModule`.                                                                                                                                                                       |
| `../test/support/api-app.ts`                        | Compiles the real `RouteAuthCoreModule` over stand-ins, with `rawBody: true` (below).                                                                                                                                                                                                                                                                                      |

```ts
// What the name of a signed call starts with: a client id is never read as the name of a key.
export const SIGNED_CALLER_PREFIX = "hmac:";

// The name a trail row is written under: the key's, the signing client's, or the internal door's.
function callerNameOf(caller: RouteCaller | undefined) {
  if (caller === undefined) return "";
  if (caller.via === "api-key") return caller.keyName;
  if (caller.via === "hmac") return `${SIGNED_CALLER_PREFIX}${caller.clientId}`;
  return INTERNAL_CALL_NAME;
}

// In auditEntryFor:
//   apiKeyId: request.routeCaller?.via === "api-key" ? request.routeCaller.keyId : null,
//   keyName: callerNameOf(request.routeCaller),
```

The e2e support compiles the real `RouteAuthCoreModule`, under `API_KEY_PEPPER` and `HMAC_ALLOWED_CLIENT_IDS` set by
`vi.stubEnv` for the compilation (`test-pepper`, `svc_app`). Its keys are stored as the manager app mints them,
`sha256(TEST_PEPPER + ":" + secret)`, the bytes `sha256PepperHasher` hashes. There is no `FakeApiKeyModule` and no
module of fake rights: `overrideProvider` replaces the `ApiKeyEntity` repository (in memory), the `AppSsoAccountEntity`
one (an empty stand-in), `AccountRightsClient`, `HmacService` (`{ httpAuth }` over an `initializeHmacHttpAuth` register
on an in-memory Redis, holding a credential for `svc_app` and one for `other_app`) and `HmacPropagationService`. The
fake client answers `{ granted: [...ACCOUNT_RIGHTS], account: ["access", ...ACCOUNT_RIGHTS] }` until a test narrows,
shuts or breaks an account, so the sweep still holds the whole list. The application is created with `rawBody: true`,
and the tests sign their calls with the `sign()` the support returns: the signed door is played end to end.

## What the manager app must answer

`GET http://app_manager:3000/api/internal/account-rights?accountId=<id>&apiKeyId=<id>`, called by the API through
the docker network with `x-internal-token` (HMAC-SHA256 of `boilerplate-nest-nuxt:account-rights` keyed by
`API_KEY_PEPPER`), unchanged. Its answer keeps `rights`, what the manager app computed until now, and adds the two
halves the library intersects itself:

```json
{ "rights": ["access", "orders:::read"], "granted": ["orders:::read"], "account": ["access", "orders:::read", "orders:::write"] }
```

- `account`: what the account holds now on this console's resource, `access` included: `readAccountRights(accountId)`
  as today (read from the directory and written down). An account that lost `access`, or that may no longer sign in,
  holds `[]`: the API refuses its keys with `ACCOUNT_RIGHT_MISSING` naming `access`, as before.
- `granted`: what was ticked for that key of that account, the same `api_key_rights` join on
  `api_keys.createdBy = accountId`, unfiltered. An unknown key, or a key of another account, is `[]`.
- `rights`: `access` first, then the rights of `granted` that `account` holds; `[]` when `account` does not hold
  `access`. It is kept for an API that reads it alone.
- The API reads `granted` and `account`, and leaves `rights` aside when they are there. From a manager app that
  answers `rights` alone, one that predates the halves, `AccountRightsClient` takes `rights` for both halves: the key
  keeps the same rights, since `rights` already lies within its account. The two sides need not ship together.
- Unchanged: 401 for a wrong token, 400 for a missing parameter, 503 when the directory could not be read. Every
  answer but a 200 of one of these two shapes reads as unreadable on the API's side: 503 `ACCOUNT_RIGHTS_UNAVAILABLE`.

In `app_manager/server/utils/key-rights.ts`, `rightsOfKey` answers the three lists:

```ts
// What a key may do now, as the API asks before each keyed call, and the two halves it is drawn from: what the
// account holds now (nothing at all without the entry right), and what was ticked for that key of that account. The
// API keeps the second within the first; `rights` is that drawn here, the entry right first, for an API that reads it
// alone. Read from the directory every time, never from a memory.
export async function rightsOfKey(accountId: string, apiKeyId: string) {
  // Read first: the actions the account lost are deleted, with the grants of its keys on them.
  const account = await readAccountRights(accountId);

  // The grant must belong to that account's key: a key id paired with another account answers nothing.
  const granted = actionsOf(
    await dbSelect<ActionRow>(
      `SELECT g.action FROM api_key_rights g
       JOIN api_keys k ON k.id = g.apiKeyId AND k.createdBy = g.accountId
       WHERE g.apiKeyId = ? AND g.accountId = ?`,
      [apiKeyId, accountId]
    )
  );

  const rights = account.includes(ENTRY_ACTION) ? [ENTRY_ACTION, ...granted.filter((action) => account.includes(action))] : [];
  return { rights, granted, account };
}
```

In `app_manager/server/api/internal/account-rights.get.ts`, the handler returns what `rightsOfKey` answers as it is,
instead of wrapping it in `{ rights }`.

## What changes for a caller

- **Signed calls.** A request signed by a credential whose client id is listed in `HMAC_ALLOWED_CLIENT_IDS`
  (`svc_app` while the variable is not set) opens every route that keeps the default doors, with every right and no
  account. A route closes it with `doors`.
- **`API_KEY_MISSING`** keeps its code; its message becomes `Missing API key or signed call`.
- **The access trail.** `RouteAuthGuard` sets `request.routeCaller` as soon as the caller is known, before the route's
  rule is checked: a keyed call refused at that check (`ACCOUNT_RIGHT_MISSING`, `ACCOUNT_RIGHTS_UNAVAILABLE`,
  `INTERNAL_ONLY`) is written with the key's id and name, as `ApiKeyGuard` wrote it. A key whose account is gone
  (`API_KEY_WITHOUT_ACCOUNT`) is refused before the library has a caller: its row is now written without the key's id
  and name, where `ApiKeyGuard` had put them on the request first.
- **`audit.service.ts`** still skips a row from an internal address that names neither a key nor a signer: the manager
  app through the internal port, the check at the end of a deployment, a key or a signature refused before the
  library had a caller. A signed call that verifies, from a listed client id, is always written, under
  `hmac:<clientId>`, wherever it comes from, a neighbour through the gateway of the docker network included, and even
  when the route's rule then refuses it.
- **Swagger.** The doc shows the API key alone: `apiKey`, with the library's description, is the one scheme under
  Authorize and the one security requirement of a route that takes a key, and the rights of a route are named under
  its 403 instead of in an extra paragraph of its description. A signed call is accepted and not documented: it cannot
  be made from Swagger UI.
