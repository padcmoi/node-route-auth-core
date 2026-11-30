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
  owner from then on: `api_keys.createdBy`, which `ApiKeyStoreService` hands the library as `ownerId` and the guard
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
signature verifier, each provided by a module of its own, and registers `RouteAuthModule.forRootAsync(...)` once, in
`AppModule`, in place of the global `ApiKeyModule` and `AccountRightsModule` it imported until now.

| The library needs                         | Option           | Provider                                                                       | Provided and exported by |
| ----------------------------------------- | ---------------- | ------------------------------------------------------------------------------ | ------------------------ |
| A key store, `ApiKeyStore`                | `apiKeys.store`  | `ApiKeyStoreService`, over the `api_keys` repository                           | `ApiKeyModule`           |
| A rights resolver, `KeyRightsResolver`    | `apiKeys.rights` | `AccountRightsClient`, asking the manager app                                  | `AccountRightsModule`    |
| A signature verifier, `SignatureVerifier` | `hmac.verifier`  | `HmacService.httpAuth`, over the `<app>-hmac` register of the persistent Redis | `HmacModule`             |

The other options are plain values the factory builds: `hashSecret` from `API_KEY_PEPPER`, `entryRights` (`access`),
`allowedClientIds` from `NEST_HMAC_ALLOWED_CLIENT_IDS` (`svc_app`), and `isInternal`, which reads the stamp of the
internal listener.

`ApiKeyModule` and `AccountRightsModule` are no longer global: nothing but that factory injects what they provide.

```ts
// core/auth/api-key/api-key.module.ts
import { Module } from "@nestjs/common";
import { TypeOrmModule } from "@nestjs/typeorm";
import { ApiKeyEntity } from "../../database/mariadb/entities/api-keys/api-key.entity.js";
import { AppSsoAccountEntity } from "../../database/mariadb/entities/app-sso/app-sso-account.entity.js";
import { ApiKeyStoreService } from "./api-key.store.js";

// The key store, for RouteAuthModule. The accounts are loaded beside the keys: a key points at the account that
// created it.
@Module({
  imports: [TypeOrmModule.forFeature([ApiKeyEntity, AppSsoAccountEntity])],
  providers: [ApiKeyStoreService],
  exports: [ApiKeyStoreService],
})
export class ApiKeyModule {}
```

```ts
// core/auth/account-rights/account-rights.module.ts
import { Module } from "@nestjs/common";
import { AccountRightsClient } from "./account-rights.client.js";

// The rights resolver, for RouteAuthModule and for the tests that replace it.
@Module({
  providers: [AccountRightsClient],
  exports: [AccountRightsClient],
})
export class AccountRightsModule {}
```

`HmacModule` is unchanged: it provides `HmacService` and `HmacPropagationService` and exports `HmacService`.
`RabbitMqModule` imports it too; Nest builds a module once, so both share one `HmacService` and one Redis client.

```ts
// app.module.ts
import { Module } from "@nestjs/common";
import { sha256PepperHasher } from "@naskot/node-route-auth-core";
import { RouteAuthModule } from "@naskot/node-route-auth-core/nestjs";
import type { RouteAuthNestOptions } from "@naskot/node-route-auth-core/nestjs";
import { ApiModule } from "./api/api.module.js";
import { AuditModule } from "./core/audit/audit.module.js";
import { AccountRightsClient } from "./core/auth/account-rights/account-rights.client.js";
import { ENTRY_RIGHT } from "./core/auth/account-rights/account-rights.constants.js";
import { AccountRightsModule } from "./core/auth/account-rights/account-rights.module.js";
import { ApiKeyModule } from "./core/auth/api-key/api-key.module.js";
import { buildApiKeyOptions } from "./core/auth/api-key/api-key.options.js";
import { ApiKeyStoreService } from "./core/auth/api-key/api-key.store.js";
import { HmacModule } from "./core/auth/hmac/hmac.module.js";
import { HmacService } from "./core/auth/hmac/hmac.service.js";
import { buildRouteAuthOptions } from "./core/auth/route-auth/route-auth.options.js";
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
    // Global, in place of ApiKeyModule and AccountRightsModule: the decorators of every controller find the guard.
    RouteAuthModule.forRootAsync({
      imports: [ApiKeyModule, AccountRightsModule, HmacModule],
      inject: [ApiKeyStoreService, AccountRightsClient, HmacService],
      useFactory: (store: ApiKeyStoreService, rights: AccountRightsClient, hmac: HmacService) =>
        ({
          apiKeys: {
            store,
            // The hash the manager app mints its keys with: the keys already minted keep working.
            hashSecret: sha256PepperHasher(buildApiKeyOptions().pepper),
            rights,
            // Held by the account on every keyed call, whatever the route demands.
            entryRights: [ENTRY_RIGHT],
          },
          // svc_app: every right, and no account behind it.
          hmac: { verifier: hmac.httpAuth, allowedClientIds: buildRouteAuthOptions().allowedClientIds },
          // Stamped by the listener of the internal port alone: nothing a caller sends can set it.
          isInternal: (request) => Reflect.get(request, "arrivedInside") === true,
        }) satisfies RouteAuthNestOptions,
    }),
    AuditModule,
    ApiModule,
  ],
})
export class AppModule {}
```

In return `RouteAuthModule` is global, and provides and exports `RouteAuthGuard`, `RouteAuthService`, `ROUTE_AUTH`
(the core) and `ROUTE_AUTH_NEST_OPTIONS`. A feature module such as `ApiModule` imports nothing to put
`@DocumentedRequireRights(...)` on its routes, and a provider that checks a request itself, against a rule decided at
run time, injects `RouteAuthService` (see [`nestjs.md`](./nestjs.md)).

## File by file

### `core/auth/api-key/`

| File                             | Becomes                                                                                                                                                                                                                                                                                                               |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `api-key.service.ts`             | `api-key.store.ts`: `ApiKeyStoreService`, the `ApiKeyStore` over the `api_keys` repository (below). Parsing, the constant-time comparison, revoked, disabled, expired and the IP allow-list move to the library, same order, same single `API_KEY_INVALID`.                                                           |
| `api-key.hash.ts`                | Deleted. `parseKey` -> `parseApiKey`; `hashSecret(secret, pepper)` -> `sha256PepperHasher(pepper)(secret)`, byte for byte the same `sha256(pepper + ":" + secret)` hex, so no key is re-minted; `secretMatches` -> the library's `secretMatches(secret, expectedHash, hashSecret)` (arguments in another order).      |
| `api-key.options.ts`             | Kept: `buildApiKeyOptions()` still reads `API_KEY_PEPPER`, for the hasher and for the token of the rights call.                                                                                                                                                                                                       |
| `api-key.guard.ts`               | Deleted: `RouteAuthGuard` (`@naskot/node-route-auth-core/nestjs`).                                                                                                                                                                                                                                                    |
| `api-key.types.ts`               | Deleted: `ResolvedApiKey` -> `ApiKeyRecord` for the store, `ApiKeyCaller` on the request.                                                                                                                                                                                                                             |
| `api-key.module.ts`              | Kept, no longer global: provides and exports `ApiKeyStoreService` alone ([dependency injection](#dependency-injection)).                                                                                                                                                                                              |
| `require-api-key.decorator.ts`   | Deleted: `@RequireApiKey(...rights)` -> `@DocumentedRequireRights(...rights)` (`@naskot/node-route-auth-core/nestjs/swagger`), the guard and its documentation in one decorator as before; `@RequireRights(...rights)` where no documentation is wanted. `API_KEY_SECURITY` -> `API_KEY_SCHEME`, the same `"apiKey"`. |
| `*.spec.ts` of the deleted files | Deleted with them: the library's tests cover that behaviour. `api-key.options.spec.ts` stays; `api-key.store.spec.ts` covers the row-to-record mapping.                                                                                                                                                               |

```ts
// core/auth/api-key/api-key.store.ts
import { Injectable } from "@nestjs/common";
import { InjectRepository } from "@nestjs/typeorm";
import type { ApiKeyRecord, ApiKeyStore } from "@naskot/node-route-auth-core";
import { Repository } from "typeorm";
import { ApiKeyEntity } from "../../database/mariadb/entities/api-keys/api-key.entity.js";

// What the library reads of a key, in the table the manager app writes: at every call, never from a memory.
@Injectable()
export class ApiKeyStoreService implements ApiKeyStore {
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
      // The account that created the key in the manager app, emptied when that account is deleted.
      ownerId: row.createdBy,
      revokedAt: row.revokedAt,
      disabledAt: row.disabledAt,
      expiresAt: row.expiresAt,
    } satisfies ApiKeyRecord;
  }
}
```

### `core/auth/account-rights/`

| File                          | Becomes                                                                                                                                                                                                                                                                                                                                            |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `account-rights.client.ts`    | Kept: `AccountRightsClient` implements `KeyRightsResolver`, `rightsOf({ keyId, accountId })` instead of `rightsOf(accountId, apiKeyId)`. Same URL, same `x-internal-token`, same 5 s timeout, same logs. It reads `{ granted, account }` instead of `{ rights }`, and answers null for any other status or shape (a throw would read as null too). |
| `account-rights.service.ts`   | Deleted. The intersection, the entry right, the refusal messages and the memo of unreadable rights are the library's: same codes, same messages, same memo (`accountId:keyId`, 5 s, 5000 entries, oldest dropped). `UNREADABLE_TTL_SECONDS = 5` -> `unreadableTtlMs` left at its default 5000.                                                     |
| `account-rights.guard.ts`     | Deleted: the authorize step of `RouteAuthGuard`. `DemandedRights` -> the rule the decorators write under `ROUTE_RULE_METADATA`; `keyAccountOf` -> the `ApiKeyCaller`.                                                                                                                                                                              |
| `account-rights.constants.ts` | Kept: `AccountRight` and `ACCOUNT_RIGHTS` (the e2e sweep). `ENTRY_RIGHT = "access"` moves here from the service: it becomes `entryRights: [ENTRY_RIGHT]`.                                                                                                                                                                                          |
| `account-rights.openapi.ts`   | Deleted: `ApiRouteAuth` names the route's rights under its 403 `ACCOUNT_RIGHT_MISSING` and documents the 503 `ACCOUNT_RIGHTS_UNAVAILABLE`.                                                                                                                                                                                                         |
| `account-rights.module.ts`    | Kept, no longer global: provides and exports `AccountRightsClient` alone, for the factory in `AppModule` and for the tests that replace it.                                                                                                                                                                                                        |
| `*.spec.ts`                   | `account-rights.client.spec.ts` follows the new signature and shape; the guard, service and openapi specs are deleted with their files.                                                                                                                                                                                                            |

The parts of `account-rights.client.ts` that change; `MANAGER_BASE`, `TOKEN_MESSAGE`, `TIMEOUT_MS`, `describe` and
`accountRightsTokenOf` stay:

```ts
import type { KeyRights, KeyRightsResolver } from "@naskot/node-route-auth-core";

// One of the two halves a 200 carries, or null for a body of any other shape.
function stringsIn(body: object, name: string) {
  const value: unknown = Reflect.get(body, name);
  if (!Array.isArray(value)) return null;

  const items: unknown[] = value;
  const strings = items.filter((item) => typeof item === "string");
  return strings.length === items.length ? strings : null;
}

function keyRightsIn(body: unknown) {
  if (typeof body !== "object" || body === null) return null;

  const granted = stringsIn(body, "granted");
  const account = stringsIn(body, "account");
  return granted !== null && account !== null ? ({ granted, account } satisfies KeyRights) : null;
}

@Injectable()
export class AccountRightsClient implements KeyRightsResolver {
  private readonly logger = new Logger(AccountRightsClient.name);
  private readonly token = accountRightsTokenOf(buildApiKeyOptions().pepper);

  // What was ticked for the key and what its account holds now, or null when that could not be read: the library
  // then refuses the call with a 503, it never lets it through.
  async rightsOf({ keyId, accountId }: { keyId: string; accountId: string }) {
    const query = `accountId=${encodeURIComponent(accountId)}&apiKeyId=${encodeURIComponent(keyId)}`;
    try {
      const answer = await fetch(`${MANAGER_BASE}/account-rights?${query}`, {
        headers: { "x-internal-token": this.token },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (answer.status !== 200) {
        this.logger.error(`The manager app answered ${answer.status} for the rights of ${accountId}`);
        return null;
      }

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

### `core/auth/internal-call/`

| File                                 | Becomes                                                                                                                                                                                                                                                                                            |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `internal-call.guard.ts`             | Deleted: `authorize` with `doors: ["internal"]` answers the same 403 `INTERNAL_ONLY`, same message.                                                                                                                                                                                                |
| `require-internal-call.decorator.ts` | Deleted: `@RequireInternalCall()` -> `@DocumentedRouteAuth({ doors: ["internal"] })`, or `@InternalOnly()` without documentation. As before, a key presented through the internal port is checked first (401 when wrong), then refused 403 `INTERNAL_ONLY`; a signed call is refused the same way. |
| `internal-call.guard.spec.ts`        | Deleted with it.                                                                                                                                                                                                                                                                                   |

### `core/auth/hmac/`

Unchanged. `HmacService.httpAuth` is the result of `initializeHmacHttpAuth(...)` on the `<app>-hmac` namespace, the
register x-core propagates the credentials of the platform into, and satisfies `SignatureVerifier` as it is: it is
the verifier of the signed-call door. `AppModule`'s factory imports `HmacModule` and injects `HmacService`.

### `core/auth/route-auth/`

`route-auth.options.ts` reads the accepted client ids; the library itself never reads the environment.

```ts
// The client ids a signed call is accepted from: svc_app. Each one holds every right of this API and belongs to no
// account, so they are listed on purpose, never derived.
export function buildRouteAuthOptions(env: NodeJS.ProcessEnv = process.env) {
  const allowedClientIds = (env.NEST_HMAC_ALLOWED_CLIENT_IDS ?? "")
    .split(",")
    .map((clientId) => clientId.trim())
    .filter((clientId) => clientId.length > 0);

  return { allowedClientIds };
}
```

`.env.sample` gains, beside `API_KEY_PEPPER`:

```
# The client ids a signed call is accepted from, comma separated. Each one holds every right of this API, with no
# account behind it.
NEST_HMAC_ALLOWED_CLIENT_IDS=svc_app
```

A call signed by any other credential of the register verifies, then is refused `403 SIGNED_CLIENT_NOT_ALLOWED`, as
`other_app` is in the POC. An empty list refuses every signed call.

### Outside `core/auth`

| File                                                | Change                                                                                                                                                                                                                                                                                                             |
| --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `main.ts`                                           | `NestFactory.create(AppModule, adapter, { httpsOptions: {...}, rawBody: true })`: a signature covers the body bytes as received, and Nest keeps them on `request.rawBody` for both ports.                                                                                                                          |
| `config/http.setup.ts`                              | Unchanged: `internalListenerOf` still stamps `arrivedInside`, which `isInternal` reads; `stampArrival` stays.                                                                                                                                                                                                      |
| `config/openapi.setup.ts`                           | `.addApiKey({...}, API_KEY_SECURITY)` -> `addRouteAuthSecuritySchemes(new DocumentBuilder().setTitle(...).setDescription(...).setVersion(...)).build()`: the `apiKey` scheme (same name, same `X-Api-Key`, so Authorize keeps the key across reloads) and the `signedCall` scheme.                                 |
| `common/http/http-request.ts`                       | `apiKey?: ResolvedApiKey` and `internal?: boolean` -> `routeCaller?: RouteCaller` (set by `RouteAuthGuard`); add `rawBody?: Buffer` and `ips?: string[]`. `arrivedAt`, `arrivedInside`, `clientIpOf`, `routeOf`, `headerOf` stay. The interface then satisfies `NestHttpRequest` as it is.                         |
| `core/audit/audit.entry.ts`                         | Reads `request.routeCaller` instead of `request.apiKey` and `request.internal` (below).                                                                                                                                                                                                                            |
| `api/api.controller.ts`, `api/v1/app.controller.ts` | `@RequireApiKey()` -> `@DocumentedRequireRights()`.                                                                                                                                                                                                                                                                |
| `app.module.ts`                                     | `ApiKeyModule`, `AccountRightsModule` -> `RouteAuthModule.forRootAsync(...)`, which imports them with `HmacModule` ([dependency injection](#dependency-injection)).                                                                                                                                                |
| `app.module.spec.ts`                                | Follows `AppModule`: the `ApiKeyModule` and `AccountRightsModule` imports and expected entries go, and the expected list holds `expect.objectContaining({ module: RouteAuthModule, global: true })` between `DelayedTasksModule` and `AuditModule` (`RouteAuthModule` from `@naskot/node-route-auth-core/nestjs`). |
| `../test/support/api-app.ts`                        | Registers `RouteAuthModule.forRootAsync` as `AppModule` does, over fakes (below).                                                                                                                                                                                                                                  |

```ts
// The name a trail row is written under: the key's, the signing client's, or the internal door's.
function callerNameOf(caller: RouteCaller | undefined) {
  if (caller === undefined) return "";
  if (caller.via === "api-key") return caller.keyName;
  if (caller.via === "hmac") return caller.clientId;
  return INTERNAL_CALL_NAME;
}

// In auditEntryFor:
//   apiKeyId: request.routeCaller?.via === "api-key" ? request.routeCaller.keyId : null,
//   keyName: callerNameOf(request.routeCaller),
```

The e2e support mints its keys with `sha256PepperHasher(TEST_PEPPER)(secret)`. `FakeApiKeyModule` provides the real
`ApiKeyStoreService` over the in-memory repository, `FakeAccountRightsModule` goes, and the testing module imports
`RouteAuthModule.forRootAsync` with `FakeApiKeyModule`, the fake resolver as `rights` and no `hmac` (the tests have no
Redis). The fake answers `{ granted: ACCOUNT_RIGHTS, account: [ENTRY_RIGHT, ...ACCOUNT_RIGHTS] }` until a test
narrows, shuts or breaks an account, so the sweep still holds the whole list.

## What the manager app must answer

`GET http://app_manager:3000/api/internal/account-rights?accountId=<id>&apiKeyId=<id>`, called by the API through
the docker network with `x-internal-token` (HMAC-SHA256 of `boilerplate-nest-nuxt:account-rights` keyed by
`API_KEY_PEPPER`), unchanged. Its answer changes from `{ rights }`, the intersection the manager app computed, to its
two halves, which the library intersects itself:

```json
{ "granted": ["orders:::read"], "account": ["access", "orders:::read", "orders:::write"] }
```

- `account`: what the account holds now on this console's resource, `access` included: `readAccountRights(accountId)`
  as today (read from the directory and written down). An account that lost `access`, or that may no longer sign in,
  holds `[]`: the API refuses its keys with `ACCOUNT_RIGHT_MISSING` naming `access`, as before.
- `granted`: what was ticked for that key of that account, the same `api_key_rights` join on
  `api_keys.createdBy = accountId`, unfiltered. An unknown key, or a key of another account, is `[]`.
- Unchanged: 401 for a wrong token, 400 for a missing parameter, 503 when the directory could not be read. Every
  answer but a 200 of this shape reads as unreadable on the API's side: 503 `ACCOUNT_RIGHTS_UNAVAILABLE`.

In `app_manager/server/utils/key-rights.ts`, `rightsOfKey` answers both halves, and its early `return []` goes:

```ts
// Both halves of what a key may do, as the API asks before each keyed call: what its account holds now, and what was
// ticked for that key of that account. The API keeps the second within the first.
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
  return { granted, account };
}
```

In `app_manager/server/api/internal/account-rights.get.ts`, the handler returns what `rightsOfKey` answers as it is,
instead of wrapping it in `{ rights }`. Both sides ship in the same commit: the API reads only the new shape.

## What changes for a caller

- **Signed calls.** A request signed by a credential whose client id is listed in `NEST_HMAC_ALLOWED_CLIENT_IDS`
  (`svc_app`) opens every route that keeps the default doors, with every right and no account. A route closes it with
  `doors`.
- **`API_KEY_MISSING`** keeps its code; its message becomes `Missing API key or signed call`.
- **The access trail.** `RouteAuthGuard` sets `request.routeCaller` as soon as the caller is known, before the route's
  rule is checked: a keyed call refused at that check (`ACCOUNT_RIGHT_MISSING`, `ACCOUNT_RIGHTS_UNAVAILABLE`,
  `INTERNAL_ONLY`) is written with the key's id and name, as `ApiKeyGuard` wrote it. A key whose account is gone
  (`API_KEY_WITHOUT_ACCOUNT`) is refused before the library has a caller: its row is now written without the key's id
  and name, where `ApiKeyGuard` had put them on the request first.
- **`audit.service.ts`** skips rows with no key id from an internal address: a signed call from inside the docker
  network now has no key id either, and is skipped the same way.
- **Swagger.** The rights of a route are named under its 403 instead of in an extra paragraph of its description, and
  the `apiKey` scheme carries the library's description.
