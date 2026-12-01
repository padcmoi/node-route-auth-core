# @naskot/node-route-auth-core

[![npm version](https://img.shields.io/npm/v/%40naskot%2Fnode-route-auth-core?style=flat-square&color=cb3837&logo=npm&logoColor=white)](https://www.npmjs.com/package/@naskot/node-route-auth-core)
[![TypeScript Ready](https://img.shields.io/badge/TypeScript-Ready-3178c6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-339933?style=flat-square&logo=node.js&logoColor=white)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-3da639?style=flat-square)](https://opensource.org/licenses/MIT)

Route auth for Node.js APIs. Every route is entered through one door: an **API key**, an **HMAC signed call**, or
the application's own **internal door**. Framework-agnostic core, NestJS adapter (global module, injectable
service, guard, decorators), Swagger helpers and an Express middleware. Storage is left to the application.

## The rule

Two doors face the callers of a route: an **API key** (`x-api-key`) and an **HMAC signed call** (`x-client-id`,
`x-timestamp`, `x-nonce`, `x-signature`, signed with `@naskot/node-hmac-auth-core`). Five rules decide who gets in:

| #   | When                                            | API key                                                                                           | HMAC signed call                                         | Proof |
| --- | ----------------------------------------------- | ------------------------------------------------------------------------------------------------- | -------------------------------------------------------- | ----- |
| 1   | A route is protected                            | A valid key opens it                                                                              | A valid signature from an accepted client id opens it    | A     |
| 2   | The route demands a right the key was not given | Refused: 403 `ACCOUNT_RIGHT_MISSING`                                                              | Passes                                                   | B     |
| 3   | The route demands a right the key was given     | Passes                                                                                            | Passes                                                   | C     |
| 4   | Who is behind the call                          | Always an account. Account gone: the key opens nothing, 403 `API_KEY_WITHOUT_ACCOUNT`             | No account. Root: every right, even one no account holds | D     |
| 5   | What the caller holds                           | The rights ticked for it that its account holds now: the same as its account or fewer, never more | Every right                                              | E     |

1. **Both doors open a protected route.** `@RouteAuth()` and `@RequireRights(...)` (NestJS) or
   `routeAuthMiddleware(routeAuth, rule)` (Express) protect a route. A rule that names no `doors` opens every door,
   the internal one below included; `doors` narrows it: `["api-key"]` keeps a route to keys, `@InternalOnly()` keeps
   it to the internal door.
2. **A right the key was not given refuses the key, never the signed call.** The rights a route demands are checked
   for a key only: a signed caller is never asked for them.
3. **A right the key was given lets the key in**, as long as its account holds it too (rule 5). The signed call
   passes, as it always does.
4. **Every key belongs to an account; a signed call belongs to none.** A key record carries `ownerId`, the account
   that created it. Once that account is deleted the store answers `ownerId: null`, and the key opens nothing, not
   even a route that demands no right: 403 `API_KEY_WITHOUT_ACCOUNT`. A signed caller is
   `{ via: "hmac", clientId, fullAccess: true }`, with no `accountId`: it is root, and holds every right, even one no
   account holds. Its only gates are a valid signature and the client ids the application accepts
   (`hmac.allowedClientIds`): write that list on purpose.
5. **A key holds its account's rights or fewer, never more.** At every keyed call the application's resolver answers
   two lists: `granted`, the rights ticked for the key, and `account`, what its account holds now. The key holds the
   rights found in both. Ticking a right that its account does not hold gives the key nothing. The library keeps none
   of these answers: when the account loses a right, its keys lose it at their very next call, and get it back as
   soon as the account does. `entryRights` (x-core's `access`, say) are checked on the account at every keyed call,
   whatever the route demands.

The third door, the **internal door**, is the application's own: it tells the library which requests came in through
its private network (`isInternal`, from a mark its internal listener sets, never from a header). Such a caller holds
every right too, on the application's responsibility, and it alone opens an `@InternalOnly()` route (POC G). A
signature or a key that does not verify opens nothing (POC F), and rights that could not be read never let a key
through: 503 `ACCOUNT_RIGHTS_UNAVAILABLE`.

## Proof: the POC

[`poc/`](./poc/README.md) proves these rules end to end, over real HTTP: a NestJS API guarded by this library, a Redis
holding the signed-call credentials, and a client that plays every case and checks each answer. The only stand-in is
x-core: the target keeps the accounts, and what each one holds now, in memory.

From the root of the repository:

```sh
docker compose -f poc/docker-compose.yml up --build --abort-on-container-exit --exit-code-from client
docker compose -f poc/docker-compose.yml down --remove-orphans
```

The first command exits with the client's code: 0 only when every case answered as expected. Every secret it uses is
POC-only, set in [`poc/docker-compose.yml`](./poc/docker-compose.yml).

Who plays: `alice` holds `access`, `servers:::view-servers` and `databases:::create-databases`; `bob` holds `access`
and `servers:::view-servers`; `carol` is deleted. No account holds `system:::shutdown` or `poc:::manage-accounts`.

| Key          | Account                         | Ticked for the key                                       | What it holds                                        |
| ------------ | ------------------------------- | -------------------------------------------------------- | ---------------------------------------------------- |
| `KEY_SAME`   | `alice`                         | `servers:::view-servers`, `databases:::create-databases` | Both: the same as `alice`                            |
| `KEY_LESS`   | `alice`                         | `servers:::view-servers`                                 | `servers:::view-servers`: fewer than `alice`         |
| `KEY_MORE`   | `bob`                           | `servers:::view-servers`, `databases:::create-databases` | `servers:::view-servers` only: `bob` lacks the other |
| `KEY_ORPHAN` | none: `carol`'s, `ownerId` null | never read                                               | Nothing                                              |

`svc_app` signs and is accepted; `other_app` signs with a valid credential but is not in `allowedClientIds`.

What each section proves, in the order the client plays them:

- **A. A route protected by an API key and by HMAC** (rule 1). `GET /protected`: nothing gets a 401
  `API_KEY_MISSING`; `KEY_SAME` and `svc_app` both get a 200.
- **B. A permission the key was not given: the key is refused, HMAC passes** (rule 2). `POST /databases`: `KEY_LESS`
  gets a 403 `ACCOUNT_RIGHT_MISSING`, although `alice` holds the right; `svc_app` gets a 200.
- **C. A permission the key was given: the key passes, HMAC too** (rule 3). `POST /databases`: `KEY_SAME` and
  `svc_app` both get a 200.
- **D. Every key belongs to an account; HMAC belongs to none and is root** (rule 4). `GET /me` shows `KEY_SAME` as
  `via: "api-key"` with `accountId: "alice"`, and `svc_app` as `via: "hmac"` with `fullAccess: true` and no
  `accountId`. `KEY_ORPHAN` gets a 403 `API_KEY_WITHOUT_ACCOUNT` on `GET /protected`, a route that demands no right.
  `POST /system/shutdown` demands a right no account holds: `svc_app` gets a 200, `KEY_SAME` a 403
  `ACCOUNT_RIGHT_MISSING`.
- **E. A key holds its account's rights or fewer, never more** (rule 5). `KEY_MORE` gets a 200 on `GET /servers` but
  a 403 on `POST /databases`: ticking a right `bob` lacks gave it nothing. `KEY_SAME` passes wherever `alice` would;
  `KEY_LESS` passes on what it has and gets a 403 on the rest. `KEY_SAME` cannot change an account (403 on
  `POST /poc/accounts/revoke`); `svc_app` can: once it takes `servers:::view-servers` from `alice`, `KEY_SAME` gets a
  403 on `GET /servers` at its very next call, and a 200 again once `svc_app` gives the right back.
- **F. Signed calls and keys that do not verify.** `other_app`, a valid signature from a client id that is not
  accepted, gets a 403 `SIGNED_CLIENT_NOT_ALLOWED`; `svc_app` with a body changed after signing gets a 401
  `SIGNATURE_INVALID`; the `pk_same` prefix with a wrong secret gets a 401 `API_KEY_INVALID`, the answer an unknown
  key gets.
- **G. The internal door.** `GET /internal/ping` (`@InternalOnly()`): `KEY_SAME` gets a 403 `INTERNAL_ONLY` on the
  public port; a call with no credential gets a 200 on the internal port.
- **H. A rule on the controller and another on the handler.** `GET /reports/export` sits in a `ReportsController`
  guarded by `@RouteAuth()` and demands `servers:::view-servers` on its handler: Nest runs the guard twice, the library
  checks the request once. `svc_app` gets a 200, where a second check would have replayed its nonce; `KEY_SAME` gets
  a 200.

The client prints `[client] == <letter>. <title>` before each section and one line per case,
`[client] PASS <label>: expected <status> <code>, actual <status> <code>` (the code for a refusal only). A case reads
`FAIL` when its status, its code or its body check differs. The last line is `[client] done: N/N as expected`.

Every case, with why it answers what it does: [`poc/README.md`](./poc/README.md).

## Install

```sh
npm install @naskot/node-route-auth-core
```

It depends on `@naskot/node-hmac-auth-core` ^1.0.0 (the signed-call door) and `@naskot/node-hmac-auth-core-propagation`
^1.0.0 (the credentials x-core propagates), installed with it. The library's own code imports neither: the application
builds the verifier and hands it in (see [Dependency injection](#dependency-injection)). The framework peers are
optional: install the ones of the entry points you use.

| Entry point                                   | Peers                                                            |
| --------------------------------------------- | ---------------------------------------------------------------- |
| `@naskot/node-route-auth-core`                | none                                                             |
| `@naskot/node-route-auth-core/nestjs`         | `@nestjs/common` >= 11, `@nestjs/core` >= 11, `reflect-metadata` |
| `@naskot/node-route-auth-core/nestjs/swagger` | the NestJS peers plus `@nestjs/swagger` >= 11                    |
| `@naskot/node-route-auth-core/express`        | none: structural types only, Express is never imported           |

```sh
# the credential store of signed calls
npm install redis
# NestJS
npm install @nestjs/common @nestjs/core reflect-metadata
# Swagger helpers
npm install @nestjs/swagger
```

## Quick start: core

```ts
import { createRouteAuth, sha256PepperHasher } from "@naskot/node-route-auth-core";
import { initializeHmacHttpAuth } from "@naskot/node-hmac-auth-core";

// The application reads its configuration (env, vault...) and hands plain values to the library.
const hmacAuth = initializeHmacHttpAuth({ redis, namespace: "hmac" });

const routeAuth = createRouteAuth({
  apiKeys: {
    store: { findByPrefix: (prefix) => apiKeyRepository.findByPrefix(prefix) },
    hashSecret: sha256PepperHasher(config.apiKeyPepper),
    rights: {
      // Both halves: what was ticked for the key, what its account holds now. Null or a throw: 503.
      rightsOf: async ({ keyId, accountId }) => ({
        granted: await keyAcl.rightsOf(keyId),
        account: await accounts.rightsOf(accountId),
      }),
    },
    // Optional: rights the account must hold on every keyed call.
    entryRights: ["api:::access"],
  },
  hmac: { verifier: hmacAuth, allowedClientIds: config.acceptedClientIds },
});

const caller = await routeAuth.check(
  { method: "POST", path: "/api/orders?draft=1", headers, rawBody, ip },
  { rights: ["orders:::write"] }
);
// caller.via: "api-key" (keyId, keyName, keyPrefix, accountId), "hmac" (clientId, fullAccess: true) or "internal".
// A refusal throws a RouteAuthError: answer error.status with error.toJSON(), that is { code, message }.
```

An API key reads `<prefix>.<secret>`: the store is looked up by the prefix (everything before the last dot), and
the secret is hashed by `hashSecret` and compared in constant time with the stored `secretHash`.

## Quick start: NestJS

```ts
// app.module.ts
import { Module } from "@nestjs/common";
import { sha256PepperHasher } from "@naskot/node-route-auth-core";
import type { SignatureVerifier } from "@naskot/node-route-auth-core";
import { RouteAuthModule } from "@naskot/node-route-auth-core/nestjs";

@Module({
  imports: [
    RouteAuthModule.forRootAsync({
      // AuthStoresModule, AppConfig, ApiKeyRepository, KeyRightsService, HMAC_HTTP_AUTH: the application's own.
      imports: [AuthStoresModule],
      inject: [AppConfig, ApiKeyRepository, KeyRightsService, HMAC_HTTP_AUTH],
      useFactory: (config: AppConfig, keys: ApiKeyRepository, rights: KeyRightsService, hmacAuth: SignatureVerifier) => ({
        apiKeys: { store: keys, hashSecret: sha256PepperHasher(config.apiKeyPepper), rights },
        hmac: { verifier: hmacAuth, allowedClientIds: config.acceptedClientIds },
        // The application's own middleware on the internal port marks the request.
        isInternal: (request) => Reflect.get(request, "arrivedInside") === true,
      }),
    }),
  ],
})
export class AppModule {}
```

```ts
// orders.controller.ts
import { Controller, Get, Post } from "@nestjs/common";
import type { RouteCaller } from "@naskot/node-route-auth-core";
import { CurrentCaller, InternalOnly, RequireRights, RouteAuth } from "@naskot/node-route-auth-core/nestjs";

@Controller("orders")
export class OrdersController {
  // Any door, no right demanded: a key still needs its account (and the entry rights).
  @Get("ping")
  @RouteAuth()
  ping(@CurrentCaller() caller: RouteCaller) {
    return { via: caller.via };
  }

  // A key must hold the right, and its account too; a signed or an internal caller holds every right.
  @Get()
  @RequireRights("orders:::read")
  list(@CurrentCaller() caller: RouteCaller) {
    return { via: caller.via };
  }

  // Heard from inside the stack only.
  @Post("reindex")
  @InternalOnly()
  reindex() {
    return { ok: true };
  }
}
```

Put one decorator on each route, or one on the class. The rule of a method replaces the rule of its class
(`getAllAndOverride`): they are not merged. A decorator on both makes Nest run the guard twice, with the method's rule
both times, and the library checks the request once: the second run lets through the request the first one let in, so
a key is looked up and its rights read once, and a signed call's nonce is spent once (POC H). A signed call needs the
raw body: create the application with `NestFactory.create(AppModule, { rawBody: true })`.

Swagger:

```ts
import { DocumentBuilder, SwaggerModule } from "@nestjs/swagger";
import { addRouteAuthSecuritySchemes, DocumentedRequireRights } from "@naskot/node-route-auth-core/nestjs/swagger";

const builder = addRouteAuthSecuritySchemes(new DocumentBuilder().setTitle("API"));
const document = SwaggerModule.createDocument(app, builder.build());

// On a route, @DocumentedRequireRights("orders:::read") guards it and documents the API key, its rights and refusals.
```

The document shows the API key alone: a call cannot be signed from Swagger UI, so a signed call is accepted wherever
the rule lets it in, and left out of the document.

Full guide: [`docs/nestjs.md`](./docs/nestjs.md).

## Quick start: Express

```ts
import express from "express";
import { captureRawBody, routeAuthMiddleware } from "@naskot/node-route-auth-core/express";

const app = express();
// A signature covers the body as received: keep its bytes before the JSON parsing.
app.use(express.json({ verify: captureRawBody }));

app.get("/api/orders", routeAuthMiddleware(routeAuth, { rights: ["orders:::read"] }), (req, res) => {
  // req.routeCaller holds the caller.
  res.json({ ok: true });
});

// A second listener that the docker network alone reaches: everything there came through the internal door.
const inside = express();
const internalOnly = routeAuthMiddleware(routeAuth, { doors: ["internal"] }, { isInternal: () => true });
inside.post("/internal/reindex", internalOnly, (req, res) => {
  res.json({ ok: true });
});
```

A refusal answers `res.status(status).json({ code, message })`; any other error goes to `next(error)`.

Full guide: [`docs/express.md`](./docs/express.md).

## Dependency injection

The library keeps no keys, no rights and no credentials, and reads no configuration. The application hands it three
services when it builds the core:

| Option           | The application's service                                                                        | Contract                                                                                                                  | Asked                |
| ---------------- | ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------- | -------------------- |
| `apiKeys.store`  | The key store, over the application's own keys                                                   | `ApiKeyStore`: `findByPrefix(prefix)` answers the `ApiKeyRecord`, or `null`                                               | At every keyed call  |
| `apiKeys.rights` | The rights resolver, asking the service that owns the accounts (x-core)                          | `KeyRightsResolver`: `rightsOf({ keyId, accountId })` answers `{ granted, account }`, or `null` when they cannot be read  | At every keyed call  |
| `hmac.verifier`  | The signature verifier: `initializeHmacHttpAuth(...)` of `@naskot/node-hmac-auth-core`, as it is | `SignatureVerifier`: `verifyHttpSignature(input)` answers `{ clientId }`, or throws an error carrying `code` and `status` | At every signed call |

The rest are plain values from the application's configuration: `apiKeys.hashSecret` (`sha256PepperHasher(pepper)`),
`apiKeys.entryRights`, `hmac.allowedClientIds`, and, for the adapters, `isInternal`.

### NestJS

`RouteAuthModule.forRootAsync({ imports, inject, useFactory })` lets Nest build the options from the application's
own providers:

- `imports`: the modules that export the key store, the rights resolver and the verifier;
- `inject`: their tokens (a class, a string or a symbol), in the order of the factory's parameters;
- `useFactory`: receives them and returns the `RouteAuthNestOptions`, or a promise of them.

[Quick start: NestJS](#quick-start-nestjs) shows it whole. The module is global: registered once in the root module,
it provides and exports `ROUTE_AUTH` (the core built from the options), `ROUTE_AUTH_NEST_OPTIONS`, `RouteAuthService`
and `RouteAuthGuard`. The decorators then work in every module, and any provider can inject `RouteAuthService` to
check a request with a rule decided at run time:

```ts
import { Inject, Injectable } from "@nestjs/common";
import { RouteAuthService } from "@naskot/node-route-auth-core/nestjs";
import type { NestHttpRequest } from "@naskot/node-route-auth-core/nestjs";

@Injectable()
export class ExportsService {
  constructor(@Inject(RouteAuthService) private readonly routeAuth: RouteAuthService) {}

  // The caller when it may export this format; a RouteAuthError otherwise.
  callerFor(request: NestHttpRequest, format: string) {
    return this.routeAuth.check(this.routeAuth.requestOf(request), { rights: [`exports:::${format}`] });
  }
}
```

`RouteAuthModule.forRoot(options)` takes options already built, without injection.

### Express

There is no container: the application builds the core once, in its service layer, and passes that one instance to
every middleware.

```ts
// src/services/route-auth.service.ts
import { createRouteAuth, sha256PepperHasher } from "@naskot/node-route-auth-core";
import type { RouteRule } from "@naskot/node-route-auth-core";
import { routeAuthMiddleware } from "@naskot/node-route-auth-core/express";
import type { ExpressLikeRequest } from "@naskot/node-route-auth-core/express";
import { apiKeyStore, keyRightsResolver } from "./api-keys.js";
import { config } from "./config.js";
import { httpAuth } from "./hmac.js";

export const routeAuth = createRouteAuth({
  apiKeys: { store: apiKeyStore, rights: keyRightsResolver, hashSecret: sha256PepperHasher(config.apiKeyPepper) },
  hmac: { verifier: httpAuth, allowedClientIds: config.acceptedClientIds },
});

// Marked by the internal listener, never read from a header.
const isInternal = (request: ExpressLikeRequest) => Reflect.get(request, "arrivedInside") === true;

export const requireRoute = (rule?: RouteRule) => routeAuthMiddleware(routeAuth, rule, { isInternal });
```

```ts
// src/routes/orders.ts
ordersRouter.get("/", requireRoute({ rights: ["orders:::read"] }), listOrders);
ordersRouter.post("/reindex", requireRoute({ doors: ["internal"] }), reindexOrders);
```

One instance per process: it also holds the memo of unreadable rights.

Full guides, with a key store, a rights resolver and the verifier written out: [`docs/nestjs.md`](./docs/nestjs.md)
and [`docs/express.md`](./docs/express.md).

## API

### `@naskot/node-route-auth-core`

| Export                                            | What                                                                                                                                                                 |
| ------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `createRouteAuth(options)`                        | A `RouteAuth`: `authenticate(request)`, `authorize(caller, rule?)`, `check(request, rule?)` (both, in that order, returning the caller). All throw `RouteAuthError`. |
| `DEFAULT_DOORS`                                   | `["api-key", "hmac", "internal"]`: the doors of a rule without `doors`.                                                                                              |
| `RouteAuthError`                                  | An `Error` with `code`, `status` and `toJSON()` returning `{ code, message }`.                                                                                       |
| `isRouteAuthError(error)`                         | Duck-typed guard: two copies of the library in one process still recognise each other.                                                                               |
| `ROUTE_AUTH_CODES`, `RouteAuthCode`               | Every code with its HTTP status (see [Codes](#codes)).                                                                                                               |
| `parseApiKey(presented)`                          | `{ prefix, secret }` split on the last dot after a trim, or `null` when there is no dot or a side is empty.                                                          |
| `sha256PepperHasher(pepper)`                      | `(secret) => sha256 hex of pepper + ":" + secret`: the hash boilerplate-nest-nuxt stores, so its keys keep working.                                                  |
| `hmacSha256PepperHasher(pepper)`                  | `(secret) => HMAC-SHA256 hex of the secret, keyed by the pepper`.                                                                                                    |
| `secretMatches(secret, expectedHash, hashSecret)` | Constant-time comparison of a hashed secret with a stored hash.                                                                                                      |
| `ipAllowed(clientIp, allowList)`                  | Empty list: anywhere. `::ffff:` normalised, IPv4 CIDR blocks, IPv6 exact, malformed block size refused.                                                              |
| `headerValue(headers, name)`                      | A header by its lower-cased name, the first value of an array, or `null`.                                                                                            |
| `isSignedRequest(headers)`                        | `true` when `x-client-id` and `x-signature` are both non-empty.                                                                                                      |
| `API_KEY_SCHEME`                                  | `"apiKey"`: the name of the OpenAPI security scheme.                                                                                                                 |
| `routeAuthSecuritySchemes(options?)`              | `{ apiKey }`, the OpenAPI scheme of the key: its header (`X-Api-Key`, or `apiKeyHeader`). A signed call has none: it cannot be made from Swagger UI.                 |

Types: `Door`, `HeaderBag`, `RouteAuthRequest`, `ApiKeyRecord`, `ApiKeyStore`, `KeyRights`, `KeyRightsResolver`,
`SignatureVerifier`, `ApiKeyDoorOptions`, `HmacDoorOptions`, `RouteAuthOptions`, `ApiKeyCaller`, `HmacCaller`,
`InternalCaller`, `RouteCaller`, `RouteRule`, `RouteAuth`.

What the application plugs in (a door whose option is absent is closed):

| Option                    | What                                                                                                                                                                                |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `apiKeys.store`           | `findByPrefix(prefix)`: an `ApiKeyRecord` (`id`, `name`, `prefix`, `secretHash`, `allowedIps`, `ownerId`, `revokedAt?`, `disabledAt?`, `expiresAt?`) or `null`. Read at every call. |
| `apiKeys.hashSecret`      | How a presented secret is hashed before the comparison.                                                                                                                             |
| `apiKeys.rights`          | `rightsOf({ keyId, accountId })`: `{ granted, account }`, or `null` when they could not be read (a throw counts the same).                                                          |
| `apiKeys.entryRights`     | Rights the key's account must hold on every keyed call, whatever the route demands.                                                                                                 |
| `apiKeys.unreadableTtlMs` | How long unreadable rights stay unreadable without asking again. Default `5000`.                                                                                                    |
| `apiKeys.header`          | Default `x-api-key`.                                                                                                                                                                |
| `apiKeys.now`             | The clock, for the tests.                                                                                                                                                           |
| `hmac.verifier`           | Anything with `verifyHttpSignature(...)`: `initializeHmacHttpAuth(...)` of `@naskot/node-hmac-auth-core` as it is.                                                                  |
| `hmac.allowedClientIds`   | The client ids a signed call is accepted from. A signed caller holds every right: list them on purpose.                                                                             |
| `isInternal` (adapters)   | `(request) => boolean`: whether the request came through the application's internal door, from a mark its internal listener sets. Absent: the internal door never opens.            |

### `@naskot/node-route-auth-core/nestjs`

| Export                                                                   | What                                                                                                                                                                                       |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `RouteAuthModule.forRoot(options)`                                       | Global module from plain `RouteAuthNestOptions`.                                                                                                                                           |
| `RouteAuthModule.forRootAsync({ imports?, inject?, useFactory })`        | The same, its options built by a factory with injected providers.                                                                                                                          |
| `RouteAuthService`                                                       | `requestOf(request)` (path `originalUrl ?? url`, raw body, addresses, `isInternal`), `authenticate`, `authorize`, `check`.                                                                 |
| `RouteAuthGuard`                                                         | Reads the rule of the handler, else of the class, authenticates the call and sets `request.routeCaller`, then authorizes it; a refusal becomes `HttpException({ code, message }, status)`. |
| `RouteAuth(rule?)`                                                       | Sets the rule and applies the guard.                                                                                                                                                       |
| `RequireRights(...rights)`                                               | `RouteAuth({ rights })`.                                                                                                                                                                   |
| `InternalOnly()`                                                         | `RouteAuth({ doors: ["internal"] })`.                                                                                                                                                      |
| `CurrentCaller()`                                                        | Parameter decorator: the `RouteCaller`.                                                                                                                                                    |
| `ROUTE_AUTH`, `ROUTE_AUTH_NEST_OPTIONS`, `ROUTE_RULE_METADATA`           | Injection tokens of the core instance and of the options, metadata key of the rule.                                                                                                        |
| `NestHttpRequest`, `RouteAuthNestOptions`, `RouteAuthModuleAsyncOptions` | The request shape read, `RouteAuthOptions` plus `isInternal?(request)`, and the options of `forRootAsync`.                                                                                 |

### `@naskot/node-route-auth-core/nestjs/swagger`

| Export                                           | What                                                                                                                                                                   |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ApiRouteAuth(rule?)`                            | The `apiKey` requirement when the key door is open, and the 401, 403 and 503 a key may get, with the rights of the rule; a signed call is accepted but not documented. |
| `DocumentedRouteAuth(rule?)`                     | `RouteAuth(rule)` and `ApiRouteAuth(rule)` together.                                                                                                                   |
| `DocumentedRequireRights(...rights)`             | `RequireRights(...rights)`, documented the same way.                                                                                                                   |
| `addRouteAuthSecuritySchemes(builder, options?)` | Adds the `apiKey` scheme to a `DocumentBuilder`; `apiKeyHeader` renames the key header.                                                                                |

### `@naskot/node-route-auth-core/express`

| Export                                                     | What                                                                                                                                                                    |
| ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `routeAuthMiddleware(routeAuth, rule?, options?)`          | Async middleware: sets `req.routeCaller` then calls `next()`; a refusal answers `{ code, message }` with its status. `options.isInternal(req)` opens the internal door. |
| `expressRequestOf(request, isInternal?)`                   | An Express request as a `RouteAuthRequest`.                                                                                                                             |
| `captureRawBody`                                           | For `express.json({ verify: captureRawBody })`: keeps the body bytes in `req.rawBody`.                                                                                  |
| `ExpressLikeRequest`, `ExpressLikeResponse`, `ExpressNext` | Structural types: Express itself is never imported.                                                                                                                     |

## The doors and their order

`authenticate` picks one door, in this order:

1. **API key**: a non-empty `x-api-key` header (or `apiKeys.header`). The key alone decides, even when signature
   headers come with it. Malformed, unknown, wrong secret, revoked, disabled, expired, used from an address outside
   `allowedIps`, or the door closed: the same `API_KEY_INVALID`, since telling those apart hands a probe half of a
   key. A key whose account is gone (`ownerId: null`): `API_KEY_WITHOUT_ACCOUNT`.
2. **HMAC signed call**: `x-client-id` and `x-signature` both present. The verifier checks the signature over the
   raw body, then the client id must be one of `allowedClientIds`.
3. **Internal**: the request is marked `internal: true` (adapters: `isInternal`).
4. None of them: `API_KEY_MISSING`.

`authorize` then applies the rule of the route:

- `doors` (default all three): a caller through a door the route does not open is refused, with `INTERNAL_ONLY`
  when the route opens the internal door alone.
- A signed or internal caller is let in: `rights` are not checked for it.
- An API key: its rights are read at every call, even when the route demands none. The key holds the rights granted
  to it that its account also holds. `entryRights` are checked against the account, `rights` against what the key
  holds. Rights that could not be read refuse the call with a 503, remembered for `unreadableTtlMs` per account and
  key so a failing source is not hammered; the next successful read clears it.

An unknown key is a 401 before the route says it is not for it.

## Codes

Every refusal answers `{ "code": "...", "message": "..." }` with this status.

| Code                         | Status | Message                                                                                        |
| ---------------------------- | ------ | ---------------------------------------------------------------------------------------------- |
| `API_KEY_MISSING`            | 401    | `Missing API key or signed call`                                                               |
| `API_KEY_INVALID`            | 401    | `Invalid API key`                                                                              |
| `API_KEY_WITHOUT_ACCOUNT`    | 403    | `API key without account`                                                                      |
| `ACCOUNT_RIGHT_MISSING`      | 403    | `This key does not hold <rights>: its account lacks it, or it was not granted to the key`      |
| `ACCOUNT_RIGHTS_UNAVAILABLE` | 503    | `The rights of the account behind this key could not be read: call again later`                |
| `SIGNATURE_INVALID`          | 401    | `Invalid signed call (<verifier code>)`, or `Signed calls are not accepted here` (door closed) |
| `SIGNATURE_REFUSED`          | 403    | `Signed call refused (<verifier code>)`: the verifier answered 403 (an address not allowed)    |
| `SIGNED_CLIENT_NOT_ALLOWED`  | 403    | `<clientId> may not call this API`                                                             |
| `SIGNATURE_UNAVAILABLE`      | 503    | `The signature could not be checked`: the verifier failed (its store does not answer, say)     |
| `INTERNAL_ONLY`              | 403    | `This route is heard from inside the stack only`                                               |
| `DOOR_NOT_ALLOWED`           | 403    | `This route does not accept <door>`                                                            |

The API-key codes are the ones boilerplate-nest-nuxt already answers: its consoles keep reading them.

## Raw body requirement

A signature covers the method, the path with its query, the timestamp, the nonce and the sha256 of the body bytes as
the caller sent them. Give the library those bytes, never a re-serialised object:

- NestJS: `NestFactory.create(AppModule, { rawBody: true })`; the path read is `originalUrl ?? url`.
- Express: `express.json({ verify: captureRawBody })`; the path read is `originalUrl`, so a mount prefix is covered.
- Without a raw body the library hashes an empty body: a signed call that signed the body it carries then fails with
  `SIGNATURE_INVALID`, and one signed over an empty body passes with a body nothing covers.
- A file upload is never handed to the library. NestJS keeps on `request.rawBody` only what its JSON and URL-encoded
  parsers (or one added with `app.useBodyParser(...)`) read, and a `FileInterceptor` reads the multipart body after
  the guard; on Express, multer keeps no raw bytes. Give a route that takes a file `doors: ["api-key", "internal"]`: a
  signed call is then refused either way, 401 `SIGNATURE_INVALID` when it signed its real body, 403 `DOOR_NOT_ALLOWED`
  when it signed an empty one.

## Configuration rule

- The library never reads `process.env`.
- The application reads its configuration (the pepper, the accepted client ids, its internal port...) in its own
  provider or service layer and passes plain values to `createRouteAuth` or `RouteAuthModule`.

## Docs

- [`docs/nestjs.md`](./docs/nestjs.md): module, guard, decorators, Swagger.
- [`docs/express.md`](./docs/express.md): middleware, internal door and raw body.
- [`docs/release-notes/1.0.0-rc.2.md`](./docs/release-notes/1.0.0-rc.2.md): what 1.0.0-rc.2 fixes.
- [`docs/release-notes/1.0.0-rc.1.md`](./docs/release-notes/1.0.0-rc.1.md): what 1.0.0-rc.1 brings and what it replaces.
- [`docs/architecture.md`](./docs/architecture.md): the doors, their order, the intersection, the memo.
- [`docs/wire-contract.md`](./docs/wire-contract.md): headers, statuses, codes and messages.
- [`docs/boilerplate-nest-nuxt.md`](./docs/boilerplate-nest-nuxt.md): replacing the API-key part of boilerplate-nest-nuxt.
- [`poc/README.md`](./poc/README.md): the end-to-end proof of the five rules, sections A to H (see
  [Proof: the POC](#proof-the-poc)).
- [`CHANGELOG.md`](./CHANGELOG.md)

## Background

Extracted from the `api-key`, `account-rights` and `internal-call` parts of the auth core of boilerplate-nest-nuxt,
with a signed-call door on top of `@naskot/node-hmac-auth-core`. Stored keys keep working through
`sha256PepperHasher`, and the refusal codes are kept.

## Development

```sh
npm ci
npm run lint
npm run typecheck
npm test
npm run build
npm run format
npm run ci   # install, lint, typecheck, test and build, in order
```

## License

MIT, see [LICENSE](./LICENSE).
