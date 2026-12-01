# Express integration

`@naskot/node-route-auth-core/express` guards Express routes with the core of the library. A route is opened by an
API key (held to the rights ticked for it, never above its account), by an HMAC signed call (every right, from the
accepted client ids only), or by the application's internal door. The entry never imports Express: its types are
structural, and an Express request, response and `next` fit them as they are.

Express has no dependency injection and the library never reads `process.env`. So the application reads its config
once, builds its dependencies once in a small container, builds the `RouteAuth` once in a service of its own, and
hands that service to its routers as a parameter.

```sh
npm install @naskot/node-route-auth-core @naskot/node-hmac-auth-core express redis pg
```

| Export                                                     | What                                                                                                                                                                                                                                            |
| ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `routeAuthMiddleware(routeAuth, rule?, options?)`          | The middleware of one route. Sets `req.routeCaller` and calls `next()`; answers a refusal at once with `res.status(status).json({ code, message })`; hands any other error to `next(error)`. `options.isInternal(req)` opens the internal door. |
| `captureRawBody`                                           | For `express.json({ verify: captureRawBody })`: keeps a copy of the body bytes on `req.rawBody`, the bytes a signature covers.                                                                                                                  |
| `expressRequestOf(req, isInternal?)`                       | The request as the core reads it: the method, `originalUrl ?? url`, the headers, `rawBody`, `ip`, `ips`, the socket's address, and `internal` from `isInternal(req)` (false without it).                                                        |
| `ExpressLikeRequest`, `ExpressLikeResponse`, `ExpressNext` | The structural types the middleware reads and writes.                                                                                                                                                                                           |

## The five rules

Every route guarded here holds to them. Section 7 plays each one, call by call, on the routes of this page.

1. **A route is opened by an API key or by an HMAC signed call.** Both doors open a route whose rule names none
   (the internal door too, for an application that has one). A request that carries a key is judged on the key alone.
2. **A right the key was not given: the key is refused, a signed call passes.** The rights a route demands are
   checked on a key only: a key that lacks one is answered 403 `ACCOUNT_RIGHT_MISSING`. A signed caller is never
   asked for rights.
3. **A right the key was given: the key passes, and a signed call passes too.**
4. **Every key belongs to an account; a signed caller belongs to none and is root.** A key whose record has
   `ownerId: null` (its account is gone) opens nothing: 403 `API_KEY_WITHOUT_ACCOUNT`. A signed caller is
   `{ via: "hmac", clientId, fullAccess: true }`, with no account: it holds every right, even one no account holds.
   Only its signature, `allowedClientIds` and a route's `doors` can stop it.
5. **A key holds its account's rights or fewer, never more.** The rights resolver answers both halves: what was
   ticked for the key (`granted`) and what its account holds now (`account`). The library keeps the ticks the account
   still holds; it reads both at every keyed call and never caches a right it read. A right ticked for a key that its
   account does not hold gives nothing; a right the account loses is lost by all its keys at their very next call.
   The entry rights (`entryRights`, x-core's `access`) are checked on the account, on every keyed call.

## 1) What the application plugs in

The library stores nothing. The application hands it three dependencies and says which requests came through its
internal door:

| Dependency         | Contract                                                                                                  | Here                                                                     |
| ------------------ | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Key store          | `ApiKeyStore.findByPrefix(prefix)`: an `ApiKeyRecord` or `null`, read at every call                       | `PgApiKeyStore`, over `pg`                                               |
| Rights resolver    | `KeyRightsResolver.rightsOf({ keyId, accountId })`: `{ granted, account }` or `null`, at every keyed call | `HttpKeyRightsResolver`, over the service that owns the ACL              |
| Signature verifier | `SignatureVerifier.verifyHttpSignature(input)`: the client id, or a throw                                 | `initializeHmacHttpAuth(...)` of `@naskot/node-hmac-auth-core`, as it is |
| Internal door      | `isInternal(req)`: whether the request came through the internal door                                     | `InternalDoor`, the stamp of a second listener                           |

The store, the resolver and the internal door are classes that take what they need as constructor parameters; the
verifier is built by `initializeHmacHttpAuth`. None of them reads the environment or opens a connection: the
container (section 3) hands them their settings and connections.

### Key store

```ts
// src/auth/pg-api-key.store.ts
import type { Pool } from "pg";
import type { ApiKeyRecord, ApiKeyStore } from "@naskot/node-route-auth-core";

interface ApiKeyRow {
  id: string;
  name: string;
  prefix: string;
  secret_hash: string;
  allowed_ips: string[];
  owner_id: string | null;
  revoked_at: Date | null;
  disabled_at: Date | null;
  expires_at: Date | null;
}

const SELECT_BY_PREFIX =
  "SELECT id, name, prefix, secret_hash, allowed_ips, owner_id, revoked_at, disabled_at, expires_at FROM api_keys WHERE prefix = $1";

/**
 * The keys, in the application's own database. Read at every call, never from a memory: a key revoked, disabled,
 * rotated, expired or given another owner bites at its very next call.
 */
export class PgApiKeyStore implements ApiKeyStore {
  constructor(private readonly pool: Pool) {}

  async findByPrefix(prefix: string) {
    const { rows } = await this.pool.query<ApiKeyRow>(SELECT_BY_PREFIX, [prefix]);
    const row = rows[0];
    if (!row) return null;

    return {
      id: row.id,
      name: row.name,
      prefix: row.prefix,
      secretHash: row.secret_hash,
      allowedIps: row.allowed_ips,
      // The account that created the key; null once that account is gone, and the key then opens nothing (403).
      ownerId: row.owner_id,
      revokedAt: row.revoked_at,
      disabledAt: row.disabled_at,
      expiresAt: row.expires_at,
    } satisfies ApiKeyRecord;
  }
}
```

The secret is never stored: `secret_hash` is the hash of the part after the last dot of the key, made with the same
`hashSecret` as the container's (`sha256PepperHasher(pepper)`, the hash boilerplate-nest-nuxt stores).

Rule 4 rests on `owner_id`: `ownerId: null` is the only way the library learns that an account is gone. Null it when
the account is deleted: a foreign key `ON DELETE SET NULL` to the accounts table where both live in one database,
otherwise in the deletion itself, by the app that owns the accounts. A key whose column still names a deleted account
is not refused `API_KEY_WITHOUT_ACCOUNT`: it is judged on the resolver's answer for that account, and without entry
rights an empty `account` still opens a route that demands no right.

### Rights resolver

The service that owns the ACL (x-core) answers both halves of a key's rights. The library intersects them itself: an
account that lost a right since the key was ticked for it still bounds the key.

```ts
// src/auth/http-key-rights.resolver.ts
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

/** What was ticked for the key, and what its account holds now: asked at every keyed call, never cached. */
export class HttpKeyRightsResolver implements KeyRightsResolver {
  constructor(private readonly options: { url: string; token: string }) {}

  // Null when the rights could not be read: the library refuses the call with a 503, never lets it through.
  async rightsOf(key: { keyId: string; accountId: string }) {
    const url = new URL(this.options.url);
    url.searchParams.set("accountId", key.accountId);
    url.searchParams.set("apiKeyId", key.keyId);

    try {
      const answer = await fetch(url, {
        headers: { "x-internal-token": this.options.token },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (answer.status !== 200) {
        console.error(`The rights of ${key.accountId} were answered ${answer.status}`);
        return null;
      }

      const rights = keyRightsIn(await answer.json());
      if (rights === null) console.error(`The rights of ${key.accountId} came in another shape`);
      return rights;
    } catch (error) {
      console.error(`The rights of ${key.accountId} could not be read`, error);
      return null;
    }
  }
}
```

### Signature verifier

No class of its own: `initializeHmacHttpAuth({ redis, namespace, secretToken })` returns an object whose
`verifyHttpSignature` is the one the library calls. Its refusals (`HmacAuthError`) are mapped by their `status`: 403
to `SIGNATURE_REFUSED`, 500 and above to `SIGNATURE_UNAVAILABLE`, any other to `SIGNATURE_INVALID`. It reads the
credentials from the application's Redis, where x-core propagates them (or `clients.create(...)` writes them). The
container builds it from the Redis client it is handed.

### Internal door

A second listener serves the same app on a port that only the docker network reaches, never published to a host. It
remembers the requests it hears by identity: nothing a caller sends (a header, a query, a body) can pass for one of
them.

```ts
// src/auth/internal-door.ts
import type { IncomingMessage, ServerResponse } from "node:http";

/** The requests heard on the internal port, by identity: a header could be forged from outside, an object cannot. */
export class InternalDoor {
  private readonly inside = new WeakSet<object>();

  /** The listener of the internal port, around the same app. */
  listener(app: (req: IncomingMessage, res: ServerResponse) => void) {
    return (req: IncomingMessage, res: ServerResponse) => {
      this.inside.add(req);
      app(req, res);
    };
  }

  /** Whether the request came through the internal port. */
  heard(request: object) {
    return this.inside.has(request);
  }
}
```

Express keeps the request object it is handed (it changes its prototype, never its identity), through every router.

## 2) The service: one RouteAuth, built once

```ts
// src/auth/route-auth.service.ts
import { createRouteAuth } from "@naskot/node-route-auth-core";
import type { ApiKeyStore, KeyRightsResolver, RouteAuth, RouteRule, SignatureVerifier } from "@naskot/node-route-auth-core";
import { expressRequestOf, routeAuthMiddleware } from "@naskot/node-route-auth-core/express";
import type { ExpressLikeRequest } from "@naskot/node-route-auth-core/express";
import type { InternalDoor } from "./internal-door.js";

/** What the container hands the service. */
export interface RouteAuthDependencies {
  store: ApiKeyStore;
  hashSecret: (secret: string) => string;
  rights: KeyRightsResolver;
  /** Rights the key's ACCOUNT must hold on every keyed call, whatever the route demands. */
  entryRights: readonly string[];
  verifier: SignatureVerifier;
  /** A signed caller holds every right: its client ids are listed on purpose. Empty: every signed call refused. */
  allowedClientIds: readonly string[];
  internalDoor: InternalDoor;
}

/** The one RouteAuth of the application: every route takes its middleware from here. */
export class RouteAuthService {
  private readonly routeAuth: RouteAuth;
  private readonly isInternal: (req: ExpressLikeRequest) => boolean;

  constructor(deps: RouteAuthDependencies) {
    this.routeAuth = createRouteAuth({
      apiKeys: { store: deps.store, hashSecret: deps.hashSecret, rights: deps.rights, entryRights: deps.entryRights },
      hmac: { verifier: deps.verifier, allowedClientIds: deps.allowedClientIds },
    });
    // The internal listener's stamp: nothing a caller sends can set it.
    this.isInternal = (req) => deps.internalDoor.heard(req);
  }

  /** The middleware of one route, held to its rule: the doors it opens, the rights a key must hold. */
  guard(rule?: RouteRule) {
    return routeAuthMiddleware(this.routeAuth, rule, { isInternal: this.isInternal });
  }

  /** `@RequireRights(...)` of the NestJS adapter: a key must hold every one; a signed or an internal caller holds all. */
  requireRights(...rights: string[]) {
    return this.guard({ rights });
  }

  /** `@InternalOnly()` of the NestJS adapter: heard through the internal door only. */
  internalOnly() {
    return this.guard({ doors: ["internal"] });
  }

  /** The caller, for a rule decided at run time. Throws RouteAuthError, which the error handler answers. */
  check(req: ExpressLikeRequest, rule?: RouteRule) {
    return this.routeAuth.check(expressRequestOf(req, this.isInternal), rule);
  }
}
```

- **Built once per process**, by the container, never per request: the `RouteAuth` holds the memo of the rights that
  could not be read (section 8), which a new instance would start empty.
- **`guard(rule?)`** takes the same `RouteRule` as a NestJS route: `rights`, all of which a key must hold, and `doors`,
  by default `["api-key", "hmac", "internal"]`. `requireRights` and `internalOnly` are its two shorthands.
- **`isInternal`** is handed to every middleware: without it, the internal door never opens.
- Leave `apiKeys` or `hmac` out of `createRouteAuth` to close that door: a key is then answered 401 `API_KEY_INVALID`,
  a signed call 401 `SIGNATURE_INVALID`.

## 3) The container

`config.ts` is the one file that reads `process.env`. `main.ts` opens the connections and starts the listeners.
`container.ts`, the composition root, builds every object of the application once and hands each one what it needs
through its constructor.

```ts
// src/config.ts
export function required(name: string) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

const listOf = (value: string | undefined) =>
  (value ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item !== "");

export function loadConfig() {
  return {
    port: Number(required("PORT")),
    internalPort: Number(required("INTERNAL_PORT")),
    // The proxies' addresses or subnets ("loopback", "172.18.0.0/16"), as Express reads a string.
    trustProxy: process.env.TRUST_PROXY,
    databaseUrl: required("DATABASE_URL"),
    redisUrl: required("REDIS_URL"),
    // The pepper of the app that mints the keys: both must hash a secret the same way.
    apiKeyPepper: required("API_KEY_PEPPER"),
    entryRights: listOf(process.env.API_KEY_ENTRY_RIGHTS),
    accountRightsUrl: required("ACCOUNT_RIGHTS_URL"),
    accountRightsToken: required("ACCOUNT_RIGHTS_TOKEN"),
    hmacNamespace: required("HMAC_NAMESPACE"),
    hmacSecretToken: required("HMAC_SECRET_TOKEN"),
    hmacAllowedClientIds: listOf(process.env.HMAC_ALLOWED_CLIENT_IDS),
  };
}

export type AppConfig = ReturnType<typeof loadConfig>;
```

```ts
// src/container.ts
import type { Pool } from "pg";
import { initializeHmacHttpAuth } from "@naskot/node-hmac-auth-core";
import type { RedisLikeClient } from "@naskot/node-hmac-auth-core";
import { sha256PepperHasher } from "@naskot/node-route-auth-core";
import { createApp } from "./app.js";
import { HttpKeyRightsResolver } from "./auth/http-key-rights.resolver.js";
import { InternalDoor } from "./auth/internal-door.js";
import { PgApiKeyStore } from "./auth/pg-api-key.store.js";
import { RouteAuthService } from "./auth/route-auth.service.js";
import type { AppConfig } from "./config.js";

/** The composition root: every object is built here, once, and handed down through constructor parameters. */
export function createContainer(config: AppConfig, connections: { pool: Pool; redis: RedisLikeClient }) {
  const internalDoor = new InternalDoor();

  const auth = new RouteAuthService({
    store: new PgApiKeyStore(connections.pool),
    hashSecret: sha256PepperHasher(config.apiKeyPepper),
    rights: new HttpKeyRightsResolver({ url: config.accountRightsUrl, token: config.accountRightsToken }),
    entryRights: config.entryRights,
    verifier: initializeHmacHttpAuth({
      redis: connections.redis,
      namespace: config.hmacNamespace,
      secretToken: config.hmacSecretToken,
    }),
    allowedClientIds: config.hmacAllowedClientIds,
    internalDoor,
  });

  return { app: createApp(auth, { trustProxy: config.trustProxy }), internalDoor };
}
```

```ts
// src/app.ts
import express from "express";
import type { Router } from "express";
import { captureRawBody } from "@naskot/node-route-auth-core/express";
import type { RouteAuthService } from "./auth/route-auth.service.js";
import { errorHandler } from "./http/error-handler.js";
import { apiRouter } from "./routes/api.router.js";

/** The Express app, from the service it is handed: it knows nothing of where keys, rights and credentials live. */
export function createApp(auth: RouteAuthService, options: { trustProxy?: string; routers?: Router[] } = {}) {
  const app = express();

  // Behind a reverse proxy, req.ip must be the client, not the proxy: a key's allowed IPs are matched on it.
  if (options.trustProxy) app.set("trust proxy", options.trustProxy);

  // Before every route: the body bytes as received, which a signature covers. A re-serialised body never verifies.
  app.use(express.json({ verify: captureRawBody }));

  // Unguarded: the healthcheck.
  app.get("/health", (_req, res) => {
    res.json({ ok: true });
  });

  app.use(apiRouter(auth));
  for (const router of options.routers ?? []) app.use(router);

  // Last: the refusals of auth.check(), and every other error.
  app.use(errorHandler);
  return app;
}
```

```ts
// src/main.ts
import { createServer } from "node:http";
import pg from "pg";
import { createClient } from "redis";
import { loadConfig } from "./config.js";
import { createContainer } from "./container.js";

const config = loadConfig();

// The connections are opened here and handed to the container: a test hands it others. A node-redis 5 client fits
// the RedisLikeClient of @naskot/node-hmac-auth-core as it is.
const redis = createClient({ url: config.redisUrl });
redis.on("error", (error: unknown) => console.error("Redis:", error));
await redis.connect();

const { app, internalDoor } = createContainer(config, {
  pool: new pg.Pool({ connectionString: config.databaseUrl }),
  redis,
});

// The public port, the one the reverse proxy publishes.
app.listen(config.port);

// The internal door: the same app on a port only the docker network reaches, never published to a host.
createServer(internalDoor.listener(app)).listen(config.internalPort);
```

Nothing below the container knows where its dependencies come from: section 7 builds the same app with stand-ins for
x-core and the database, and the service and the routes do not change.

## 4) Routes

A router is a function that takes the service as a parameter. Each route puts `auth.guard(rule)` before its handler,
which runs only once the call is let in.

```ts
// src/routes/api.router.ts
import { Router } from "express";
import type { RouteAuthService } from "../auth/route-auth.service.js";

export function apiRouter(auth: RouteAuthService) {
  const router = Router();

  // Rule 1: an API key or a signed call (or the internal door). A key still has its account's entry rights read.
  router.get("/protected", auth.guard(), (req, res) => {
    res.json({ ok: true, via: req.routeCaller?.via });
  });

  // Who is calling, as the middleware left it on the request.
  router.get("/me", auth.guard(), (req, res) => {
    res.json(req.routeCaller);
  });

  // Rules 2, 3 and 5: a key must have been ticked for the right AND its account must hold it now.
  router.get("/servers", auth.requireRights("servers:::view-servers"), (_req, res) => {
    res.json({ servers: ["alpha", "beta"] });
  });

  router.post("/databases", auth.requireRights("databases:::create-databases"), (req, res) => {
    const body: unknown = req.body;
    res.json({ created: body, by: req.routeCaller?.via });
  });

  // Rule 4: a right no account holds, so no key ever passes. A signed caller, root, does.
  router.post("/system/shutdown", auth.requireRights("system:::shutdown"), (_req, res) => {
    res.json({ shutdown: "simulated" });
  });

  // Heard through the internal door only: a key or a signed call is answered 403 INTERNAL_ONLY.
  router.get("/internal/ping", auth.internalOnly(), (_req, res) => {
    res.json({ pong: true });
  });

  return router;
}
```

| Route                   | Rule                                            | Let in                                                                                  |
| ----------------------- | ----------------------------------------------- | --------------------------------------------------------------------------------------- |
| `GET /health`           | none                                            | anyone                                                                                  |
| `GET /protected`        | `guard()`                                       | a key whose account holds the entry rights, a signed call, the internal door            |
| `GET /me`               | `guard()`                                       | the same; answers the caller                                                            |
| `GET /servers`          | `requireRights("servers:::view-servers")`       | a key ticked for the right whose account holds it now, a signed call, the internal door |
| `POST /databases`       | `requireRights("databases:::create-databases")` | the same, for that right                                                                |
| `POST /system/shutdown` | `requireRights("system:::shutdown")`            | a signed call or the internal door: no account holds the right                          |
| `GET /internal/ping`    | `internalOnly()`                                | the internal door only                                                                  |

A rule may also open fewer doors: `auth.guard({ rights: ["databases:::create-databases"], doors: ["api-key", "hmac"] })`
closes the internal door, and an internal call is then answered 403 `DOOR_NOT_ALLOWED`.

### `req.routeCaller`

The middleware leaves the caller on `req.routeCaller` before the handler runs. Type it once for the whole application,
through Express's own extension point:

```ts
// src/types/express.d.ts
import type { RouteCaller } from "@naskot/node-route-auth-core";

declare global {
  namespace Express {
    interface Request {
      /** Left by the route-auth middleware once the call is let in. */
      routeCaller?: RouteCaller;
      /** The body bytes as received, kept by captureRawBody. */
      rawBody?: Buffer;
    }
  }
}
```

Narrow it on `via`:

| `via`        | Fields                                                    |
| ------------ | --------------------------------------------------------- |
| `"api-key"`  | `keyId`, `keyName`, `keyPrefix`, `accountId`              |
| `"hmac"`     | `clientId`, `fullAccess: true`; no account                |
| `"internal"` | none: the application let it in on its own responsibility |

## 5) A rule decided at run time

When the right depends on the request, check it in the handler with `auth.check(req, rule)`. It returns the caller,
or throws the same `RouteAuthError` the middleware would have answered. In a router function such as `apiRouter`:

```ts
router.get("/exports/:format", async (req, res) => {
  const caller = await auth.check(req, { rights: [`exports:::${req.params.format}`] });
  res.json({ format: req.params.format, by: caller.via });
});
```

Express 5 hands the rejection of an async handler to the error handler (section 6). With Express 4, catch it and call
`next(error)`.

## 6) Error answers

The middleware answers every refusal itself, with `res.status(status).json({ code, message })` and without calling
`next`:

| Status | Code                         | When                                                                                                             |
| ------ | ---------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| 401    | `API_KEY_MISSING`            | no key, no signature, not the internal door                                                                      |
| 401    | `API_KEY_INVALID`            | a malformed, unknown, wrong, revoked, disabled or expired key, an address it may not use, or no `apiKeys` option |
| 403    | `API_KEY_WITHOUT_ACCOUNT`    | a valid key whose account is gone                                                                                |
| 403    | `ACCOUNT_RIGHT_MISSING`      | the key lacks a right the route demands, or its account an entry right; the message names them                   |
| 503    | `ACCOUNT_RIGHTS_UNAVAILABLE` | the resolver answered null or threw; nothing was done                                                            |
| 401    | `SIGNATURE_INVALID`          | a signature that does not verify (unknown client, bad signature, replay, clock skew), or no `hmac` option        |
| 403    | `SIGNATURE_REFUSED`          | the verifier refused it on its own terms (an address the credential may not use)                                 |
| 403    | `SIGNED_CLIENT_NOT_ALLOWED`  | a valid signature from a client id not in `allowedClientIds`                                                     |
| 503    | `SIGNATURE_UNAVAILABLE`      | the signature could not be checked (its store does not answer); nothing was done                                 |
| 403    | `INTERNAL_ONLY`              | a key or a signed call on a route that opens the internal door alone                                             |
| 403    | `DOOR_NOT_ALLOWED`           | the route's `doors` do not open the door the call came through                                                   |

The messages are in [`wire-contract.md`](./wire-contract.md). Any other error, such as a key store whose database is
down, is not a refusal: the middleware hands it to `next(error)`. The error handler answers the refusals of
`auth.check()` like the middleware, and leaves everything else to Express:

```ts
// src/http/error-handler.ts
import type { ErrorRequestHandler } from "express";
import { isRouteAuthError } from "@naskot/node-route-auth-core";

export const errorHandler: ErrorRequestHandler = (error: unknown, _req, res, next) => {
  // A refusal thrown by auth.check(): the same answer as the middleware's.
  if (isRouteAuthError(error)) {
    res.status(error.status).json(error.toJSON());
    return;
  }

  // Not a refusal: Express's own handler answers it, a 500 for a key store that throws, a 400 for a malformed body.
  next(error);
};
```

`isRouteAuthError` recognises a refusal by its shape, so two copies of the library in one process still recognise
each other's.

## 7) The five rules, played

The POC (`poc/`) plays one scenario against a NestJS target. Here is the same scenario on the Express app above: the
service and the routes do not change, the container hands them stand-ins for x-core and for the database. Every value
comes from `poc/docker-compose.yml` and is POC-only.

The accounts, as the stand-in for x-core holds them now (two routes change them at run time):

| Account | Holds now                                                          |
| ------- | ------------------------------------------------------------------ |
| `alice` | `access`, `servers:::view-servers`, `databases:::create-databases` |
| `bob`   | `access`, `servers:::view-servers`                                 |
| `carol` | deleted                                                            |

The keys, each created by an account and ticked right by right (`<prefix>.<secret>`, from `POC_KEY_*`):

| Key          | Prefix      | Owner                        | Ticked for                                               | Holds                                         |
| ------------ | ----------- | ---------------------------- | -------------------------------------------------------- | --------------------------------------------- |
| `KEY_SAME`   | `pk_same`   | `alice`                      | `servers:::view-servers`, `databases:::create-databases` | the same as alice                             |
| `KEY_LESS`   | `pk_less`   | `alice`                      | `servers:::view-servers`                                 | fewer than alice                              |
| `KEY_MORE`   | `pk_more`   | `bob`                        | `servers:::view-servers`, `databases:::create-databases` | `servers:::view-servers`: bob lacks the other |
| `KEY_ORPHAN` | `pk_orphan` | was carol's: `ownerId: null` | `servers:::view-servers`                                 | nothing                                       |

The signed callers: `svc_app`, accepted, and `other_app`, whose credential is valid but not in `allowedClientIds`. Two
rights no account holds: `system:::shutdown` and `poc:::manage-accounts`. Only root passes them: a signed call, or the internal door, which holds every right.

### The stand-ins

```ts
// src/poc/account-directory.ts
/** The POC's stand-in for x-core: the rights each account holds NOW, changed at run time. */
export class AccountDirectory {
  private readonly held = new Map<string, Set<string>>();

  constructor(accounts: Record<string, readonly string[]>) {
    for (const [account, rights] of Object.entries(accounts)) this.held.set(account, new Set(rights));
  }

  /** Null for an account that does not exist. */
  rightsOf(account: string) {
    const rights = this.held.get(account);
    return rights ? [...rights] : null;
  }

  grant(account: string, right: string) {
    this.held.get(account)?.add(right);
    return this.rightsOf(account);
  }

  revoke(account: string, right: string) {
    this.held.get(account)?.delete(right);
    return this.rightsOf(account);
  }
}
```

```ts
// src/poc/memory-keys.ts
import { parseApiKey } from "@naskot/node-route-auth-core";
import type { ApiKeyRecord, ApiKeyStore, KeyRightsResolver } from "@naskot/node-route-auth-core";
import type { AccountDirectory } from "./account-directory.js";

/** A key as the POC holds it: its record (the hash of its secret, never the secret) and the rights ticked for it. */
export interface PocKey {
  record: ApiKeyRecord;
  granted: readonly string[];
}

export function pocKey(
  name: string,
  presented: string,
  ownerId: string | null,
  granted: readonly string[],
  hashSecret: (secret: string) => string
) {
  const parsed = parseApiKey(presented);
  if (!parsed) throw new Error(`${name} must read <prefix>.<secret>`);

  const record: ApiKeyRecord = {
    id: name.toLowerCase(),
    name,
    prefix: parsed.prefix,
    secretHash: hashSecret(parsed.secret),
    allowedIps: [],
    ownerId,
  };
  return { record, granted } satisfies PocKey;
}

export class MemoryApiKeyStore implements ApiKeyStore {
  constructor(private readonly keys: readonly PocKey[]) {}

  findByPrefix(prefix: string) {
    return Promise.resolve(this.keys.find((key) => key.record.prefix === prefix)?.record ?? null);
  }
}

/** Both halves at every keyed call: the key's ticks, and what its account holds in the directory at that moment. */
export class DirectoryRightsResolver implements KeyRightsResolver {
  constructor(
    private readonly keys: readonly PocKey[],
    private readonly directory: AccountDirectory
  ) {}

  rightsOf(key: { keyId: string; accountId: string }) {
    const granted = this.keys.find((known) => known.record.id === key.keyId)?.granted;
    const account = this.directory.rightsOf(key.accountId);
    return Promise.resolve(granted && account ? { granted, account } : null);
  }
}
```

The two routes that change what an account holds, as x-core would. They demand a right no account holds, so no key
may call them: a signed caller may, and so may a call through the internal port, which holds every right too:

```ts
// src/poc/accounts.router.ts
import { Router } from "express";
import type { RouteAuthService } from "../auth/route-auth.service.js";
import type { AccountDirectory } from "./account-directory.js";

function changeIn(body: unknown) {
  if (typeof body !== "object" || body === null) return null;

  const account: unknown = Reflect.get(body, "account");
  const right: unknown = Reflect.get(body, "right");
  return typeof account === "string" && typeof right === "string" ? { account, right } : null;
}

export function accountsRouter(auth: RouteAuthService, directory: AccountDirectory) {
  const router = Router();
  const manage = auth.requireRights("poc:::manage-accounts");

  router.post("/poc/accounts/revoke", manage, (req, res) => {
    const change = changeIn(req.body);
    if (!change) {
      res.status(400).json({ code: "BAD_REQUEST", message: "Expected { account, right }" });
      return;
    }
    res.json({ account: change.account, rights: directory.revoke(change.account, change.right) });
  });

  router.post("/poc/accounts/grant", manage, (req, res) => {
    const change = changeIn(req.body);
    if (!change) {
      res.status(400).json({ code: "BAD_REQUEST", message: "Expected { account, right }" });
      return;
    }
    res.json({ account: change.account, rights: directory.grant(change.account, change.right) });
  });

  return router;
}
```

The scenario's container swaps the dependencies and mounts the accounts router through `createApp`'s `routers`; the
service and the API routes are the ones above:

```ts
// src/poc/container.ts
import { hashClientSecret, initializeHmacHttpAuth } from "@naskot/node-hmac-auth-core";
import type { RedisLikeClient } from "@naskot/node-hmac-auth-core";
import { sha256PepperHasher } from "@naskot/node-route-auth-core";
import { createApp } from "../app.js";
import { InternalDoor } from "../auth/internal-door.js";
import { RouteAuthService } from "../auth/route-auth.service.js";
import { required } from "../config.js";
import { AccountDirectory } from "./account-directory.js";
import { accountsRouter } from "./accounts.router.js";
import { DirectoryRightsResolver, MemoryApiKeyStore, pocKey } from "./memory-keys.js";

const VIEW_SERVERS = "servers:::view-servers";
const CREATE_DATABASES = "databases:::create-databases";

export function loadPocSettings() {
  return {
    port: Number(required("PORT")),
    internalPort: Number(required("INTERNAL_PORT")),
    redisUrl: required("REDIS_URL"),
    hmacNamespace: required("HMAC_NAMESPACE"),
    hmacSecretToken: required("HMAC_SECRET_TOKEN"),
    svcAppSecret: required("SVC_APP_SECRET"),
    otherAppSecret: required("OTHER_APP_SECRET"),
    apiKeyPepper: required("API_KEY_PEPPER"),
    keySame: required("POC_KEY_SAME"),
    keyLess: required("POC_KEY_LESS"),
    keyMore: required("POC_KEY_MORE"),
    keyOrphan: required("POC_KEY_ORPHAN"),
  };
}

export type PocSettings = ReturnType<typeof loadPocSettings>;

export async function createPocContainer(settings: PocSettings, redis: RedisLikeClient) {
  const directory = new AccountDirectory({
    alice: ["access", VIEW_SERVERS, CREATE_DATABASES],
    bob: ["access", VIEW_SERVERS],
    // carol is deleted: she holds nothing, and the record of her key says ownerId: null.
  });

  const hashSecret = sha256PepperHasher(settings.apiKeyPepper);
  const keys = [
    pocKey("KEY_SAME", settings.keySame, "alice", [VIEW_SERVERS, CREATE_DATABASES], hashSecret),
    pocKey("KEY_LESS", settings.keyLess, "alice", [VIEW_SERVERS], hashSecret),
    // Ticked for a right bob does not hold: that tick gives nothing.
    pocKey("KEY_MORE", settings.keyMore, "bob", [VIEW_SERVERS, CREATE_DATABASES], hashSecret),
    pocKey("KEY_ORPHAN", settings.keyOrphan, null, [VIEW_SERVERS], hashSecret),
  ];

  const httpAuth = initializeHmacHttpAuth({ redis, namespace: settings.hmacNamespace, secretToken: settings.hmacSecretToken });
  // Both credentials verify; only svc_app is accepted below.
  await httpAuth.clients.setSecretHash("svc_app", hashClientSecret(settings.svcAppSecret, settings.hmacSecretToken));
  await httpAuth.clients.setSecretHash("other_app", hashClientSecret(settings.otherAppSecret, settings.hmacSecretToken));

  const internalDoor = new InternalDoor();
  const auth = new RouteAuthService({
    store: new MemoryApiKeyStore(keys),
    hashSecret,
    rights: new DirectoryRightsResolver(keys, directory),
    entryRights: ["access"],
    verifier: httpAuth,
    allowedClientIds: ["svc_app"],
    internalDoor,
  });

  return { app: createApp(auth, { routers: [accountsRouter(auth, directory)] }), internalDoor };
}
```

```ts
// src/poc/main.ts
import { createServer } from "node:http";
import { createClient } from "redis";
import { createPocContainer, loadPocSettings } from "./container.js";

const settings = loadPocSettings();
const redis = createClient({ url: settings.redisUrl });
redis.on("error", (error: unknown) => console.error("Redis:", error));
await redis.connect();
const { app, internalDoor } = await createPocContainer(settings, redis);

app.listen(settings.port);
createServer(internalDoor.listener(app)).listen(settings.internalPort);
```

### Calling it

A key is one header. A signed call is four, which `createHttpSignedFetchClient` computes over the method, the path
with its query, a timestamp, a nonce and the body it sends; it hashes its plain secret with the same token the target
stored it with (`HMAC_SECRET_TOKEN`, shared by both ends in the POC):

```ts
import { createHttpSignedFetchClient } from "@naskot/node-hmac-auth-core";

const env = (name: string) => process.env[name] ?? "";
const base = env("TARGET_BASE_URL");

// An API key.
await fetch(`${base}/servers`, { headers: { "x-api-key": env("POC_KEY_SAME") } });

// A signed call.
const svcApp = createHttpSignedFetchClient({
  clientId: "svc_app",
  secret: env("SVC_APP_SECRET"),
  hashToken: env("HMAC_SECRET_TOKEN"),
});
await svcApp(`${base}/databases`, { method: "POST", body: { name: "orders" } });
```

### What each call is answered

In this order, on the public port (`:3000`) unless said otherwise.

**A. A route protected by an API key and by HMAC** (rule 1), `GET /protected`:

| Caller            | Answer                                 |
| ----------------- | -------------------------------------- |
| nothing           | 401 `API_KEY_MISSING`                  |
| `KEY_SAME`        | 200 `{ "ok": true, "via": "api-key" }` |
| `svc_app`, signed | 200 `{ "ok": true, "via": "hmac" }`    |

**B. A permission the key was not given: the key is refused, HMAC passes** (rule 2), `POST /databases` with
`{ "name": "orders" }`:

| Caller     | Answer                                                  | Why                                           |
| ---------- | ------------------------------------------------------- | --------------------------------------------- |
| `KEY_LESS` | 403 `ACCOUNT_RIGHT_MISSING`                             | alice holds the right, the key was not ticked |
| `svc_app`  | 200 `{ "created": { "name": "orders" }, "by": "hmac" }` | a signed caller is never asked for rights     |

**C. A permission the key was given: the key passes, HMAC too** (rule 3), `POST /databases`:

| Caller     | Answer                                                     | Why                        |
| ---------- | ---------------------------------------------------------- | -------------------------- |
| `KEY_SAME` | 200 `{ "created": { "name": "orders" }, "by": "api-key" }` | ticked, and alice holds it |
| `svc_app`  | 200 `{ "created": { "name": "orders" }, "by": "hmac" }`    | every right                |

**D. Every key belongs to an account; HMAC belongs to none and is root** (rule 4):

| Caller       | Call                    | Answer                            | Why                                                |
| ------------ | ----------------------- | --------------------------------- | -------------------------------------------------- |
| `KEY_SAME`   | `GET /me`               | 200, `via: "api-key"`             | the key acts for its account: `accountId: "alice"` |
| `KEY_ORPHAN` | `GET /protected`        | 403 `API_KEY_WITHOUT_ACCOUNT`     | the secret matched, the account is gone            |
| `svc_app`    | `GET /me`               | 200, `via: "hmac"`                | `fullAccess: true`, and no `accountId`             |
| `svc_app`    | `POST /system/shutdown` | 200 `{ "shutdown": "simulated" }` | root holds a right no account holds                |
| `KEY_SAME`   | `POST /system/shutdown` | 403 `ACCOUNT_RIGHT_MISSING`       | no account holds it, so no key does                |

The two bodies of `GET /me`:

```json
{ "via": "api-key", "keyId": "key_same", "keyName": "KEY_SAME", "keyPrefix": "pk_same", "accountId": "alice" }
```

```json
{ "via": "hmac", "clientId": "svc_app", "fullAccess": true }
```

**E. A key holds its account's rights or fewer, never more** (rule 5), in this order:

| Caller     | Call                        | Answer                      | Why                                                      |
| ---------- | --------------------------- | --------------------------- | -------------------------------------------------------- |
| `KEY_MORE` | `GET /servers`              | 200                         | ticked, and bob holds it                                 |
| `KEY_MORE` | `POST /databases`           | 403 `ACCOUNT_RIGHT_MISSING` | ticked, but bob does not hold it: the tick gives nothing |
| `KEY_SAME` | `POST /databases`           | 200                         | the same rights as alice                                 |
| `KEY_LESS` | `GET /servers`              | 200                         | fewer rights than alice, this one among them             |
| `KEY_LESS` | `POST /databases`           | 403 `ACCOUNT_RIGHT_MISSING` | alice holds it, the key was not ticked for it            |
| `KEY_SAME` | `POST /poc/accounts/revoke` | 403 `ACCOUNT_RIGHT_MISSING` | `poc:::manage-accounts`: no account holds it             |
| `svc_app`  | `POST /poc/accounts/revoke` | 200                         | root takes `servers:::view-servers` from alice           |
| `KEY_SAME` | `GET /servers`              | 403 `ACCOUNT_RIGHT_MISSING` | alice lost it: her key loses it at its very next call    |
| `svc_app`  | `POST /poc/accounts/grant`  | 200                         | root gives it back                                       |
| `KEY_SAME` | `GET /servers`              | 200                         | the key holds it again, at once                          |

Both changes send `{ "account": "alice", "right": "servers:::view-servers" }`. The revoke answers
`{ "account": "alice", "rights": ["access", "databases:::create-databases"] }`, the grant
`{ "account": "alice", "rights": ["access", "databases:::create-databases", "servers:::view-servers"] }`. Neither key
was touched: only what their account holds changed.

**F. Signed calls and keys that do not verify:**

| Caller                                | Call              | Answer                          | Why                                                            |
| ------------------------------------- | ----------------- | ------------------------------- | -------------------------------------------------------------- |
| `other_app`, signed                   | `GET /protected`  | 403 `SIGNED_CLIENT_NOT_ALLOWED` | a valid signature, from a client id not accepted               |
| `svc_app`, body changed after signing | `POST /databases` | 401 `SIGNATURE_INVALID`         | the SHA-256 of the body no longer matches                      |
| `pk_same.<wrong secret>`              | `GET /protected`  | 401 `API_KEY_INVALID`           | a known prefix, a wrong secret: the same 401 as an unknown key |

**G. The internal door:**

| Caller              | Call                 | Answer                 |
| ------------------- | -------------------- | ---------------------- |
| `KEY_SAME`          | `GET /internal/ping` | 403 `INTERNAL_ONLY`    |
| nothing, on `:3001` | `GET /internal/ping` | 200 `{ "pong": true }` |

## 8) Production notes

- **Config.** `config.ts` reads `PORT`, `INTERNAL_PORT`, `TRUST_PROXY`, `DATABASE_URL`, `REDIS_URL`, `API_KEY_PEPPER`
  (the same as the app that mints the keys), `API_KEY_ENTRY_RIGHTS`, `ACCOUNT_RIGHTS_URL`, `ACCOUNT_RIGHTS_TOKEN`,
  `HMAC_NAMESPACE`, `HMAC_SECRET_TOKEN` and `HMAC_ALLOWED_CLIENT_IDS`. The library reads none of them.
- **One instance.** Build `RouteAuthService` once. When the resolver answers null or throws, the call is refused 503
  `ACCOUNT_RIGHTS_UNAVAILABLE`, and that account and key are refused again without asking for `unreadableTtlMs`
  (5000 ms by default) so a resolver that hangs is not dialled by every call; a success clears it. That memo lives in
  the instance.
- **Raw body.** `express.json({ verify: captureRawBody })` runs before the routes. Give `express.text`,
  `express.urlencoded` or `express.raw` the same `verify` when signed calls send those bodies: a body no parser kept
  is hashed as an empty one: a call that signed it fails (401 `SIGNATURE_INVALID`), and one signed over an empty body
  passes with a body nothing covers. Multer keeps no raw body: a route that takes a file takes
  `auth.guard({ rights: [...], doors: ["api-key", "internal"] })`.
- **Mount anywhere.** The path a signature covers is `originalUrl`, mount prefix and query included: a router may sit
  under any prefix.
- **Trust proxy.** Behind a reverse proxy, set `trust proxy` so that `req.ip` is the client: a key's `allowedIps` are
  matched on it, and the verifier reads it for a credential's allowed addresses.
- **Internal door.** An internal caller holds every right, like a signed one. Never publish the internal port to a
  host, and let `isInternal` read the listener's stamp, never a header. A key presented on the internal port is still
  judged as a key.
- **Rights resolver.** It is called at every keyed call, a route that demands nothing included: give it a timeout.
  Rights that could not be read never open anything.
- **Key store.** Read at every call: index `api_keys.prefix`. A store that throws is not a refusal: it goes to
  `next(error)`, and the answer is a 500, never a 401.
- **No oracle.** Every reason a key fails is the same 401 `API_KEY_INVALID`: telling an unknown prefix from a wrong
  secret or a wrong address hands a probe half of a key. `API_KEY_WITHOUT_ACCOUNT` is told only once the secret
  matched.
- **Accepted client ids.** A signed caller holds every right: keep `allowedClientIds` short and explicit. Empty, every
  signed call is refused.
- **Hasher.** Changing `hashSecret` (to `hmacSha256PepperHasher`, say) invalidates every key minted with the previous
  one.
- **Key header.** `apiKeys.header` renames `x-api-key` (pass it through `createRouteAuth` in the service).

See also [`nestjs.md`](./nestjs.md) for the same rules on NestJS, [`architecture.md`](./architecture.md) for why the
library works this way, and [`wire-contract.md`](./wire-contract.md) for what travels on the wire.
