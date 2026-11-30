# POC

End-to-end proof of `@naskot/node-route-auth-core`: a NestJS API guarded by the library, a Redis holding the
signed-call credentials, and a client that plays every case over HTTP and prints what it expected next to what it got.
The scenario plays the five rules below one section at a time, with real keys, real signatures and real HTTP calls.
The only stand-in is x-core: the target keeps its accounts, and the rights each one holds, in memory.

Run it from `poc/` with `docker compose up --build --abort-on-container-exit --exit-code-from client`, then
`docker compose down` (see [Run](#run)).

## The rules it proves

| Rule | What                                                                                                                                                                                                                                            | Section |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| 1    | A route is protected by an API key **or** an HMAC signed call: both doors open it.                                                                                                                                                              | A       |
| 2    | A route demands a permission the key was not given: the key is refused, the HMAC call passes.                                                                                                                                                   | B       |
| 3    | A route demands a permission the key was given: the key passes, and the HMAC call passes too.                                                                                                                                                   | C       |
| 4    | Every API key belongs to an account: a key whose account is gone opens nothing (403 `API_KEY_WITHOUT_ACCOUNT`). An HMAC caller belongs to no account and is root: it holds every right, even one no account holds.                              | D       |
| 5    | A key inherits the permissions of the account that created it: the same or fewer, never more. Ticking a right for a key that its account does not hold gives nothing. When the account loses a right, its keys lose it at their very next call. | E       |

Three more sections: signed calls and keys that do not verify (F) and the internal door (G) check that nothing else
gets in, and a rule on the controller and another on the handler (H) shows that Nest runs the guard twice while the
library checks the request once.

What the library does to hold these rules (`src/core/route-auth.ts`, `src/core/rights.ts`,
`src/nestjs/route-auth.guard.ts`):

- A key holds `granted ∩ account`: the rights ticked for it, kept only while its account holds them too. Both halves
  come from the application's `KeyRightsResolver`, read at every keyed call; nothing successful is cached.
- A key record whose `ownerId` is `null` is refused with `API_KEY_WITHOUT_ACCOUNT` while the caller is being
  identified, before the route's rule is applied.
- A signed caller is `{ via: "hmac", clientId, fullAccess: true }`, with no account: once its signature verifies and its
  client id is accepted, no rights check applies to it.
- `entryRights` (`["access"]` here) are checked on the account, on every keyed call.
- The NestJS guard checks a request once: declared on a controller and on its handler, Nest runs it twice, both times
  with the handler's rule, and the second run lets through what the first checked, so a signed call's nonce is spent
  once (section H).

## Stack

| Service  | Role                                                                                                            |
| -------- | --------------------------------------------------------------------------------------------------------------- |
| `redis`  | Store of the signed-call credentials and of their nonces (`initializeHmacHttpAuth`)                             |
| `target` | NestJS API guarded by `RouteAuthModule.forRootAsync(...)`, public door on `:3000`, internal door on `:3001`     |
| `client` | Plain Node script: plays sections A to H against the target, then exits `0` only when every case is as expected |

The target references the library as `file:../..`: its Dockerfile builds the library from this working tree first,
then installs it with `--install-links`, so the library's `@nestjs/*` imports resolve to the target's own copies (one
`Reflector`). The client only signs and calls: it needs `@naskot/node-hmac-auth-core`, not this library.

No port is published on the host: the client reaches both doors over the compose network. In a real stack only the
public port is published, and the internal one stays on the docker network.

## Environment

Every value is POC-only and lives in `docker-compose.yml`. The secrets are written once, under the `x-poc-secrets`
anchor merged into both services: the target stores their hashes, the client presents them.

| Variable              | Service | What                                                                                                     |
| --------------------- | ------- | -------------------------------------------------------------------------------------------------------- |
| `HMAC_SECRET_TOKEN`   | both    | What a signed-call secret is hashed with: the target stores that hash in Redis, the client signs with it |
| `SVC_APP_SECRET`      | both    | Secret of `svc_app`, the accepted signed caller                                                          |
| `OTHER_APP_SECRET`    | both    | Secret of `other_app`, a valid credential whose client id is not accepted                                |
| `POC_KEY_SAME`        | both    | `KEY_SAME`, `pk_same.<secret>`                                                                           |
| `POC_KEY_LESS`        | both    | `KEY_LESS`, `pk_less.<secret>`                                                                           |
| `POC_KEY_MORE`        | both    | `KEY_MORE`, `pk_more.<secret>`                                                                           |
| `POC_KEY_ORPHAN`      | both    | `KEY_ORPHAN`, `pk_orphan.<secret>`                                                                       |
| `PORT`                | target  | `3000`, the public door                                                                                  |
| `INTERNAL_PORT`       | target  | `3001`, the internal door                                                                                |
| `REDIS_URL`           | target  | `redis://redis:6379`                                                                                     |
| `HMAC_NAMESPACE`      | target  | `route-auth-poc`, the namespace of the credentials in Redis                                              |
| `API_KEY_PEPPER`      | target  | The pepper of `sha256PepperHasher`, which hashes the secret of each key                                  |
| `TARGET_BASE_URL`     | client  | `http://target:3000`                                                                                     |
| `TARGET_INTERNAL_URL` | client  | `http://target:3001`                                                                                     |

An API key reads `<prefix>.<secret>`. The target keeps the prefix in the clear and the hash of the secret, never the
key itself: a lookup matches on the prefix, then the secret is hashed and compared in constant time. A signed-call
credential is kept the same way: at boot the target writes `hashClientSecret(secret, HMAC_SECRET_TOKEN)` to Redis
(`clients.setSecretHash`), and the client's `createHttpSignedFetchClient({ clientId, secret, hashToken })` derives the
same hash to sign with.

## Accounts, keys and signed callers

### Accounts

The target stands in for x-core: it keeps each account and the rights it holds **now**. `POST /poc/accounts/revoke`
and `POST /poc/accounts/grant` change them at runtime, and the next keyed call reads the change.

| Account | Holds now                                                          |
| ------- | ------------------------------------------------------------------ |
| `alice` | `access`, `servers:::view-servers`, `databases:::create-databases` |
| `bob`   | `access`, `servers:::view-servers`                                 |
| `carol` | deleted: no longer listed                                          |

`access` is the entry right: an account must hold it for any of its keys to open anything.

### API keys

Each key was created by an account, and rights were ticked for it one by one. What it holds at a call is what was
ticked **and** what its account holds at that moment.

| Key          | Variable         | Prefix      | Created by                         | Ticked for the key                                       | What it holds                                                                     |
| ------------ | ---------------- | ----------- | ---------------------------------- | -------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `KEY_SAME`   | `POC_KEY_SAME`   | `pk_same`   | `alice`                            | `servers:::view-servers`, `databases:::create-databases` | Both: the same as `alice`                                                         |
| `KEY_LESS`   | `POC_KEY_LESS`   | `pk_less`   | `alice`                            | `servers:::view-servers`                                 | `servers:::view-servers`: fewer than `alice`                                      |
| `KEY_MORE`   | `POC_KEY_MORE`   | `pk_more`   | `bob`                              | `servers:::view-servers`, `databases:::create-databases` | `servers:::view-servers` only: `bob` does not hold `databases:::create-databases` |
| `KEY_ORPHAN` | `POC_KEY_ORPHAN` | `pk_orphan` | `carol`, deleted: `ownerId` `null` | `servers:::view-servers`, never read                     | Nothing: refused before its rights are read                                       |

### Signed callers

Both credentials are written to Redis at boot; only `svc_app` is in `allowedClientIds`.

| Client id   | Signature | Accepted | What it holds                                     |
| ----------- | --------- | -------- | ------------------------------------------------- |
| `svc_app`   | valid     | yes      | Every right: root, with no account                |
| `other_app` | valid     | no       | Nothing: refused with `SIGNED_CLIENT_NOT_ALLOWED` |

### Rights no account holds

`system:::shutdown` and `poc:::manage-accounts`. No key can hold them, whatever was ticked for it: only root passes, a signed call or the internal door, which holds every right.

## Routes

| Route                       | Guard                                                                                            | Answer                                                |
| --------------------------- | ------------------------------------------------------------------------------------------------ | ----------------------------------------------------- |
| `GET /health`               | none                                                                                             | `{ ok: true }`, polled by the compose healthcheck     |
| `GET /protected`            | `@RouteAuth()`: a key or a signed call, no right                                                 | `{ ok: true, via }`                                   |
| `GET /servers`              | `@RequireRights("servers:::view-servers")`                                                       | `{ servers: ["alpha", "beta"] }`                      |
| `POST /databases`           | `@RequireRights("databases:::create-databases")`                                                 | `{ created: <body>, by: <via> }`                      |
| `POST /system/shutdown`     | `@RequireRights("system:::shutdown")`                                                            | `{ shutdown: "simulated" }`                           |
| `POST /poc/accounts/revoke` | `@RequireRights("poc:::manage-accounts")`                                                        | `{ account, rights }`: what it holds after the change |
| `POST /poc/accounts/grant`  | `@RequireRights("poc:::manage-accounts")`                                                        | `{ account, rights }`: what it holds after the change |
| `GET /me`                   | `@RouteAuth()`                                                                                   | The caller, from `@CurrentCaller()`                   |
| `GET /internal/ping`        | `@InternalOnly()`                                                                                | `{ pong: true }`                                      |
| `GET /reports/export`       | `@RouteAuth()` on `ReportsController`, `@RequireRights("servers:::view-servers")` on the handler | `{ exported: true, by: <via> }`                       |

Every `POST` answers 200 (`@HttpCode(200)`). `revoke` and `grant` take the JSON body
`{ "account": "...", "right": "..." }`: another body is a 400, an account that does not exist a 404.

## Inside the target

The application provides the three services the library asks for, and `RouteAuthModule.forRootAsync` injects them.

| File                    | What                                                                                                                                      |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `env.ts`                | `requiredEnv(name)`: every value comes from `docker-compose.yml`, the POC has no default of its own                                       |
| `rights.ts`             | The rights of the POC: `access` (the entry right), the two the accounts hold, and the two only root passes                                |
| `accounts.ts`           | `AccountDirectory`: the stand-in for x-core, each account and what it holds now                                                           |
| `api-keys.ts`           | `ApiKeyRepository`, the `ApiKeyStore`: each key's record (prefix, hash of the secret, `ownerId`) and what was ticked for it               |
| `key-rights.service.ts` | `KeyRightsService`, the `KeyRightsResolver`: `{ granted, account }` read at every keyed call, kept nowhere                                |
| `hmac.ts`               | `createHmacHttpAuth`, the `SignatureVerifier`: connects Redis and writes both signed-call credentials before the first call               |
| `auth-stores.module.ts` | `AuthStoresModule`: provides and exports `AccountDirectory`, `ApiKeyRepository`, `KeyRightsService` and the verifier (`HMAC_HTTP_AUTH`)   |
| `app.module.ts`         | `RouteAuthModule.forRootAsync({ imports, inject, useFactory })`: `entryRights: ["access"]`, `allowedClientIds: ["svc_app"]`, `isInternal` |
| `internal-door.ts`      | The requests heard on the internal listener: a header could be forged from outside, the identity of the request object cannot             |
| `main.ts`               | `NestFactory.create(AppModule, { rawBody: true })` on `PORT`, and the internal listener on `INTERNAL_PORT`                                |
| `poc.controller.ts`     | The routes of sections A to G                                                                                                             |
| `reports.controller.ts` | `ReportsController`: `@RouteAuth()` on the class, `@RequireRights("servers:::view-servers")` on `GET /reports/export` (section H)         |

Constructor injections name their token with `@Inject(...)`: `tsx` compiles with esbuild, which emits no decorator
metadata.

## The cases, section by section

The client prints a heading per section, then one line per case. A refusal answers `{ "code": "...", "message": "..." }`
with its status. A case passes only when the status, the code (for a refusal) and its body check, where there is one,
all match.

### A. A route protected by an API key and by HMAC

Rule 1. `GET /protected` demands no right: it only wants to know who is calling.

| Caller           | Expected              | Why                                                                |
| ---------------- | --------------------- | ------------------------------------------------------------------ |
| nothing          | 401 `API_KEY_MISSING` | No key, no signature, and the public port is not the internal door |
| `KEY_SAME`       | 200                   | The key door opens it                                              |
| `svc_app` signed | 200                   | The signed-call door opens it too                                  |

### B. A permission the key was not given: the key is refused, HMAC passes

Rule 2. `POST /databases` with the JSON body `{ "name": "orders" }`, which demands `databases:::create-databases`.

| Caller           | Expected                    | Why                                                                                                         |
| ---------------- | --------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `KEY_LESS`       | 403 `ACCOUNT_RIGHT_MISSING` | `alice` holds the right, but it was not ticked for this key: an account's rights are a ceiling, not a grant |
| `svc_app` signed | 200                         | Root: no rights check on a signed caller                                                                    |

### C. A permission the key was given: the key passes, HMAC too

Rule 3. The same `POST /databases`.

| Caller           | Expected | Why                                                      |
| ---------------- | -------- | -------------------------------------------------------- |
| `KEY_SAME`       | 200      | Ticked for the key, and held by `alice`: `by: "api-key"` |
| `svc_app` signed | 200      | Root, as in B: `by: "hmac"`                              |

### D. Every key belongs to an account; HMAC belongs to none and is root

Rule 4.

| Caller           | Request                 | Expected                                                                  | Why                                                                                                         |
| ---------------- | ----------------------- | ------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `KEY_SAME`       | `GET /me`               | 200, body check `via` is `"api-key"` and `accountId` is `"alice"`         | A key acts for the account that created it                                                                  |
| `KEY_ORPHAN`     | `GET /protected`        | 403 `API_KEY_WITHOUT_ACCOUNT`                                             | Its prefix and secret are right, but its account is gone: refused at the door, even where no right is asked |
| `svc_app` signed | `GET /me`               | 200, body check `via` is `"hmac"`, `fullAccess` is `true`, no `accountId` | A signed caller belongs to no account                                                                       |
| `svc_app` signed | `POST /system/shutdown` | 200                                                                       | No account holds `system:::shutdown`, root does                                                             |
| `KEY_SAME`       | `POST /system/shutdown` | 403 `ACCOUNT_RIGHT_MISSING`                                               | `alice` does not hold it, so none of her keys can                                                           |

### E. A key holds its account's rights or fewer, never more

Rule 5. Played in this order: the revoke and the grant change what `alice` holds in the middle of the run. Every call to
them carries the JSON body `{ "account": "alice", "right": "servers:::view-servers" }`.

| Caller           | Request                     | Expected                    | Why                                                                                                |
| ---------------- | --------------------------- | --------------------------- | -------------------------------------------------------------------------------------------------- |
| `KEY_MORE`       | `GET /servers`              | 200                         | Ticked for the key and held by `bob`                                                               |
| `KEY_MORE`       | `POST /databases`           | 403 `ACCOUNT_RIGHT_MISSING` | Ticked for the key, but `bob` does not hold it: ticking a right the account lacks gives nothing    |
| `KEY_SAME`       | `POST /databases`           | 200                         | The same rights as `alice`: it passes wherever she would                                           |
| `KEY_LESS`       | `GET /servers`              | 200                         | Fewer rights than `alice`: it passes on what it has                                                |
| `KEY_LESS`       | `POST /databases`           | 403 `ACCOUNT_RIGHT_MISSING` | ...and is refused on the rest                                                                      |
| `KEY_SAME`       | `POST /poc/accounts/revoke` | 403 `ACCOUNT_RIGHT_MISSING` | No account holds `poc:::manage-accounts`, so no key can change an account: `alice` keeps her right |
| `svc_app` signed | `POST /poc/accounts/revoke` | 200                         | Root takes `servers:::view-servers` from `alice`                                                   |
| `KEY_SAME`       | `GET /servers`              | 403 `ACCOUNT_RIGHT_MISSING` | Still ticked for the key, but `alice` no longer holds it: lost at the very next call               |
| `svc_app` signed | `POST /poc/accounts/grant`  | 200                         | Root gives it back                                                                                 |
| `KEY_SAME`       | `GET /servers`              | 200                         | Back at the very next call: the key itself was never touched, and nothing was cached               |

The grant puts `alice` back where she started: the run ends with the accounts of the table above.

### F. Signed calls and keys that do not verify

| Caller                          | Request           | Expected                        | Why                                                                                                            |
| ------------------------------- | ----------------- | ------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `other_app` signed              | `POST /databases` | 403 `SIGNED_CLIENT_NOT_ALLOWED` | Its signature verifies, but its client id is not in `allowedClientIds`: a valid credential is not enough       |
| `svc_app` signed, tampered body | `POST /databases` | 401 `SIGNATURE_INVALID`         | It signs `{ "name": "orders" }` and sends `{ "name": "everything" }`: the body no longer matches its signature |
| `pk_same.not-the-secret`        | `GET /protected`  | 401 `API_KEY_INVALID`           | A known prefix with a wrong secret: the same answer as an unknown key, so a probe learns nothing               |

### G. The internal door

`GET /internal/ping` is guarded by `@InternalOnly()`.

| Caller                                | Expected            | Why                                                                                               |
| ------------------------------------- | ------------------- | ------------------------------------------------------------------------------------------------- |
| `KEY_SAME`, on `:3000`                | 403 `INTERNAL_ONLY` | A valid key, but the route is heard from inside the stack only                                    |
| nothing, on the internal port `:3001` | 200                 | The internal listener marks each request it hears and `isInternal` reads that mark: no key needed |

### H. A rule on the controller and another on the handler

`GET /reports/export` lives in `ReportsController`: `@RouteAuth()` on the class,
`@RequireRights("servers:::view-servers")` on the handler. Nest runs the guard twice, once per place it is declared,
both times with the handler's rule; the library checks the request on the first run and lets the second through.

| Caller           | Expected | Why                                                                                                    |
| ---------------- | -------- | ------------------------------------------------------------------------------------------------------ |
| `svc_app` signed | 200      | Checked once: a second check would spend its nonce again (`REPLAYED_NONCE`), a 401 `SIGNATURE_INVALID` |
| `KEY_SAME`       | 200      | Ticked for the key and held by `alice` again since the grant of E: its rights are read once            |

## Run

From `poc/`:

```sh
docker compose up --build --abort-on-container-exit --exit-code-from client
docker compose down
```

- `--build` rebuilds both images from the working tree, the library first in the target's.
- `--abort-on-container-exit` stops `redis` and `target` as soon as the client exits.
- `--exit-code-from client` makes the command exit with the client's code: `0` when every case is as expected, `1`
  otherwise.
- `docker compose down` removes the containers and the network.

The client waits for the target to be healthy (`GET /health`), then plays A to H in order. The target starts afresh at
every `up`, with the accounts and keys above.

## Output

The client's lines, as a run where every case holds prints them:

```text
[client] == A. A route protected by an API key and by HMAC
[client] PASS nothing -> GET /protected: expected 401 API_KEY_MISSING, actual 401 API_KEY_MISSING
[client] PASS KEY_SAME -> GET /protected: expected 200, actual 200
[client] PASS svc_app signed -> GET /protected: expected 200, actual 200
[client] == B. A permission the key was not given: the key is refused, HMAC passes
[client] PASS KEY_LESS -> POST /databases: expected 403 ACCOUNT_RIGHT_MISSING, actual 403 ACCOUNT_RIGHT_MISSING
[client] PASS svc_app signed -> POST /databases: expected 200, actual 200
[client] == C. A permission the key was given: the key passes, HMAC too
[client] PASS KEY_SAME -> POST /databases: expected 200, actual 200
[client] PASS svc_app signed -> POST /databases: expected 200, actual 200
[client] == D. Every key belongs to an account; HMAC belongs to none and is root
[client] PASS KEY_SAME -> GET /me: expected 200, actual 200
[client]      body check via === "api-key" and accountId === "alice": met, body {"via":"api-key","keyId":"key-same","keyName":"KEY_SAME","keyPrefix":"pk_same","accountId":"alice"}
[client] PASS KEY_ORPHAN -> GET /protected: expected 403 API_KEY_WITHOUT_ACCOUNT, actual 403 API_KEY_WITHOUT_ACCOUNT
[client] PASS svc_app signed -> GET /me: expected 200, actual 200
[client]      body check via === "hmac", fullAccess === true and no accountId: met, body {"via":"hmac","clientId":"svc_app","fullAccess":true}
[client] PASS svc_app signed -> POST /system/shutdown: expected 200, actual 200
[client] PASS KEY_SAME -> POST /system/shutdown: expected 403 ACCOUNT_RIGHT_MISSING, actual 403 ACCOUNT_RIGHT_MISSING
[client] == E. A key holds its account's rights or fewer, never more
[client] PASS KEY_MORE -> GET /servers: expected 200, actual 200
[client] PASS KEY_MORE -> POST /databases: expected 403 ACCOUNT_RIGHT_MISSING, actual 403 ACCOUNT_RIGHT_MISSING
[client] PASS KEY_SAME -> POST /databases: expected 200, actual 200
[client] PASS KEY_LESS -> GET /servers: expected 200, actual 200
[client] PASS KEY_LESS -> POST /databases: expected 403 ACCOUNT_RIGHT_MISSING, actual 403 ACCOUNT_RIGHT_MISSING
[client] PASS KEY_SAME -> POST /poc/accounts/revoke, alice servers:::view-servers: expected 403 ACCOUNT_RIGHT_MISSING, actual 403 ACCOUNT_RIGHT_MISSING
[client] PASS svc_app signed -> POST /poc/accounts/revoke, alice servers:::view-servers: expected 200, actual 200
[client] PASS KEY_SAME -> GET /servers, alice no longer holds it: expected 403 ACCOUNT_RIGHT_MISSING, actual 403 ACCOUNT_RIGHT_MISSING
[client] PASS svc_app signed -> POST /poc/accounts/grant, alice servers:::view-servers: expected 200, actual 200
[client] PASS KEY_SAME -> GET /servers, alice holds it again: expected 200, actual 200
[client] == F. Signed calls and keys that do not verify
[client] PASS other_app signed -> POST /databases: expected 403 SIGNED_CLIENT_NOT_ALLOWED, actual 403 SIGNED_CLIENT_NOT_ALLOWED
[client] PASS svc_app signed, tampered body -> POST /databases: expected 401 SIGNATURE_INVALID, actual 401 SIGNATURE_INVALID
[client] PASS wrong secret on pk_same -> GET /protected: expected 401 API_KEY_INVALID, actual 401 API_KEY_INVALID
[client] == G. The internal door
[client] PASS KEY_SAME -> GET /internal/ping: expected 403 INTERNAL_ONLY, actual 403 INTERNAL_ONLY
[client] PASS internal port -> GET /internal/ping: expected 200, actual 200
[client] == H. A rule on the controller and another on the handler
[client] PASS svc_app signed -> GET /reports/export: expected 200, actual 200
[client] PASS KEY_SAME -> GET /reports/export: expected 200, actual 200
[client] done: 29/29 as expected
```

The last line is the verdict: `[client] done: 29/29 as expected`, one case per row of the tables above.

The code is printed for a refusal only. A case with a body check prints a second line, the check and the body it got.
A case that does not match prints `FAIL`, with the body it got under it; the client then exits `1`, and
`docker compose up` with it.

`docker compose` prints each line behind the name of its container, and the target's own lines come in between, such
as `[target] alice now holds access, databases:::create-databases` when section E takes her right.
