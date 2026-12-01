# Architecture

Contributor reference. `@naskot/node-route-auth-core` answers one question for every route: who is calling, and may
they use this route. A route is opened by an **API key**, by an **HMAC signed call**, or by the application's
**internal door**. The core is framework-agnostic; a NestJS adapter, its Swagger helpers and an Express adapter wrap
it. The library never reads `process.env`: the application reads its own configuration and hands plain options in.

The flow is drawn in [`diagrams/route-auth.puml`](./diagrams/route-auth.puml) ([PNG](./diagrams/route-auth.png)).
What travels on the wire is in [`wire-contract.md`](./wire-contract.md). Who holds which right is in
[Accounts, keys and root](#accounts-keys-and-root), and the [POC](../poc/README.md) plays it end to end.

## Components

```
src/
  core/
    types.ts          The shared contract: requests, the store, the rights resolver, the verifier, callers, rules.
    errors.ts         ROUTE_AUTH_CODES (code -> status), RouteAuthError, isRouteAuthError (duck-typed).
    api-key.ts        parseApiKey, sha256PepperHasher, hmacSha256PepperHasher, secretMatches (constant time).
    ip.ts             ipAllowed: exact addresses, IPv4 CIDR, IPv6 exact, ::ffff: normalised, empty list = anywhere.
    headers.ts        headerValue, isSignedRequest.
    openapi.ts        API_KEY_SCHEME, routeAuthSecuritySchemes: the API key's scheme, the only one documented.
    rights.ts         The rights reader: the resolver, the failure memo. Internal.
    signature.ts      The signed-call door: the verifier and its error mapping. Internal.
    route-auth.ts     DEFAULT_DOORS, createRouteAuth: authenticate, authorize, check.
  index.ts            The public core: everything above but rights.ts and signature.ts.
  nestjs/
    tokens.ts         ROUTE_AUTH, ROUTE_AUTH_NEST_OPTIONS, ROUTE_RULE_METADATA.
    request.ts        NestHttpRequest, RouteAuthNestOptions (adds isInternal).
    route-auth.service.ts   RouteAuthService: builds the core request, delegates to the core.
    route-auth.guard.ts     RouteAuthGuard: reads the rule, authenticates, sets request.routeCaller, authorizes.
    decorators.ts     RouteAuth, RequireRights, InternalOnly, CurrentCaller.
    route-auth.module.ts    RouteAuthModule.forRoot / forRootAsync (global).
    index.ts          The NestJS entry point.
    swagger.ts        ApiRouteAuth, DocumentedRouteAuth, DocumentedRequireRights, addRouteAuthSecuritySchemes.
  express/
    index.ts          routeAuthMiddleware, expressRequestOf, captureRawBody. Structural types, Express never imported.
```

| Entry point                                   | Built from              | Peer it needs                                                      |
| --------------------------------------------- | ----------------------- | ------------------------------------------------------------------ |
| `@naskot/node-route-auth-core`                | `src/index.ts`          | none (depends on `@naskot/node-hmac-auth-core` and `-propagation`) |
| `@naskot/node-route-auth-core/nestjs`         | `src/nestjs/index.ts`   | `@nestjs/common`, `@nestjs/core`                                   |
| `@naskot/node-route-auth-core/nestjs/swagger` | `src/nestjs/swagger.ts` | the above, `@nestjs/swagger`                                       |
| `@naskot/node-route-auth-core/express`        | `src/express/index.ts`  | none (structural types)                                            |

The adapters import the core through `../index.js` only, so they see exactly what an application sees. Nothing in
`src/nestjs` but `swagger.ts` imports `@nestjs/swagger`: an application without Swagger never loads it.

What the application plugs in:

| Option                          | What it is                                                                                 |
| ------------------------------- | ------------------------------------------------------------------------------------------ |
| `apiKeys.store`                 | `ApiKeyStore.findByPrefix(prefix)`: the key record, read at every call.                    |
| `apiKeys.hashSecret`            | How a secret is hashed before the comparison (`sha256PepperHasher(pepper)`, say).          |
| `apiKeys.rights`                | `KeyRightsResolver.rightsOf({ keyId, accountId })`: `{ granted, account }` or null.        |
| `apiKeys.entryRights`           | Rights the key's account must hold on every keyed call (x-core's `access`).                |
| `apiKeys.unreadableTtlMs`       | How long unreadable rights stand before the resolver is asked again. Default 5000.         |
| `apiKeys.header`, `apiKeys.now` | The key header (default `x-api-key`) and the clock (tests).                                |
| `hmac.verifier`                 | `verifyHttpSignature(...)`: `initializeHmacHttpAuth(...)` of node-hmac-auth-core as it is. |
| `hmac.allowedClientIds`         | The client ids a signed call is accepted from.                                             |
| `isInternal` (adapters)         | Whether a request came through the application's internal door.                            |

`apiKeys` absent: the key door is closed. `hmac` absent: the signed-call door is closed. `isInternal` absent: the
internal door never opens.

## The three doors and their order

`authenticate(request)` tries the doors in a fixed order, and the first one the request knocks on decides alone:

1. **API key.** A non-empty `x-api-key` header (trimmed). A key that is presented is always checked, through the
   internal door too: presenting a key is asking to be that key, and a wrong key is a 401 wherever it comes from.
2. **Signed call.** No key, but `x-client-id` and `x-signature` both non-empty. A request carrying a key and a
   signature is a keyed call: its signature is not looked at.
3. **Internal door.** Nothing presented, and the application says the request came from inside
   (`request.internal === true`, set by the adapters from `isInternal`). Nothing a caller sends can set it.

Nothing at all: `API_KEY_MISSING`. There is no fallback from one door to the next: a refused key never falls through
to the internal door, and a refused signature never does either.

## The flow

`check(request, rule)` is `authenticate` then `authorize`, in that order: an unknown key is a 401 before the route
says it is not for it (403). The NestJS guard and the Express middleware are thin: they build the core request
(path = `originalUrl ?? url`, the raw body, the client addresses, the internal flag), put the caller on
`request.routeCaller`, and turn a `RouteAuthError` into the answer `{ code, message }` with its status. The middleware
calls `check` and puts the caller there once it passed. The guard calls `authenticate`, puts the caller there, then
calls `authorize`, so a call `authorize` refuses (`ACCOUNT_RIGHT_MISSING`, `ACCOUNT_RIGHTS_UNAVAILABLE`,
`INTERNAL_ONLY`, `DOOR_NOT_ALLOWED`) still names its caller, for an access trail that reads it. Any other error goes
on to the framework (rethrown by the guard, `next(error)` in the middleware).

`authorize(caller, rule)`:

- `doors = rule.doors ?? DEFAULT_DOORS` (`["api-key", "hmac", "internal"]`). A caller whose door the route does not
  open is refused: `INTERNAL_ONLY` when the route opens the internal door alone, `DOOR_NOT_ALLOWED` otherwise.
- A signed caller and an internal caller are then let in: `rule.rights` is not read for them.
- A keyed caller has its rights read at **every** call, a route that demands nothing included: the entry rights are
  checked on each one, so a key whose account may no longer enter the application opens nothing. A keyed caller
  handed to `authorize` of an instance without a key door is refused `API_KEY_INVALID`: that instance vouches for no
  key.

## Accounts, keys and root

Five rules say who holds which right. Each one is held by the code below, and played by a section of the POC.

1. **A route is protected by an API key or by an HMAC signed call: both doors open it.** A rule that names no doors
   opens all three (`DEFAULT_DOORS`), and `@RouteAuth()`, `@RequireRights(...)` and
   `routeAuthMiddleware(routeAuth, rule)` keep that default. A route opens fewer doors only through `rule.doors`.
   POC section A.
2. **A route that demands a right the key was not given: the key is refused, the signed call passes.** `rule.rights`
   is checked for a keyed caller only: a key that does not hold one of them is refused `403 ACCOUNT_RIGHT_MISSING`,
   while `authorize` lets a signed caller in before any right is read. POC section B.
3. **A route that demands a right the key was given: the key passes, and the signed call too.** A right ticked for
   the key that its account holds now is one of the key's rights. POC section C.
4. **Every API key belongs to an account; a signed caller belongs to none and is root.** A key record carries
   `ownerId`, the account that created the key, and `null` once that account is gone: such a key opens nothing,
   `403 API_KEY_WITHOUT_ACCOUNT` on every route, before the route's doors or rights are looked at. A signed caller is
   `{ via: "hmac", clientId, fullAccess: true }`: no `accountId`, no rights read, no entry rights, and every right
   passes, even one that no account holds. POC section D.
5. **A key inherits the rights of the account that created it: the same or fewer, never more.** The key holds the
   rights ticked for it that its account holds now, read at every call. A right ticked for a key that its account
   does not hold gives nothing. A right the account loses is lost by its keys at their very next call; given back, it
   is again held, from their next call, by the keys that were ticked for it. POC section E.

What each caller holds:

| Caller        | What the route sees (`request.routeCaller`, `@CurrentCaller()`) | Account                 | Rights it holds                                     | Checked at every call                                          |
| ------------- | --------------------------------------------------------------- | ----------------------- | --------------------------------------------------- | -------------------------------------------------------------- |
| API key       | `{ via: "api-key", keyId, keyName, keyPrefix, accountId }`      | `ownerId` of its record | the rights ticked for it that its account holds now | the key record, the account's entry rights, the route's rights |
| Signed call   | `{ via: "hmac", clientId, fullAccess: true }`                   | none                    | every right                                         | the signature, `hmac.allowedClientIds`                         |
| Internal door | `{ via: "internal" }`                                           | none                    | every right                                         | nothing: the application vouches for its own door              |

### In the POC

The POC's stand-in for x-core holds three accounts, and what each one holds can change while it runs: alice holds
`access`, `servers:::view-servers` and `databases:::create-databases`, bob holds `access` and
`servers:::view-servers`, carol is deleted.

| Key          | Owner                                   | `granted`: ticked for the key                            | `account`: what the owner holds now                                | The key holds                                 |
| ------------ | --------------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------ | --------------------------------------------- |
| `KEY_SAME`   | alice                                   | `servers:::view-servers`, `databases:::create-databases` | `access`, `servers:::view-servers`, `databases:::create-databases` | both: the same as alice                       |
| `KEY_LESS`   | alice                                   | `servers:::view-servers`                                 | the same as above                                                  | `servers:::view-servers`: fewer               |
| `KEY_MORE`   | bob                                     | `servers:::view-servers`, `databases:::create-databases` | `access`, `servers:::view-servers`                                 | `servers:::view-servers`: never more than bob |
| `KEY_ORPHAN` | none: it was carol's, `ownerId` is null | never read                                               | never read                                                         | nothing: `403 API_KEY_WITHOUT_ACCOUNT`        |

`GET /me` answers the caller as the route sees it: `{ via: "api-key", keyId, keyName, keyPrefix, accountId: "alice" }`
for `KEY_SAME`, `{ via: "hmac", clientId: "svc_app", fullAccess: true }` with no `accountId` for `svc_app`.

`svc_app` signs its calls and holds every right, `system:::shutdown` and `poc:::manage-accounts` included, which no
account holds and so no key ever can. `other_app` signs with a valid credential but is not in `allowedClientIds`:
`403 SIGNED_CLIENT_NOT_ALLOWED`. When `svc_app` takes `servers:::view-servers` from alice
(`POST /poc/accounts/revoke`), `KEY_SAME` is refused `GET /servers` at its very next call; once `svc_app` gives the
right back (`POST /poc/accounts/grant`), `KEY_SAME` passes again at the next one.

### Why the intersection

A key is ticked right by right by its owner, and it acts for its owner's account. It must never hold more than that
account holds **now**: an account that lost a right loses it on all its keys at their very next call, without
anybody touching the keys. So the resolver answers both halves, and the library computes the rest itself:

- `account` = what the account holds now (entry rights included);
- `effective` = the rights in `granted` that are also in `account`;
- missing = `entryRights` not in `account`, then `rule.rights` not in `effective`, in that order.

The account is the one place where a right is given or taken, and its keys follow it. Ticks alone would not do: a
key lives on in a script or an integration that nobody revisits when its account changes, and a key above its account
would let a person act beyond what they may, by ticking a right they do not hold or by keeping one they lost.

The library never sees a key being ticked. A ticked right the account does not hold stays in `granted`: it gives
nothing while the account lacks it, and counts from the next call after the account holds it.

The intersection is done here and not trusted to the resolver: a resolver that answered the grants alone, or an
account that lost a right since the key was ticked, still yields a key bounded by its account. Entry rights are
checked on the account, not on the grants: they belong to the account and are never ticked one key at a time.

### Why root has no account

A signed call is a service of the platform calling (a credential that x-core propagates into the application's
Redis), not a person's key. There is no account behind it to intersect with, and splitting its rights would mean a
second ACL to keep in step with the first. Tying it to an account would make the platform's own calls depend on a
person's account: narrowed when that account is edited, stopped when it is deleted. And root must reach what no
account may: a right that no account holds (shutting the service down, managing the accounts themselves, as
`system:::shutdown` and `poc:::manage-accounts` in the POC) is root's alone by construction, since a key never holds
more than its account.

So a signed caller is `{ via: "hmac", clientId, fullAccess: true }`, with no `accountId` (who acted is its
`clientId`), and its gates are exactly two:

1. **A valid signature**, checked by the verifier: known client, timestamp within the allowed skew, nonce never seen,
   credential not expired, address allowed for the credential, signature compared in constant time over the method,
   the path with its query, the timestamp, the nonce and the hash of the raw body.
2. **The accepted client ids** (`hmac.allowedClientIds`). A credential that verifies but is not listed is refused
   with `SIGNED_CLIENT_NOT_ALLOWED`. The list is what turns "a credential of the platform" into "a service allowed to
   act on everything here": it is written on purpose, in the application's configuration, never derived. An empty
   list refuses every signed call.

A route closes the signed door with `rule.doors` (`["api-key"]`, `["internal"]`), never with rights.

### What the rights resolver answers

`apiKeys.rights.rightsOf({ keyId, accountId })` is asked at every keyed call, for the key's id and its `ownerId`. It
answers both halves:

| Field     | What it holds                                                                                        |
| --------- | ---------------------------------------------------------------------------------------------------- |
| `granted` | The rights ticked for that key, as stored, whether its account still holds them or not.              |
| `account` | The rights that account holds **now**, entry rights included, read where rights are given and taken. |

- `granted` is never the account's rights: answered there, every key would hold all of its account. It needs no
  intersecting either: the library intersects whatever it is given.
- `account` is never a copy taken when the key was created or ticked: rule 5 holds only as far as this list is what
  the account holds at the moment of the call.
- `null`, or a throw: the rights could not be read. The call is refused `503 ACCOUNT_RIGHTS_UNAVAILABLE`, never let
  through, and the failure stands for `unreadableTtlMs` (the unreadable memo below).
- An empty list is an answer, not a failure: `granted: []` leaves the key no right (it still opens a route that
  demands none, while its account holds the entry rights); `account: []` leaves it no right either, and no route at
  all once the application has entry rights.
- A deleted account is the store's to say, not the resolver's: `ApiKeyRecord.ownerId` is null once the account is
  gone, and the call stops at `API_KEY_WITHOUT_ACCOUNT` before the resolver is asked.

For `KEY_MORE`, owned by bob, the answer is the following, and the key holds `servers:::view-servers` alone:

```json
{ "granted": ["servers:::view-servers", "databases:::create-databases"], "account": ["access", "servers:::view-servers"] }
```

The resolver sits on the path of every keyed call: keep it to one lookup, with a timeout rather than a hang. A
resolver that caches its answers delays rule 5 by the lifetime of its cache.

### Why rights are read at every call

Rule 5 says "at their very next call", and only a read at every call keeps that to the letter: a cache of the
rights, however short, is a window in which a key keeps a right its account has lost. So:

- the resolver is asked at every keyed call, a route that demands nothing included: the entry rights are checked on
  each one, and a key whose account may no longer enter the application opens nothing;
- nothing successful is kept: a right taken from the account is taken from its keys at their next call, and a right
  given back is theirs again at their next call, as long as it was ticked for them;
- the key record is read at every call too (`findByPrefix`): a key revoked, disabled, expired or left without an
  account bites at its next call;
- the one thing remembered is a failure, and it only ever refuses (the unreadable memo below).

The price is one resolver call per keyed call. A signed or an internal call never pays it: no right is read for it.

## The unreadable memo

When the rights of a key cannot be read (the resolver answers null, or throws), the call is refused with
`ACCOUNT_RIGHTS_UNAVAILABLE` (503): rights that could not be read are never read as "everything", a manager app
that is down closes the routes to the keys, it does not open them.

That failure is remembered under `accountId + ":" + keyId` for `unreadableTtlMs` (default 5000 ms). Meanwhile the
same key is refused at once, without calling the resolver: a resolver that hangs (each call waiting for its own
timeout) is not dialled by every keyed call. The memo only ever refuses, and it is short so that the keys are served
again as soon as the resolver answers. It is bounded to 5000 entries, the oldest dropped first (a `Map` iterates in
insertion order), so a flood of keys of as many accounts cannot grow it without limit. A successful read deletes
the memo of its key.

## No oracle on key refusals

Every reason a presented key is refused answers the same 401 `API_KEY_INVALID` "Invalid API key": malformed,
unknown prefix, wrong secret, revoked, disabled, expired, used from an address it may not, or the key door closed.
Telling an unknown prefix from a wrong secret or a wrong address hands a probe half of a key. The secret is compared
in constant time (`timingSafeEqual` after a length check), so a wrong key cannot be refined byte by byte from response
timings. `API_KEY_WITHOUT_ACCOUNT` is told apart only once the key passed every other check (secret, revocation,
expiry, address): only the holder of the key learns it.

Store errors are not refusals: they propagate unchanged and the framework answers them as the failures they are.

## Duck-typed errors

The verifier's refusals are recognised by their shape, a string `code` and a numeric `status` (`HmacAuthError`),
never with `instanceof`. Nothing in `src` imports `@naskot/node-hmac-auth-core`: the package lists it in its
`dependencies`, but the application builds the verifier and hands it in, possibly from another copy of that library.
Two copies of a library in one process (one hoisted, one nested) produce two classes that `instanceof` cannot tell
are the same. `isRouteAuthError` works the same way for this library's own errors, so an adapter from one copy
recognises a refusal thrown by another.

Mapping, from the verifier's status: 403 -> `SIGNATURE_REFUSED`, 500 and above -> `SIGNATURE_UNAVAILABLE`, any other
-> `SIGNATURE_INVALID`. An error without both (the credential store does not answer, a bug, a network error that
carries a `code` but no `status`) is `SIGNATURE_UNAVAILABLE`: the signature could not be checked, nothing was done.

## Raw body

A signature covers the SHA-256 of the body **bytes as received**. A body parsed then serialised again (key order,
spacing, escapes, numbers) is not those bytes, and its signature fails. So the core takes `rawBody` (string or
bytes) and never a parsed object; without one it hashes the empty string. A body the core is not handed (a multipart
upload, which no parser keeps and a file interceptor reads after the guard) is therefore verified as no body: a call
that signed it is refused, and one signed over an empty body passes with a body nothing covers, unless the route closes
the signed door (`doors: ["api-key", "internal"]`).

- NestJS: `NestFactory.create(AppModule, { rawBody: true })` keeps `request.rawBody`, which the adapter passes on.
- Express: `express.json({ verify: captureRawBody })` copies the bytes onto `req.rawBody` before parsing.
- A multipart body is kept by neither: multer reads the stream itself and keeps no bytes.

The path is `originalUrl` (Express keeps it whole under routers and prefixes) with its query, exactly as the caller
signed it.
