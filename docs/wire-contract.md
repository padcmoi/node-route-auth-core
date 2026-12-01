# Wire Contract

What a caller sends to a route guarded by `@naskot/node-route-auth-core`, and what it is answered. Normative: a
client in any language that follows this page is let in or refused exactly as described. Why it is so is in
[`architecture.md`](./architecture.md).

Header names are case-insensitive on the wire; the library reads them lower-cased. Send each header once: Node's HTTP
server joins a header sent twice into one value (`a, b`), which is then refused like any other wrong value. A header
that the application hands to the core as a list is read as its first value.

## Which door a request goes through

| The request carries                                    | Door                               |
| ------------------------------------------------------ | ---------------------------------- |
| `x-api-key`, non-empty once trimmed                    | API key (any signature is ignored) |
| no key, `x-client-id` and `x-signature` both non-empty | Signed call                        |
| neither, and the application's internal door let it in | Internal                           |
| neither, from outside                                  | refused `401 API_KEY_MISSING`      |

The first door that matches decides alone: a refused key or signature never falls through to another door.

## Door 1: API key

| Header      | Value                                                                         |
| ----------- | ----------------------------------------------------------------------------- |
| `x-api-key` | `<prefix>.<secret>`; the application may rename the header (`apiKeys.header`) |

- The value is trimmed, then split on its **last** dot: everything before is the prefix (stored in the clear, what
  the lookup matches on), everything after is the secret. No dot, or an empty side: refused.
- The secret is never stored. The application stores a hash of it and the library hashes the presented secret the
  same way, then compares in constant time:
  - `sha256PepperHasher(pepper)`: lowercase hex of `SHA-256(pepper + ":" + secret)` (UTF-8);
  - `hmacSha256PepperHasher(pepper)`: lowercase hex of `HMAC-SHA256(key = pepper, message = secret)`.
- The key must also be neither revoked nor disabled, not expired (`expiresAt <= now` is expired), and used from an
  address in its allow-list (exact address or IPv4 CIDR, IPv6 exact, `::ffff:` prefix ignored; empty list: anywhere).
  The address is the one the application resolves behind its proxies (`request.ip`), else the socket's.
- Each of these refusals is the same `401 API_KEY_INVALID`.
- Its account must still exist: a key whose record has no account (`ownerId: null`, the account was deleted) is
  refused `403 API_KEY_WITHOUT_ACCOUNT` on every route, once every check above has passed.

Rights of a keyed call: the rights ticked for the key that its account still holds now, read at every call. The
account must hold every entry right of the application (x-core's `access`, say), and the key every right the route
demands; otherwise `403 ACCOUNT_RIGHT_MISSING`. A right ticked for the key that its account does not hold gives
nothing, and a right the account loses is refused to its keys from their very next call.

## Door 2: Signed call

| Header        | Value                                                                                       |
| ------------- | ------------------------------------------------------------------------------------------- |
| `x-client-id` | The client id of the calling credential.                                                    |
| `x-timestamp` | Epoch milliseconds at signing time.                                                         |
| `x-nonce`     | A value unique per request (UUID, ULID, 16+ random bytes in hex).                           |
| `x-signature` | Lowercase hex `HMAC-SHA256`, keyed by the credential's stored hash, over the payload below. |

```
METHOD
PATH_WITH_QUERY
TIMESTAMP_MS
NONCE
SHA-256(BODY)
```

One value per line, joined by `\n` (0x0A), no trailing newline. `METHOD` upper-cased; `PATH_WITH_QUERY` the path and
query exactly as sent (an empty path is `/`); `SHA-256(BODY)` the lowercase hex digest of the raw body bytes, the
digest of the empty string for no body. The byte-exact definition, the stored hash and the test vectors are the
[wire contract of `@naskot/node-hmac-auth-core`](https://github.com/padcmoi/node-hmac-auth-core/blob/HEAD/docs/wire-contract.md).

A body the application does not keep (a multipart upload) is verified as no body: the signature covers none of it. A
file is sent with a key or from inside, and a route that takes one closes the signed door
(`doors: ["api-key", "internal"]`), refusing a signed call `401 SIGNATURE_INVALID` or `403 DOOR_NOT_ALLOWED`.

The signature is verified by the application's verifier (`initializeHmacHttpAuth(...)`), which also refuses a
timestamp out of the allowed skew, a nonce already seen, an expired credential and an address the credential is not
allowed from. The verifier receives the client addresses (`ip`, `ips`, the socket's) and `x-forwarded-for`.

A valid signature is then accepted only from the client ids the application lists: a credential that verifies but is
not listed is refused `403 SIGNED_CLIENT_NOT_ALLOWED`. A signed caller belongs to no account and holds every right of
the application, a right that no account holds included: neither the route's rights nor the entry rights are checked
for it.

## Door 3: Internal

No header. The application decides, from where the request arrived (a listener that only its private network
reaches, say). Nothing a caller sends opens it. Rights are not checked for an internal caller.

## Answers

A call that is let in reaches the route; the library adds nothing to the response. Every refusal is a JSON body:

```json
{
  "code": "ACCOUNT_RIGHT_MISSING",
  "message": "This key does not hold databases:::create-databases: its account lacks it, or it was not granted to the key"
}
```

`code` is stable and is what a client branches on or translates. `message` is for a human, in English; the parts in
angle brackets below are filled in.

| Status | Code                         | Message                                                                                                   | When                                                                                                                                                                                       |
| ------ | ---------------------------- | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 401    | `API_KEY_MISSING`            | `Missing API key or signed call`                                                                          | No key, no signature, not the internal door.                                                                                                                                               |
| 401    | `API_KEY_INVALID`            | `Invalid API key`                                                                                         | Malformed, unknown, wrong secret, revoked, disabled, expired, address refused, or no key door on this application. One answer for every reason.                                            |
| 403    | `API_KEY_WITHOUT_ACCOUNT`    | `API key without account`                                                                                 | A key that passed every other check, whose record has no account (`ownerId: null`): its account is gone. On every route.                                                                   |
| 403    | `ACCOUNT_RIGHT_MISSING`      | `This key does not hold <rights, joined by ", ">: its account lacks it, or it was not granted to the key` | The account lacks an entry right, or the key does not hold a right the route demands: not ticked for it, or not held by its account now. Every missing right is named, entry rights first. |
| 503    | `ACCOUNT_RIGHTS_UNAVAILABLE` | `The rights of the account behind this key could not be read: call again later`                           | The rights could not be read; nothing was done. Answered again for that key, without asking, for `unreadableTtlMs` (5000 ms by default).                                                   |
| 401    | `SIGNATURE_INVALID`          | `Invalid signed call (<verifier code>)`                                                                   | The signature does not verify: see the mapping below.                                                                                                                                      |
| 401    | `SIGNATURE_INVALID`          | `Signed calls are not accepted here`                                                                      | A signed call to an application with no signed-call door.                                                                                                                                  |
| 403    | `SIGNATURE_REFUSED`          | `Signed call refused (<verifier code>)`                                                                   | The verifier refuses on its own terms (the address).                                                                                                                                       |
| 403    | `SIGNED_CLIENT_NOT_ALLOWED`  | `<clientId> may not call this API`                                                                        | A signature that verifies, from a client id the application does not list (`hmac.allowedClientIds`).                                                                                       |
| 503    | `SIGNATURE_UNAVAILABLE`      | `The signature could not be checked`                                                                      | The verifier failed (its store does not answer); nothing was done.                                                                                                                         |
| 403    | `INTERNAL_ONLY`              | `This route is heard from inside the stack only`                                                          | A key or a signed call on a route that opens the internal door alone.                                                                                                                      |
| 403    | `DOOR_NOT_ALLOWED`           | `This route does not accept <api-key, hmac or internal>`                                                  | The route does not open the door the call came through.                                                                                                                                    |

Checks run in this order, and the first refusal is the answer: the door's own checks (key, then account; or
signature, then client id), then the route's doors, then the rights of a key (read, or
`503 ACCOUNT_RIGHTS_UNAVAILABLE`; then the entry rights and the route's rights). An unknown key is a 401 even on a
route it could never use, and a key without an account a 403 `API_KEY_WITHOUT_ACCOUNT` there too.

### Verifier codes

How a refusal of `@naskot/node-hmac-auth-core` (`HmacAuthError`) is answered:

| Verifier status                          | Verifier codes                                                                                                                                                                                                   | Answer                      |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------- |
| 403                                      | `MISSING_CLIENT_IP`, `CLIENT_IP_NOT_ALLOWED`                                                                                                                                                                     | 403 `SIGNATURE_REFUSED`     |
| 500 and above                            | `INTERNAL_ERROR`                                                                                                                                                                                                 | 503 `SIGNATURE_UNAVAILABLE` |
| any other                                | `MISSING_CLIENT_ID`, `MISSING_SIGNATURE`, `MISSING_TIMESTAMP`, `MISSING_NONCE`, `INVALID_TIMESTAMP`, `TIMESTAMP_SKEW`, `UNKNOWN_CLIENT`, `CLIENT_EXPIRED`, `CLIENT_NOT_FOUND`, `BAD_SIGNATURE`, `REPLAYED_NONCE` | 401 `SIGNATURE_INVALID`     |
| no numeric `status`, or no string `code` | any other error: a store that does not answer, a network error (`ECONNREFUSED`)                                                                                                                                  | 503 `SIGNATURE_UNAVAILABLE` |

## Accounts, keys and root

The five rules of [Accounts, keys and root](./architecture.md#accounts-keys-and-root) as a caller meets them, with the
refusals that guard them. The last column names the case of the [POC](../poc/README.md) that plays each line; the
rights in the messages are the POC's.

| Situation                                                                         | Answer                                                                                                                                     | POC case                                                                                                        |
| --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------- |
| Nothing presented, from outside                                                   | `401 API_KEY_MISSING`, `Missing API key or signed call`                                                                                    | A: nothing, `GET /protected`                                                                                    |
| A key, on a route that demands no right                                           | let in                                                                                                                                     | A: `KEY_SAME`, `GET /protected`                                                                                 |
| A signed call from an accepted client id, on any route, whatever right it demands | let in                                                                                                                                     | A to E: `svc_app`                                                                                               |
| A key not ticked for the right the route demands, though its account holds it     | `403 ACCOUNT_RIGHT_MISSING`, `This key does not hold databases:::create-databases: its account lacks it, or it was not granted to the key` | B and E: `KEY_LESS`, `POST /databases`                                                                          |
| A key ticked for the right the route demands, its account holding it              | let in                                                                                                                                     | C and E: `KEY_SAME`, `POST /databases`; E: `KEY_MORE` and `KEY_LESS`, `GET /servers`                            |
| A key whose account is gone (`ownerId: null`), on any route                       | `403 API_KEY_WITHOUT_ACCOUNT`, `API key without account`                                                                                   | D: `KEY_ORPHAN`, `GET /protected`                                                                               |
| A key on a right that no account holds                                            | `403 ACCOUNT_RIGHT_MISSING`, `This key does not hold system:::shutdown: its account lacks it, or it was not granted to the key`            | D: `KEY_SAME`, `POST /system/shutdown`; E: `KEY_SAME`, `POST /poc/accounts/revoke` (`poc:::manage-accounts`)    |
| A signed call on a right that no account holds                                    | let in                                                                                                                                     | D: `svc_app`, `POST /system/shutdown`; E: `svc_app`, `POST /poc/accounts/revoke` and `POST /poc/accounts/grant` |
| A key ticked for a right its account does not hold                                | `403 ACCOUNT_RIGHT_MISSING`, `This key does not hold databases:::create-databases: its account lacks it, or it was not granted to the key` | E: `KEY_MORE`, `POST /databases`                                                                                |
| A key whose account lost the right the route demands, at its very next call       | `403 ACCOUNT_RIGHT_MISSING`, `This key does not hold servers:::view-servers: its account lacks it, or it was not granted to the key`       | E: `KEY_SAME`, `GET /servers` after the revoke                                                                  |
| The same key once its account holds the right again, at its next call             | let in                                                                                                                                     | E: `KEY_SAME`, `GET /servers` after the grant                                                                   |
| A key whose account lacks an entry right, on any route                            | `403 ACCOUNT_RIGHT_MISSING`, `This key does not hold access: its account lacks it, or it was not granted to the key`                       | not played                                                                                                      |
| A signed call that verifies, from a client id that is not accepted                | `403 SIGNED_CLIENT_NOT_ALLOWED`, `other_app may not call this API`                                                                         | F: `other_app`                                                                                                  |
| A signed call whose body changed after it was signed                              | `401 SIGNATURE_INVALID`, `Invalid signed call (BAD_SIGNATURE)`                                                                             | F: `svc_app`, tampered body                                                                                     |
| A known prefix with a wrong secret                                                | `401 API_KEY_INVALID`, `Invalid API key`                                                                                                   | F: the `pk_same` prefix, a wrong secret                                                                         |
| A key or a signed call on a route heard from inside only                          | `403 INTERNAL_ONLY`, `This route is heard from inside the stack only`                                                                      | G: `KEY_SAME`, `GET /internal/ping`                                                                             |
| A call through the internal door                                                  | let in                                                                                                                                     | G: the internal port, `GET /internal/ping`                                                                      |

`ACCOUNT_RIGHT_MISSING` carries one code and one message whichever half is missing: a client cannot tell from it
whether the key was not ticked for the right or its account does not hold it now. A signed or an internal call is
never answered `API_KEY_WITHOUT_ACCOUNT`, `ACCOUNT_RIGHT_MISSING` or `ACCOUNT_RIGHTS_UNAVAILABLE`: no account and no
right is read for it.

## OpenAPI

One security scheme, `type: apiKey` in a header, and one requirement on each route whose rule opens the key door:

```json
{
  "apiKey": { "type": "apiKey", "in": "header", "name": "X-Api-Key", "description": "..." }
}
```

A call cannot be signed from Swagger UI: a signed call has no scheme, and is left out of the OpenAPI document. It is
still accepted wherever the route's rule lets it in, with the four headers of [Door 2](#door-2-signed-call). Each route
documents the 401, 403 and 503 a key may get there, with the codes above, and the rights it demands.
