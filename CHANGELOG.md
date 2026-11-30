# CHANGELOG

## [1.0.0-rc.2] - 2026-11-30

### Fixed

- `RouteAuthGuard` puts the caller on `request.routeCaller` before it checks the route's rule, so a call refused for a right or a door still names who was refused.

## [1.0.0-rc.1] - 2026-11-30

First release: one route = an API key, held to its own ACL and never above its account, OR an HMAC signed call with full rights, OR the application's internal door.

### Added

- Framework-agnostic core `createRouteAuth(options)` with `authenticate`, `authorize` and `check`; the doors `api-key`, `hmac` and `internal` tried in that order, `DEFAULT_DOORS`.
- API-key door: lookup by prefix through the application's `ApiKeyStore`, constant-time secret comparison, revoked, disabled, expired and IP allowlist checks all answered by the same `API_KEY_INVALID`, `API_KEY_WITHOUT_ACCOUNT` for a key whose account is gone.
- Per-key ACL never above its account: rights read at every keyed call through `KeyRightsResolver`, the key holds its granted rights that its account also holds, `entryRights` checked against the account, unreadable rights refused with a 503 and remembered for `unreadableTtlMs` (default 5000 ms).
- HMAC signed-call door through `@naskot/node-hmac-auth-core` (`SignatureVerifier`): full rights for the client ids of `allowedClientIds`, verifier errors mapped to `SIGNATURE_INVALID`, `SIGNATURE_REFUSED` and `SIGNATURE_UNAVAILABLE`, `SIGNED_CLIENT_NOT_ALLOWED` for any other client id.
- Internal door for the requests the application marks `internal`, and `INTERNAL_ONLY` / `DOOR_NOT_ALLOWED` for the routes that restrict their doors.
- `RouteAuthError`, `isRouteAuthError` and `ROUTE_AUTH_CODES`: 11 codes with their HTTP statuses and a `{ code, message }` body.
- Helpers `parseApiKey`, `sha256PepperHasher` (the hash boilerplate-nest-nuxt stores), `hmacSha256PepperHasher`, `secretMatches`, `ipAllowed`, `headerValue` and `isSignedRequest`.
- OpenAPI security schemes `API_KEY_SCHEME`, `SIGNED_CALL_SCHEME` and `routeAuthSecuritySchemes`.
- NestJS adapter `@naskot/node-route-auth-core/nestjs`: global `RouteAuthModule.forRoot` / `forRootAsync`, `RouteAuthService`, `RouteAuthGuard`, decorators `RouteAuth`, `RequireRights`, `InternalOnly`, `CurrentCaller`, tokens `ROUTE_AUTH`, `ROUTE_AUTH_NEST_OPTIONS`, `ROUTE_RULE_METADATA`.
- Swagger helpers `@naskot/node-route-auth-core/nestjs/swagger`: `ApiRouteAuth`, `DocumentedRouteAuth`, `DocumentedRequireRights` and `addRouteAuthSecuritySchemes`.
- Express adapter `@naskot/node-route-auth-core/express`: `routeAuthMiddleware`, `expressRequestOf`, `captureRawBody` and structural request, response and next types.
- End-to-end POC in `poc/` (`docker compose up --build`): a NestJS target and a client that plays eight sections of cases and exits 0 only when every case answers as expected.
- POC proof that an API key or a signed call opens a route, and that a route's right lets a key through only when it was given to it, while a signed call always passes.
- POC proof that every key belongs to an account and opens nothing once that account is gone (`API_KEY_WITHOUT_ACCOUNT`), while a signed caller belongs to none and holds every right, even one no account holds.
- POC proof that a key holds its account's rights or fewer, never more, and loses a right at its very next call once its account does, then gets it back with it.
- POC proof of the refusals of signed calls and keys that do not verify (`SIGNED_CLIENT_NOT_ALLOWED`, `SIGNATURE_INVALID`, `API_KEY_INVALID`) and of the internal door (`INTERNAL_ONLY`).
- POC proof that a rule on the controller and another on the handler check a request once: Nest runs the guard twice, and a signed call still passes, its nonce spent once.
- Documentation: README, `docs/nestjs.md`, `docs/express.md`, `docs/architecture.md`, `docs/wire-contract.md`, `docs/boilerplate-nest-nuxt.md` (the five rules as the boilerplate lives them, and the modules that provide its key store, rights resolver and verifier) and the 1.0.0-rc.1 release notes.
