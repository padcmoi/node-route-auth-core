# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- The Swagger helpers document the API key alone, a call cannot be signed from Swagger UI, and add their refusals to a route's own responses instead of replacing them; `SIGNED_CALL_SCHEME` and `routeAuthSecuritySchemes().signedCall` are removed _(nestjs)_ [6e1eb29](https://github.com/padcmoi/node-route-auth-core/commit/6e1eb29a13eb5990e5f8b2ba8beb662429406503) (01-12-2026)
- The documentation shows the API key alone in Swagger, says that a route taking a file cannot verify a signed call, gives the manager's rights answer as it is, and describes the boilerplate migration as the boilerplate lives it _(docs)_ [cadcc70](https://github.com/padcmoi/node-route-auth-core/commit/cadcc70f704505c632499d8f86763eb0e6e426d3) (01-12-2026)

## [1.0.0-rc.2] - 2026-11-30

### Fixed

- The guard puts the caller on the request before it checks the route's rule, so a refusal for a right or a door still names who was refused _(nestjs)_ [e880362](https://github.com/padcmoi/node-route-auth-core/commit/e880362467aa3cab60242875652e994999248eb1) (30-11-2026)

## [1.0.0-rc.1] - 2026-11-30

### Added

- Docker scenario proving every rule of keys, accounts and signed calls, 29 cases _(poc)_ [66be4dd](https://github.com/padcmoi/node-route-auth-core/commit/66be4dd85038ae669a397c1444ab0a1a1732f709) (30-11-2026)
- RouteAuthMiddleware, expressRequestOf and captureRawBody _(express)_ [3429e5f](https://github.com/padcmoi/node-route-auth-core/commit/3429e5fd7b9cad71931c53540dca10c3ccdf058a) (30-11-2026)
- RouteAuthModule, RouteAuthService, RouteAuthGuard, the RouteAuth, RequireRights, InternalOnly and CurrentCaller decorators, and Swagger helpers _(nestjs)_ [8ba2d8f](https://github.com/padcmoi/node-route-auth-core/commit/8ba2d8f070933727de73644f7fa57c49d6b7b67d) (30-11-2026)
- Framework-agnostic route auth: an API key held to its own ACL within its account, or an HMAC signed call with every right _(core)_ [1a29421](https://github.com/padcmoi/node-route-auth-core/commit/1a29421208123fbf3204e41de3a4395ac807bd77) (30-11-2026)

### Changed

- The three doors, the rights, the helpers, the NestJS guard and module, Swagger and Express [7195e40](https://github.com/padcmoi/node-route-auth-core/commit/7195e4080fae63383a9d0f1e3cbdad37c7812584) (30-11-2026)
- Configure the package: name, subpath exports, peers, dependencies, build and decorators [a25177f](https://github.com/padcmoi/node-route-auth-core/commit/a25177f0bce990187e041b35826785d74092ccf3) (30-11-2026)
- Initialize develop [a6e09d8](https://github.com/padcmoi/node-route-auth-core/commit/a6e09d8e6babd73892be6b7aec80a43b54ee75cc) (30-11-2026)
  [unreleased]: https://github.com/padcmoi/node-route-auth-core/compare/1.0.0-rc.2...HEAD
  [1.0.0-rc.2]: https://github.com/padcmoi/node-route-auth-core/compare/1.0.0-rc.1...1.0.0-rc.2
  [1.0.0-rc.1]: https://github.com/padcmoi/node-route-auth-core/releases/tag/1.0.0-rc.1
