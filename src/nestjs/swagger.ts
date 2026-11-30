// The OpenAPI side of the NestJS adapter, its own entry point so an application without @nestjs/swagger never loads
// it. A route is documented from the very rule that guards it: the schemes that open it, either one, and every
// refusal it may answer, each led by the code a console translates.

import { applyDecorators } from "@nestjs/common";
import {
  ApiForbiddenResponse,
  ApiSecurity,
  ApiServiceUnavailableResponse,
  ApiUnauthorizedResponse,
  type DocumentBuilder,
} from "@nestjs/swagger";
import {
  API_KEY_SCHEME,
  DEFAULT_DOORS,
  SIGNED_CALL_SCHEME,
  routeAuthSecuritySchemes,
  type Door,
  type RouteAuthCode,
  type RouteRule,
} from "../index.js";
import { RequireRights, RouteAuth } from "./decorators.js";

const DOOR_NAMES = {
  "api-key": "an API key",
  hmac: "a signed call",
  internal: "a call through the internal door",
} satisfies Record<Door, string>;

// The refusals whose wording does not depend on the route.
const WORDING = {
  API_KEY_MISSING: "neither an API key nor a signed call.",
  API_KEY_INVALID: "a malformed, unknown, wrong, disabled, revoked, expired or IP-refused key.",
  SIGNATURE_INVALID:
    "a signed call that does not verify (unknown client, bad signature, replay, clock skew, expired secret), " +
    "or a signed call to an API that accepts none.",
  API_KEY_WITHOUT_ACCOUNT: "the account that created the key no longer exists.",
  SIGNATURE_REFUSED:
    "a signed call its verifier refuses on its own terms, such as from an address its credential is not allowed from.",
  SIGNED_CLIENT_NOT_ALLOWED: "a valid signed call from a client id this API does not accept.",
  ACCOUNT_RIGHTS_UNAVAILABLE:
    "the rights of the account behind the key could not be read, and nothing was done: call again later.",
  SIGNATURE_UNAVAILABLE: "the signature could not be checked, and nothing was done: call again later.",
  INTERNAL_ONLY: "the route is heard from inside the stack only.",
} satisfies Partial<Record<RouteAuthCode, string>>;

const refusal = (code: RouteAuthCode, text: string) => `${code}: ${text}`;
const worded = (code: keyof typeof WORDING) => refusal(code, WORDING[code]);

// One refusal per paragraph: Swagger UI renders a description as Markdown.
const refusals = (...lines: string[]) => lines.join("\n\n");

// The entry rights bite on every keyed call, a route that demands nothing included.
function rightRefusal(rights: readonly string[]) {
  const entry = "the account behind the key lacks a right every keyed call demands.";
  if (rights.length === 0) return refusal("ACCOUNT_RIGHT_MISSING", entry);

  const named = rights.map((right) => `\`${right}\``).join(", ");
  const demanded = `the key does not hold one of the rights the route demands (${named}): its account lacks it`;
  return refusal("ACCOUNT_RIGHT_MISSING", `${demanded}, or it was not granted to the key. Or ${entry}`);
}

// Only for a route that keeps a door shut; the test is the core's own, so the code documented is the code answered.
function doorRefusals(doors: readonly Door[]) {
  const shut = DEFAULT_DOORS.filter((door) => !doors.includes(door));
  if (shut.length === 0) return [];
  if (doors.length > 0 && doors.every((door) => door === "internal")) return [worded("INTERNAL_ONLY")];

  return [refusal("DOOR_NOT_ALLOWED", `the route does not accept ${shut.map((door) => DOOR_NAMES[door]).join(" or ")}.`)];
}

/**
 * The OpenAPI side of a route rule: a security requirement per door that a caller from outside comes through, and
 * every refusal the route may answer. Applied by `DocumentedRouteAuth`; on its own for a route guarded otherwise.
 */
export function ApiRouteAuth(rule: RouteRule = {}) {
  const doors = rule.doors ?? DEFAULT_DOORS;
  // Rights are read only for a key the route lets in: through a shut door it is refused before.
  const keyed = doors.includes("api-key");

  return applyDecorators(
    // Two requirements rather than one holding both schemes: either one opens the route.
    ...(keyed ? [ApiSecurity(API_KEY_SCHEME)] : []),
    ...(doors.includes("hmac") ? [ApiSecurity(SIGNED_CALL_SCHEME)] : []),
    // Who is calling is settled before the route's doors and rights: these hold whatever the rule.
    ApiUnauthorizedResponse({
      description: refusals(worded("API_KEY_MISSING"), worded("API_KEY_INVALID"), worded("SIGNATURE_INVALID")),
    }),
    ApiForbiddenResponse({
      description: refusals(
        worded("API_KEY_WITHOUT_ACCOUNT"),
        ...(keyed ? [rightRefusal(rule.rights ?? [])] : []),
        worded("SIGNATURE_REFUSED"),
        worded("SIGNED_CLIENT_NOT_ALLOWED"),
        ...doorRefusals(doors)
      ),
    }),
    ApiServiceUnavailableResponse({
      description: refusals(...(keyed ? [worded("ACCOUNT_RIGHTS_UNAVAILABLE")] : []), worded("SIGNATURE_UNAVAILABLE")),
    })
  );
}

/**
 * The guard and its documentation in one decorator: a route cannot be protected without being documented as
 * protected, nor demand a right without naming it.
 */
export function DocumentedRouteAuth(rule?: RouteRule) {
  return applyDecorators(RouteAuth(rule), ApiRouteAuth(rule));
}

/** `RequireRights` and its documentation in one decorator. */
export function DocumentedRequireRights(...rights: string[]) {
  return applyDecorators(RequireRights(...rights), ApiRouteAuth({ rights }));
}

/**
 * Both schemes under the names the routes point at: the key and the signed call are each entered once, under
 * Authorize.
 */
export function addRouteAuthSecuritySchemes(builder: DocumentBuilder, options?: { apiKeyHeader?: string }) {
  const schemes = routeAuthSecuritySchemes(options);
  return builder.addApiKey(schemes.apiKey, API_KEY_SCHEME).addApiKey(schemes.signedCall, SIGNED_CALL_SCHEME);
}
