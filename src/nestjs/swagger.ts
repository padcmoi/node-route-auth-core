// The OpenAPI side of the NestJS adapter, its own entry point so an application without @nestjs/swagger never loads
// it. A route is documented from the very rule that guards it, for the API key alone: its scheme, and every refusal a
// key may meet there, each led by the code a console translates. A call cannot be signed from Swagger UI: the signed
// call is accepted wherever the rule lets it in, and left out of the document.

import { applyDecorators } from "@nestjs/common";
import { ApiSecurity, type DocumentBuilder } from "@nestjs/swagger";
import { API_KEY_SCHEME, DEFAULT_DOORS, routeAuthSecuritySchemes, type RouteAuthCode, type RouteRule } from "../index.js";
import { RequireRights, RouteAuth } from "./decorators.js";

// The refusals whose wording does not depend on the route.
const WORDING = {
  API_KEY_MISSING: "no API key.",
  API_KEY_INVALID: "a malformed, unknown, wrong, disabled, revoked, expired or IP-refused key.",
  API_KEY_WITHOUT_ACCOUNT: "the account that created the key no longer exists.",
  ACCOUNT_RIGHTS_UNAVAILABLE:
    "the rights of the account behind the key could not be read, and nothing was done: call again later.",
  INTERNAL_ONLY: "the route is heard from inside the stack only.",
  DOOR_NOT_ALLOWED: "the route does not accept an API key.",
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

// The key @nestjs/swagger keeps the answers of a route under, written out: its root exports DECORATORS from 11.4.4 on.
const API_RESPONSE_METADATA = "swagger/apiResponse";

const objectOrNothing = (value: unknown) => (typeof value === "object" && value !== null ? value : undefined);

// The refusals go into the description of the answer the route documents for that status, whatever else that answer
// holds (its model above all) kept as it is, whichever decorator runs first. ApiResponse would write `type: undefined`
// over the route's model.
function alsoRefused(status: number, description: string) {
  return (target: object, _key?: string | symbol, descriptor?: PropertyDescriptor) => {
    const handler: unknown = descriptor?.value;
    const holder = typeof handler === "function" ? handler : target;
    const responses = objectOrNothing(Reflect.getMetadata(API_RESPONSE_METADATA, holder));
    const own = objectOrNothing(responses && Reflect.get(responses, status));
    const before: unknown = own && Reflect.get(own, "description");
    const joined = typeof before === "string" && before !== "" ? `${before}\n\n${description}` : description;

    Reflect.defineMetadata(API_RESPONSE_METADATA, { ...responses, [status]: { ...own, description: joined } }, holder);
  };
}

/**
 * The OpenAPI side of a route rule, for the API key alone: the key's security requirement when the rule opens its
 * door, and every refusal a key may meet there. A route's own answer to one of these statuses keeps its model, the
 * refusals added to its description. Applied by `DocumentedRouteAuth`; on its own for a route guarded otherwise.
 */
export function ApiRouteAuth(rule: RouteRule = {}) {
  const doors = rule.doors ?? DEFAULT_DOORS;
  // Rights are read only for a key the route lets in: through a shut door it is refused before.
  const keyed = doors.includes("api-key");
  // The test is the core's own, so the code documented is the code answered.
  const internalOnly = doors.length > 0 && doors.every((door) => door === "internal");

  return applyDecorators(
    ...(keyed ? [ApiSecurity(API_KEY_SCHEME)] : []),
    // Who is calling is settled before the route's doors and rights: these hold whatever the rule.
    alsoRefused(401, refusals(worded("API_KEY_MISSING"), worded("API_KEY_INVALID"))),
    alsoRefused(
      403,
      refusals(
        worded("API_KEY_WITHOUT_ACCOUNT"),
        keyed ? rightRefusal(rule.rights ?? []) : worded(internalOnly ? "INTERNAL_ONLY" : "DOOR_NOT_ALLOWED")
      )
    ),
    ...(keyed ? [alsoRefused(503, worded("ACCOUNT_RIGHTS_UNAVAILABLE"))] : [])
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
 * The scheme of the API key under the name the routes point at, entered once under Authorize. It is the only one: a
 * call cannot be signed from Swagger UI.
 */
export function addRouteAuthSecuritySchemes(builder: DocumentBuilder, options?: { apiKeyHeader?: string }) {
  return builder.addApiKey(routeAuthSecuritySchemes(options).apiKey, API_KEY_SCHEME);
}
