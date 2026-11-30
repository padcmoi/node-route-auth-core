import { applyDecorators, createParamDecorator, SetMetadata, UseGuards } from "@nestjs/common";
import type { ExecutionContext } from "@nestjs/common";

import type { RouteRule } from "../index.js";
import type { NestHttpRequest } from "./request.js";
import { RouteAuthGuard } from "./route-auth.guard.js";
import { ROUTE_RULE_METADATA } from "./tokens.js";

/** Guards a controller or a route: an API key, a signed call or the internal door, as the rule says. */
export function RouteAuth(rule?: RouteRule) {
  return applyDecorators(SetMetadata(ROUTE_RULE_METADATA, rule ?? {}), UseGuards(RouteAuthGuard));
}

/** A key must hold every one of these rights; a signed or an internal caller holds them all. */
export function RequireRights(...rights: string[]) {
  return RouteAuth({ rights });
}

/** Heard from inside the stack only: no key and no signature opens it. */
export function InternalOnly() {
  return RouteAuth({ doors: ["internal"] });
}

/** The caller the guard let in. */
export const CurrentCaller = createParamDecorator((_data: unknown, context: ExecutionContext) => {
  return context.switchToHttp().getRequest<NestHttpRequest>().routeCaller;
});
