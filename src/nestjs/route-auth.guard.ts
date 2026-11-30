import { HttpException, Inject, Injectable } from "@nestjs/common";
import type { CanActivate, ExecutionContext } from "@nestjs/common";
import { Reflector } from "@nestjs/core";

import { isRouteAuthError } from "../index.js";
import type { RouteRule } from "../index.js";
import type { NestHttpRequest } from "./request.js";
import { RouteAuthService } from "./route-auth.service.js";
import { ROUTE_RULE_METADATA } from "./tokens.js";

// Nest runs a guard once per place it is declared: RouteAuth on a controller and RequireRights on one of its handlers
// put this guard on the same request twice. Both runs read the same rule (the handler's over the controller's), so the
// second has nothing left to decide, and authenticating again would spend a signed call's nonce twice (REPLAYED_NONCE).
const checkedRequests = new WeakSet<object>();

/** Lets a call in when its door, its key and its rights fit the route's rule, and leaves the caller on the request. */
@Injectable()
export class RouteAuthGuard implements CanActivate {
  constructor(
    @Inject(Reflector) private readonly reflector: Reflector,
    @Inject(RouteAuthService) private readonly service: RouteAuthService
  ) {}

  async canActivate(context: ExecutionContext) {
    // The handler's rule wins over the controller's: a route may open fewer doors than its controller.
    const targets = [context.getHandler(), context.getClass()];
    const rule = this.reflector.getAllAndOverride<RouteRule | undefined>(ROUTE_RULE_METADATA, targets) ?? {};
    const request = context.switchToHttp().getRequest<NestHttpRequest>();
    if (checkedRequests.has(request)) return true;
    try {
      request.routeCaller = await this.service.check(this.service.requestOf(request), rule);
      checkedRequests.add(request);
    } catch (error) {
      if (isRouteAuthError(error)) {
        throw new HttpException({ code: error.code, message: error.message }, error.status);
      }
      throw error;
    }
    return true;
  }
}
