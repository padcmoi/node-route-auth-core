import { Inject, Injectable } from "@nestjs/common";

import type { RouteAuth, RouteAuthRequest, RouteCaller, RouteRule } from "../index.js";
import type { NestHttpRequest, RouteAuthNestOptions } from "./request.js";
import { ROUTE_AUTH, ROUTE_AUTH_NEST_OPTIONS } from "./tokens.js";

/** The core, injectable: what the guard calls, and what a controller or another provider may call itself. */
@Injectable()
export class RouteAuthService {
  constructor(
    @Inject(ROUTE_AUTH) private readonly core: RouteAuth,
    @Inject(ROUTE_AUTH_NEST_OPTIONS) private readonly options: RouteAuthNestOptions
  ) {}

  /** The request as the core reads it: the path as sent, since that is what a signature covers. */
  requestOf(request: NestHttpRequest) {
    const coreRequest: RouteAuthRequest = {
      method: request.method,
      path: request.originalUrl ?? request.url,
      headers: request.headers,
      rawBody: request.rawBody,
      ip: request.ip,
      ips: request.ips,
      remoteAddress: request.socket?.remoteAddress,
      internal: this.options.isInternal?.(request) ?? false,
    };
    return coreRequest;
  }

  authenticate(request: RouteAuthRequest) {
    return this.core.authenticate(request);
  }

  authorize(caller: RouteCaller, rule?: RouteRule) {
    return this.core.authorize(caller, rule);
  }

  check(request: RouteAuthRequest, rule?: RouteRule) {
    return this.core.check(request, rule);
  }
}
