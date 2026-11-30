// The Express adapter: one middleware per route, taking the same rule as a NestJS route. Express is never imported:
// its own request, response and next function satisfy the shapes below as they are.

import type { HeaderBag, RouteAuth, RouteAuthRequest, RouteCaller, RouteRule } from "../index.js";
import { isRouteAuthError } from "../index.js";

/** What the middleware reads from an Express request, and the caller it leaves on it. */
export interface ExpressLikeRequest {
  method: string;
  url: string;
  /** The full path and query even inside a mounted router: what a signature covers. */
  originalUrl?: string;
  headers: HeaderBag;
  /** The body bytes as received, kept by `captureRawBody`. */
  rawBody?: string | Uint8Array;
  ip?: string;
  ips?: string[];
  socket?: { remoteAddress?: string };
  /** Who called, once the middleware let the request through. */
  routeCaller?: RouteCaller;
}

/** What a refusal is answered with. */
export interface ExpressLikeResponse {
  status(code: number): { json(body: unknown): unknown };
}

export type ExpressNext = (error?: unknown) => void;

/** The request as the core reads it. `isInternal` is the application's own say on its internal door. */
export function expressRequestOf(request: ExpressLikeRequest, isInternal?: (request: ExpressLikeRequest) => boolean) {
  const routeRequest: RouteAuthRequest = {
    method: request.method,
    path: request.originalUrl ?? request.url,
    headers: request.headers,
    rawBody: request.rawBody,
    ip: request.ip,
    ips: request.ips,
    remoteAddress: request.socket?.remoteAddress,
    internal: isInternal?.(request) ?? false,
  };
  return routeRequest;
}

/**
 * Guards a route: the caller lands on `req.routeCaller`, a refusal is answered at once with its status and
 * `{ code, message }`, and any other error goes on to the application's error handlers.
 */
export function routeAuthMiddleware(
  routeAuth: RouteAuth,
  rule?: RouteRule,
  options?: { isInternal?: (request: ExpressLikeRequest) => boolean }
) {
  return async (req: ExpressLikeRequest, res: ExpressLikeResponse, next: ExpressNext) => {
    try {
      req.routeCaller = await routeAuth.check(expressRequestOf(req, options?.isInternal), rule);
    } catch (error) {
      if (isRouteAuthError(error)) {
        res.status(error.status).json({ code: error.code, message: error.message });
        return;
      }
      next(error);
      return;
    }
    // Outside the try: an error thrown further down the chain is not ours to answer.
    next();
  };
}

/**
 * Keeps the body bytes a signature covers, for `express.json({ verify: captureRawBody })`. The request is typed
 * `object` so body-parser's `IncomingMessage` is accepted as it is.
 */
export function captureRawBody(req: object, _res: unknown, buf: Buffer) {
  Object.assign(req, { rawBody: Buffer.from(buf) });
}
