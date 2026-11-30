import type { HeaderBag, RouteAuthOptions, RouteCaller } from "../index.js";

/** The parts of a NestJS HTTP request the adapter reads; Express and Fastify requests both fit. */
export interface NestHttpRequest {
  method: string;
  url: string;
  /** Express keeps the path as sent here once a router has rewritten `url`: what a signature covers. */
  originalUrl?: string;
  headers: HeaderBag;
  /** Filled when the application is created with `rawBody: true`; a signed call with a body needs it. */
  rawBody?: string | Uint8Array;
  ip?: string;
  ips?: string[];
  socket?: { remoteAddress?: string };
  /** Left by the guard once the caller is known, before the route's rule is checked; read it with `@CurrentCaller()`. */
  routeCaller?: RouteCaller;
}

export interface RouteAuthNestOptions extends RouteAuthOptions {
  /** Whether the request came through the application's own internal door (its docker network, say). Default: never. */
  isInternal?: (request: NestHttpRequest) => boolean;
}
