/** The core instance, `createRouteAuth(options)`, that the service wraps. */
export const ROUTE_AUTH = Symbol("ROUTE_AUTH");

/** The options the module was given: the core's, plus how the application recognises its internal door. */
export const ROUTE_AUTH_NEST_OPTIONS = Symbol("ROUTE_AUTH_NEST_OPTIONS");

/** Where `@RouteAuth()` leaves the route's rule for the guard. */
export const ROUTE_RULE_METADATA = "route-auth:rule";
