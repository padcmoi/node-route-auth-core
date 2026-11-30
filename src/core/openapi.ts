// The two security schemes of the OpenAPI document, framework-agnostic: DocumentBuilder.addApiKey of
// @nestjs/swagger takes them as they are, and any other generator can too.

export const API_KEY_SCHEME = "apiKey";
export const SIGNED_CALL_SCHEME = "signedCall";

// The literals stay `as const`: a generator types `type` and `in` as unions, which a widened string does not satisfy.
export function routeAuthSecuritySchemes(options: { apiKeyHeader?: string } = {}) {
  const apiKeyHeader = options.apiKeyHeader ?? "X-Api-Key";
  return {
    apiKey: {
      type: "apiKey" as const,
      in: "header" as const,
      name: apiKeyHeader,
      description:
        `An API key (prefix.secret) in the ${apiKeyHeader} header. ` +
        "It holds the rights ticked for it, never more than its account holds at the time of the call.",
    },
    signedCall: {
      type: "apiKey" as const,
      in: "header" as const,
      name: "x-client-id",
      description:
        "A signed call, four headers: x-client-id (the client id), x-timestamp (the time of the call, in milliseconds " +
        "since the epoch), x-nonce (a value used once) and x-signature (HMAC-SHA256 in hex over the METHOD, the path with " +
        "its query, the timestamp, the nonce and the sha256 of the body in hex, one per line, keyed by the credential's " +
        "stored hash). A signed call holds every right, and is accepted from the listed client ids only.",
    },
  };
}
