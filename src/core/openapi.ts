// The security scheme of the OpenAPI document, framework-agnostic: the API key alone, since a call cannot be signed
// from Swagger UI. DocumentBuilder.addApiKey of @nestjs/swagger takes it as it is, and any other generator can too.

export const API_KEY_SCHEME = "apiKey";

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
  };
}
