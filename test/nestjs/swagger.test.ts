import "reflect-metadata";
import { GUARDS_METADATA } from "@nestjs/common/constants.js";
import { DECORATORS, DocumentBuilder } from "@nestjs/swagger";
import { describe, expect, it } from "vitest";
import { API_KEY_SCHEME, ROUTE_AUTH_CODES, SIGNED_CALL_SCHEME, routeAuthSecuritySchemes } from "../../src/index.js";
import { RouteAuthGuard } from "../../src/nestjs/route-auth.guard.js";
import {
  addRouteAuthSecuritySchemes,
  ApiRouteAuth,
  DocumentedRequireRights,
  DocumentedRouteAuth,
} from "../../src/nestjs/swagger.js";
import { ROUTE_RULE_METADATA } from "../../src/nestjs/tokens.js";

class Probe {
  @ApiRouteAuth()
  everyDoor() {
    return "every door";
  }

  @ApiRouteAuth({ doors: ["api-key"], rights: ["ged.read", "ged.write"] })
  keyOnly() {
    return "key only";
  }

  @ApiRouteAuth({ doors: ["hmac"] })
  signedOnly() {
    return "signed only";
  }

  @ApiRouteAuth({ doors: ["internal"] })
  internalOnly() {
    return "internal only";
  }

  @DocumentedRouteAuth({ doors: ["api-key", "hmac"], rights: ["ged.read"] })
  documented() {
    return "documented";
  }

  @DocumentedRequireRights("ged.read", "ged.write")
  documentedRights() {
    return "documented rights";
  }
}

@ApiRouteAuth({ doors: ["hmac"] })
class SignedController {}

// Read through Reflect rather than `Probe.prototype.x`: the handler is only a metadata target here, never called.
function handlerOf(name: keyof Probe) {
  const handler: unknown = Reflect.get(Probe.prototype, name);
  if (typeof handler !== "function") throw new Error(`Probe.${name} is not a handler`);
  return handler;
}

function metadataOf(key: string, target: object) {
  const value: unknown = Reflect.getMetadata(key, target);
  return value;
}

// The codes may sit in a description, a schema or an example: the whole entry is searched.
function responseText(target: object, status: number) {
  const responses = metadataOf(DECORATORS.API_RESPONSE, target);
  const entry: unknown = typeof responses === "object" && responses !== null ? Reflect.get(responses, status) : undefined;
  return entry === undefined ? "" : JSON.stringify(entry);
}

const EITHER_SCHEME = [{ [API_KEY_SCHEME]: [] }, { [SIGNED_CALL_SCHEME]: [] }];

describe("ApiRouteAuth", () => {
  it("documents both doors as two separate requirements: a key or a signed call opens the route", () => {
    const security = metadataOf(DECORATORS.API_SECURITY, handlerOf("everyDoor"));

    expect(security).toHaveLength(2);
    expect(security).toEqual(expect.arrayContaining(EITHER_SCHEME));
  });

  it("documents only the doors the rule opens to a caller from outside", () => {
    expect(metadataOf(DECORATORS.API_SECURITY, handlerOf("keyOnly"))).toEqual([{ [API_KEY_SCHEME]: [] }]);
    expect(metadataOf(DECORATORS.API_SECURITY, handlerOf("signedOnly"))).toEqual([{ [SIGNED_CALL_SCHEME]: [] }]);
    expect(metadataOf(DECORATORS.API_SECURITY, handlerOf("internalOnly")) ?? []).toEqual([]);
  });

  it.each(Object.entries(ROUTE_AUTH_CODES).filter(([code]) => code !== "INTERNAL_ONLY" && code !== "DOOR_NOT_ALLOWED"))(
    "documents %s under %i on a route that opens every door",
    (code, status) => {
      expect(responseText(handlerOf("everyDoor"), status)).toContain(code);
    }
  );

  it("names the rights the rule demands under ACCOUNT_RIGHT_MISSING", () => {
    const forbidden = responseText(handlerOf("keyOnly"), 403);

    expect(forbidden).toContain("ACCOUNT_RIGHT_MISSING");
    expect(forbidden).toContain("ged.read");
    expect(forbidden).toContain("ged.write");
  });

  it("documents INTERNAL_ONLY or DOOR_NOT_ALLOWED only when the rule shuts a door", () => {
    expect(responseText(handlerOf("internalOnly"), 403)).toContain("INTERNAL_ONLY");
    expect(responseText(handlerOf("keyOnly"), 403)).toContain("DOOR_NOT_ALLOWED");
    expect(responseText(handlerOf("signedOnly"), 403)).toContain("DOOR_NOT_ALLOWED");

    const open = responseText(handlerOf("everyDoor"), 403);
    expect(open).not.toContain("INTERNAL_ONLY");
    expect(open).not.toContain("DOOR_NOT_ALLOWED");
  });

  it("leaves the rights refusals out when the key door is shut: a key is refused there before its rights are read", () => {
    expect(responseText(handlerOf("signedOnly"), 403)).not.toContain("ACCOUNT_RIGHT_MISSING");
    expect(responseText(handlerOf("signedOnly"), 503)).not.toContain("ACCOUNT_RIGHTS_UNAVAILABLE");
    expect(responseText(handlerOf("signedOnly"), 503)).toContain("SIGNATURE_UNAVAILABLE");
  });

  it("documents a whole controller when it decorates the class", () => {
    expect(metadataOf(DECORATORS.API_SECURITY, SignedController)).toEqual([{ [SIGNED_CALL_SCHEME]: [] }]);
    expect(responseText(SignedController, 401)).toContain("SIGNATURE_INVALID");
    expect(responseText(SignedController, 403)).toContain("SIGNED_CLIENT_NOT_ALLOWED");
  });
});

describe("DocumentedRouteAuth and DocumentedRequireRights", () => {
  it("DocumentedRouteAuth guards the route with its rule and documents that same rule", () => {
    const handler = handlerOf("documented");

    expect(metadataOf(ROUTE_RULE_METADATA, handler)).toEqual({ doors: ["api-key", "hmac"], rights: ["ged.read"] });
    expect(metadataOf(GUARDS_METADATA, handler)).toContain(RouteAuthGuard);
    expect(metadataOf(DECORATORS.API_SECURITY, handler)).toEqual(expect.arrayContaining(EITHER_SCHEME));
    expect(responseText(handler, 403)).toContain("ged.read");
    expect(responseText(handler, 403)).toContain("DOOR_NOT_ALLOWED");
  });

  it("DocumentedRequireRights demands the rights and names them", () => {
    const handler = handlerOf("documentedRights");
    const forbidden = responseText(handler, 403);

    expect(metadataOf(ROUTE_RULE_METADATA, handler)).toEqual({ rights: ["ged.read", "ged.write"] });
    expect(metadataOf(GUARDS_METADATA, handler)).toContain(RouteAuthGuard);
    expect(metadataOf(DECORATORS.API_SECURITY, handler)).toHaveLength(2);
    expect(forbidden).toContain("ged.read");
    expect(forbidden).toContain("ged.write");
  });
});

describe("addRouteAuthSecuritySchemes", () => {
  it("adds both schemes under the names the routes point at, keeping the schemes already there", () => {
    const builder = new DocumentBuilder().setTitle("Probe API").addBearerAuth();

    expect(addRouteAuthSecuritySchemes(builder)).toBe(builder);

    const schemes = builder.build().components?.securitySchemes;
    expect(schemes?.[API_KEY_SCHEME]).toEqual(routeAuthSecuritySchemes().apiKey);
    expect(schemes?.[API_KEY_SCHEME]).toMatchObject({ type: "apiKey", in: "header", name: "X-Api-Key" });
    expect(schemes?.[SIGNED_CALL_SCHEME]).toEqual(routeAuthSecuritySchemes().signedCall);
    expect(schemes?.[SIGNED_CALL_SCHEME]).toMatchObject({ type: "apiKey", in: "header", name: "x-client-id" });
    expect(schemes?.bearer).toBeDefined();
  });

  it("names the header the application reads its keys from", () => {
    const builder = addRouteAuthSecuritySchemes(new DocumentBuilder(), { apiKeyHeader: "X-Ged-Key" });
    const schemes = builder.build().components?.securitySchemes;

    expect(schemes?.[API_KEY_SCHEME]).toMatchObject({ type: "apiKey", in: "header", name: "X-Ged-Key" });
    expect(schemes?.[SIGNED_CALL_SCHEME]).toMatchObject({ name: "x-client-id" });
  });
});
