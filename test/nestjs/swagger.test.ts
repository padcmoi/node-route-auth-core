import "reflect-metadata";
import { GUARDS_METADATA } from "@nestjs/common/constants.js";
import { ApiForbiddenResponse, ApiServiceUnavailableResponse, DECORATORS, DocumentBuilder } from "@nestjs/swagger";
import { describe, expect, it } from "vitest";
import { API_KEY_SCHEME, routeAuthSecuritySchemes } from "../../src/index.js";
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

class ErrorDto {}

// A route that documents its own 403 and 503 with a model, the documented guard written below them, then above them.
class TypedProbe {
  @ApiServiceUnavailableResponse({ type: ErrorDto, description: "own 503" })
  @ApiForbiddenResponse({ type: ErrorDto, description: "own 403" })
  @DocumentedRequireRights("ged.read")
  ownAbove() {
    return "own above";
  }

  @DocumentedRequireRights("ged.read")
  @ApiServiceUnavailableResponse({ type: ErrorDto, description: "own 503" })
  @ApiForbiddenResponse({ type: ErrorDto, description: "own 403" })
  ownBelow() {
    return "own below";
  }
}

// Read through Reflect rather than `Probe.prototype.x`: the handler is only a metadata target here, never called.
function handlerOf(name: keyof Probe) {
  const handler: unknown = Reflect.get(Probe.prototype, name);
  if (typeof handler !== "function") throw new Error(`Probe.${name} is not a handler`);
  return handler;
}

function typedHandlerOf(name: keyof TypedProbe) {
  const handler: unknown = Reflect.get(TypedProbe.prototype, name);
  if (typeof handler !== "function") throw new Error(`TypedProbe.${name} is not a handler`);
  return handler;
}

function metadataOf(key: string, target: object) {
  const value: unknown = Reflect.getMetadata(key, target);
  return value;
}

function responseOf(target: object, status: number) {
  const responses = metadataOf(DECORATORS.API_RESPONSE, target);
  const entry: unknown = typeof responses === "object" && responses !== null ? Reflect.get(responses, status) : undefined;
  return entry;
}

// The codes may sit in a description, a schema or an example: the whole entry is searched.
function responseText(target: object, status: number) {
  const entry = responseOf(target, status);
  return entry === undefined ? "" : JSON.stringify(entry);
}

// The model of an answer is a class, which JSON leaves out: read on the entry itself.
function modelOf(target: object, status: number) {
  const entry = responseOf(target, status);
  const model: unknown = typeof entry === "object" && entry !== null ? Reflect.get(entry, "type") : undefined;
  return model;
}

const KEY_SCHEME = [{ [API_KEY_SCHEME]: [] }];

describe("ApiRouteAuth", () => {
  it("documents the API key alone, and only where the rule opens its door: a call cannot be signed from Swagger UI", () => {
    expect(metadataOf(DECORATORS.API_SECURITY, handlerOf("everyDoor"))).toEqual(KEY_SCHEME);
    expect(metadataOf(DECORATORS.API_SECURITY, handlerOf("keyOnly"))).toEqual(KEY_SCHEME);
    expect(metadataOf(DECORATORS.API_SECURITY, handlerOf("signedOnly")) ?? []).toEqual([]);
    expect(metadataOf(DECORATORS.API_SECURITY, handlerOf("internalOnly")) ?? []).toEqual([]);
  });

  it.each([
    ["API_KEY_MISSING", 401],
    ["API_KEY_INVALID", 401],
    ["API_KEY_WITHOUT_ACCOUNT", 403],
    ["ACCOUNT_RIGHT_MISSING", 403],
    ["ACCOUNT_RIGHTS_UNAVAILABLE", 503],
  ])("documents %s under %i on a route that opens every door", (code, status) => {
    expect(responseText(handlerOf("everyDoor"), status)).toContain(code);
  });

  it("never documents a signed call", () => {
    const probes = ["everyDoor", "keyOnly", "signedOnly", "internalOnly", "documented", "documentedRights"] as const;
    for (const target of [...probes.map(handlerOf), SignedController]) {
      for (const status of [401, 403, 503]) {
        const text = responseText(target, status);
        expect(text).not.toContain("SIGNATURE_");
        expect(text).not.toContain("SIGNED_CLIENT_NOT_ALLOWED");
        expect(text).not.toMatch(/signed call/i);
      }
    }
  });

  it("names the rights the rule demands under ACCOUNT_RIGHT_MISSING", () => {
    const forbidden = responseText(handlerOf("keyOnly"), 403);

    expect(forbidden).toContain("ACCOUNT_RIGHT_MISSING");
    expect(forbidden).toContain("ged.read");
    expect(forbidden).toContain("ged.write");
  });

  it("documents INTERNAL_ONLY or DOOR_NOT_ALLOWED only when the rule shuts the key door", () => {
    expect(responseText(handlerOf("internalOnly"), 403)).toContain("INTERNAL_ONLY");
    expect(responseText(handlerOf("internalOnly"), 403)).not.toContain("DOOR_NOT_ALLOWED");
    expect(responseText(handlerOf("signedOnly"), 403)).toContain("DOOR_NOT_ALLOWED");
    expect(responseText(handlerOf("signedOnly"), 403)).not.toContain("INTERNAL_ONLY");

    for (const open of ["everyDoor", "keyOnly", "documented"] as const) {
      expect(responseText(handlerOf(open), 403)).not.toContain("INTERNAL_ONLY");
      expect(responseText(handlerOf(open), 403)).not.toContain("DOOR_NOT_ALLOWED");
    }
  });

  it("keeps the key's 401 and API_KEY_WITHOUT_ACCOUNT whatever the rule: a key is judged before the route's doors", () => {
    for (const shut of ["signedOnly", "internalOnly"] as const) {
      expect(responseText(handlerOf(shut), 401)).toContain("API_KEY_MISSING");
      expect(responseText(handlerOf(shut), 401)).toContain("API_KEY_INVALID");
      expect(responseText(handlerOf(shut), 403)).toContain("API_KEY_WITHOUT_ACCOUNT");
    }
  });

  it("leaves the rights refusals out when the key door is shut: a key is refused there before its rights are read", () => {
    for (const shut of ["signedOnly", "internalOnly"] as const) {
      expect(responseText(handlerOf(shut), 403)).not.toContain("ACCOUNT_RIGHT_MISSING");
      expect(responseText(handlerOf(shut), 503)).toBe("");
    }
  });

  it("documents a whole controller when it decorates the class", () => {
    expect(metadataOf(DECORATORS.API_SECURITY, SignedController) ?? []).toEqual([]);
    expect(responseText(SignedController, 401)).toContain("API_KEY_MISSING");
    expect(responseText(SignedController, 403)).toContain("DOOR_NOT_ALLOWED");
  });

  it.each(["ownAbove", "ownBelow"] as const)(
    "keeps the model of a route's own 403 and 503, its description beside the refusals of the rule (%s)",
    (name) => {
      const handler = typedHandlerOf(name);

      expect(modelOf(handler, 403)).toBe(ErrorDto);
      expect(responseText(handler, 403)).toContain("own 403");
      expect(responseText(handler, 403)).toContain("ACCOUNT_RIGHT_MISSING");
      expect(modelOf(handler, 503)).toBe(ErrorDto);
      expect(responseText(handler, 503)).toContain("own 503");
      expect(responseText(handler, 503)).toContain("ACCOUNT_RIGHTS_UNAVAILABLE");
    }
  );
});

describe("DocumentedRouteAuth and DocumentedRequireRights", () => {
  it("DocumentedRouteAuth guards the route with its rule and documents that same rule", () => {
    const handler = handlerOf("documented");

    expect(metadataOf(ROUTE_RULE_METADATA, handler)).toEqual({ doors: ["api-key", "hmac"], rights: ["ged.read"] });
    expect(metadataOf(GUARDS_METADATA, handler)).toContain(RouteAuthGuard);
    expect(metadataOf(DECORATORS.API_SECURITY, handler)).toEqual(KEY_SCHEME);
    expect(responseText(handler, 403)).toContain("ged.read");
  });

  it("DocumentedRequireRights demands the rights and names them", () => {
    const handler = handlerOf("documentedRights");
    const forbidden = responseText(handler, 403);

    expect(metadataOf(ROUTE_RULE_METADATA, handler)).toEqual({ rights: ["ged.read", "ged.write"] });
    expect(metadataOf(GUARDS_METADATA, handler)).toContain(RouteAuthGuard);
    expect(metadataOf(DECORATORS.API_SECURITY, handler)).toEqual(KEY_SCHEME);
    expect(forbidden).toContain("ged.read");
    expect(forbidden).toContain("ged.write");
  });
});

describe("addRouteAuthSecuritySchemes", () => {
  it("adds the API key's scheme alone under the name the routes point at, keeping the schemes already there", () => {
    const builder = new DocumentBuilder().setTitle("Probe API").addBearerAuth();

    expect(addRouteAuthSecuritySchemes(builder)).toBe(builder);

    const schemes = builder.build().components?.securitySchemes;
    expect(schemes?.[API_KEY_SCHEME]).toEqual(routeAuthSecuritySchemes().apiKey);
    expect(schemes?.[API_KEY_SCHEME]).toMatchObject({ type: "apiKey", in: "header", name: "X-Api-Key" });
    expect(schemes?.signedCall).toBeUndefined();
    expect(schemes?.bearer).toBeDefined();
  });

  it("names the header the application reads its keys from", () => {
    const builder = addRouteAuthSecuritySchemes(new DocumentBuilder(), { apiKeyHeader: "X-Ged-Key" });
    const schemes = builder.build().components?.securitySchemes;

    expect(schemes?.[API_KEY_SCHEME]).toMatchObject({ type: "apiKey", in: "header", name: "X-Ged-Key" });
    expect(Object.keys(schemes ?? {})).toEqual([API_KEY_SCHEME]);
  });
});
