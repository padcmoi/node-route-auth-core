import "reflect-metadata";
import { HttpException, Inject, Injectable, Module } from "@nestjs/common";
import type { ExecutionContext, Type } from "@nestjs/common";
import { GUARDS_METADATA } from "@nestjs/common/constants.js";
import { Reflector } from "@nestjs/core";
import { ExecutionContextHost } from "@nestjs/core/helpers/execution-context-host.js";
import { Test } from "@nestjs/testing";
import { describe, expect, it } from "vitest";
import type { RouteAuth as RouteAuthCore, RouteRule } from "../../src/index.js";
import {
  InternalOnly,
  RequireRights,
  ROUTE_AUTH,
  ROUTE_AUTH_NEST_OPTIONS,
  ROUTE_RULE_METADATA,
  RouteAuth,
  RouteAuthGuard,
  RouteAuthModule,
  RouteAuthService,
} from "../../src/nestjs/index.js";
import type { NestHttpRequest, RouteAuthNestOptions } from "../../src/nestjs/index.js";

// `this: void` on the routes: the tests hand them to the reflector and the execution context as bare handlers.
@RouteAuth({ doors: ["api-key", "hmac"] })
class ReportsController {
  @RequireRights("reports.read", "reports.export")
  download(this: void) {
    return "download";
  }

  @InternalOnly()
  sync(this: void) {
    return "sync";
  }

  @RouteAuth()
  summary(this: void) {
    return "summary";
  }

  list(this: void) {
    return "list";
  }
}

const doorHeader = "x-stack-door";

// The application's own say on its internal door: here a header its proxy strips from outside calls.
const options: RouteAuthNestOptions = {
  isInternal: (request) => request.headers[doorHeader] === "internal",
};

@Injectable()
class StackConfig {
  // Asynchronous, as a configuration read from a vault would be: the factory has to wait for it.
  internalDoorHeader() {
    return Promise.resolve(doorHeader);
  }
}

@Module({ providers: [StackConfig], exports: [StackConfig] })
class StackConfigModule {}

// A module of the application that does not import RouteAuthModule: the service reaches it because the module is global.
@Injectable()
class ReportsService {
  constructor(@Inject(RouteAuthService) readonly routeAuth: RouteAuthService) {}
}

@Module({ providers: [ReportsService] })
class ReportsModule {}

function nestRequest(headers: NestHttpRequest["headers"] = {}) {
  const request: NestHttpRequest = { method: "GET", url: "/reports", headers };
  return request;
}

function contextOf(request: NestHttpRequest, handler: (this: void) => string) {
  return new ExecutionContextHost([request], ReportsController, handler);
}

async function refusalOf(guard: RouteAuthGuard, context: ExecutionContext) {
  try {
    await guard.canActivate(context);
  } catch (error) {
    return error;
  }
  throw new Error("The guard let the call through");
}

function httpExceptionOf(error: unknown) {
  if (!(error instanceof HttpException)) {
    throw new Error("Expected an HttpException");
  }
  return error;
}

describe("RouteAuthModule.forRoot", () => {
  it("provides the core, the service and the guard to every module of the application", async () => {
    const moduleRef = await Test.createTestingModule({ imports: [RouteAuthModule.forRoot(options), ReportsModule] }).compile();

    const service = moduleRef.get(RouteAuthService);
    expect(service).toBeInstanceOf(RouteAuthService);
    expect(moduleRef.get(RouteAuthGuard)).toBeInstanceOf(RouteAuthGuard);
    expect(moduleRef.get(ReportsService).routeAuth).toBe(service);
    expect(moduleRef.get<RouteAuthNestOptions>(ROUTE_AUTH_NEST_OPTIONS)).toEqual(options);

    const core = moduleRef.get<RouteAuthCore>(ROUTE_AUTH);
    await expect(core.check({ method: "GET", path: "/reports", headers: {}, internal: true })).resolves.toEqual({
      via: "internal",
    });
  });

  it("runs the guard of a decorated route end to end", async () => {
    const moduleRef = await Test.createTestingModule({ imports: [RouteAuthModule.forRoot(options)] }).compile();
    const guard = moduleRef.get(RouteAuthGuard);

    const inside = nestRequest({ [doorHeader]: "internal" });
    await expect(guard.canActivate(contextOf(inside, ReportsController.prototype.sync))).resolves.toBe(true);
    expect(inside.routeCaller).toEqual({ via: "internal" });

    // The rule of the route replaces the one of its controller, even an empty one.
    const insideAgain = nestRequest({ [doorHeader]: "internal" });
    await expect(guard.canActivate(contextOf(insideAgain, ReportsController.prototype.summary))).resolves.toBe(true);

    const wrongDoor = httpExceptionOf(
      await refusalOf(guard, contextOf(nestRequest({ [doorHeader]: "internal" }), ReportsController.prototype.list))
    );
    expect(wrongDoor.getStatus()).toBe(403);
    expect(wrongDoor.getResponse()).toEqual({ code: "DOOR_NOT_ALLOWED", message: "This route does not accept internal" });

    const anonymous = httpExceptionOf(await refusalOf(guard, contextOf(nestRequest(), ReportsController.prototype.summary)));
    expect(anonymous.getStatus()).toBe(401);
    expect(anonymous.getResponse()).toEqual({ code: "API_KEY_MISSING", message: "Missing API key or signed call" });
  });
});

describe("RouteAuthModule.forRootAsync", () => {
  it("builds its options from a provider of an imported module, once that provider answers", async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [
        RouteAuthModule.forRootAsync({
          imports: [StackConfigModule],
          inject: [StackConfig],
          useFactory: async (config: StackConfig) => {
            const header = await config.internalDoorHeader();
            return {
              isInternal: (request: NestHttpRequest) => request.headers[header] === "internal",
            } satisfies RouteAuthNestOptions;
          },
        }),
        ReportsModule,
      ],
    }).compile();

    const service = moduleRef.get(RouteAuthService);
    expect(service).toBeInstanceOf(RouteAuthService);
    expect(moduleRef.get(ReportsService).routeAuth).toBe(service);
    const guard = moduleRef.get(RouteAuthGuard);
    expect(guard).toBeInstanceOf(RouteAuthGuard);

    const inside = nestRequest({ [doorHeader]: "internal" });
    await expect(guard.canActivate(contextOf(inside, ReportsController.prototype.sync))).resolves.toBe(true);
    expect(inside.routeCaller).toEqual({ via: "internal" });

    // From outside, the caller is unknown before the route says it is not for it.
    const outside = httpExceptionOf(await refusalOf(guard, contextOf(nestRequest(), ReportsController.prototype.sync)));
    expect(outside.getStatus()).toBe(401);
    expect(outside.getResponse()).toEqual({ code: "API_KEY_MISSING", message: "Missing API key or signed call" });
  });
});

describe("route decorators", () => {
  const reflector = new Reflector();

  function ruleOf(target: Type | ((this: void) => string)) {
    return reflector.get<RouteRule | undefined>(ROUTE_RULE_METADATA, target);
  }

  function guardsOf(target: Type | ((this: void) => string)) {
    return reflector.get<unknown[] | undefined>(GUARDS_METADATA, target);
  }

  it("leave the rule each one stands for on the route", () => {
    expect(ruleOf(ReportsController.prototype.download)).toEqual({ rights: ["reports.read", "reports.export"] });
    expect(ruleOf(ReportsController.prototype.sync)).toEqual({ doors: ["internal"] });
    expect(ruleOf(ReportsController.prototype.summary)).toEqual({});
    expect(ruleOf(ReportsController)).toEqual({ doors: ["api-key", "hmac"] });
    expect(ruleOf(ReportsController.prototype.list)).toBeUndefined();
  });

  it("put the guard on the route or the controller they decorate", () => {
    expect(guardsOf(ReportsController)).toEqual([RouteAuthGuard]);
    expect(guardsOf(ReportsController.prototype.download)).toEqual([RouteAuthGuard]);
    expect(guardsOf(ReportsController.prototype.sync)).toEqual([RouteAuthGuard]);
    expect(guardsOf(ReportsController.prototype.summary)).toEqual([RouteAuthGuard]);
    expect(guardsOf(ReportsController.prototype.list)).toBeUndefined();
  });

  it("let a route without a rule of its own fall back on the one of its controller", () => {
    const rule = reflector.getAllAndOverride<RouteRule | undefined>(ROUTE_RULE_METADATA, [
      ReportsController.prototype.list,
      ReportsController,
    ]);

    expect(rule).toEqual({ doors: ["api-key", "hmac"] });
  });
});
