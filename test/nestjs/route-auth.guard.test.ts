import "reflect-metadata";
import { HttpException } from "@nestjs/common";
import type { ExecutionContext, Type } from "@nestjs/common";
import { ExecutionContextHost } from "@nestjs/core/helpers/execution-context-host.js";
import { Test } from "@nestjs/testing";
import { describe, expect, it, vi } from "vitest";
import { RouteAuthError } from "../../src/index.js";
import type { RouteAuth as RouteAuthCore, RouteAuthCode, RouteCaller } from "../../src/index.js";
import {
  RequireRights,
  ROUTE_AUTH,
  ROUTE_AUTH_NEST_OPTIONS,
  RouteAuth,
  RouteAuthGuard,
  RouteAuthService,
} from "../../src/nestjs/index.js";
import type { NestHttpRequest, RouteAuthNestOptions } from "../../src/nestjs/index.js";

// `this: void` on the routes: the tests hand them to the execution context as bare handlers.
@RouteAuth({ rights: ["reports.read"] })
class ReportsController {
  @RequireRights("reports.export")
  download(this: void) {
    return "download";
  }

  list(this: void) {
    return "list";
  }
}

class HealthController {
  ping(this: void) {
    return "pong";
  }
}

const keyCaller: RouteCaller = {
  via: "api-key",
  keyId: "key-1",
  keyName: "Reports export",
  keyPrefix: "rk_live_ab12",
  accountId: "account-1",
};

const rightMissing = "This key does not hold reports.export: its account lacks it, or it was not granted to the key";

// `authorize` lets the caller in unless a test refuses it.
function fakeCore() {
  const authenticate = vi.fn<RouteAuthCore["authenticate"]>();
  const authorize = vi.fn<RouteAuthCore["authorize"]>(() => Promise.resolve());
  const core = {
    authenticate,
    authorize,
    check: vi.fn<RouteAuthCore["check"]>(),
  } satisfies RouteAuthCore;
  return { core, authenticate, authorize };
}

// Built by the container rather than by hand: the explicit @Inject tokens are part of what is tested.
async function guardOver(core: RouteAuthCore, options: RouteAuthNestOptions = {}) {
  const moduleRef = await Test.createTestingModule({
    providers: [
      { provide: ROUTE_AUTH, useValue: core },
      { provide: ROUTE_AUTH_NEST_OPTIONS, useValue: options },
      RouteAuthService,
      RouteAuthGuard,
    ],
  }).compile();
  return moduleRef.get(RouteAuthGuard);
}

function nestRequest(fields: Partial<NestHttpRequest> = {}) {
  const request: NestHttpRequest = { method: "GET", url: "/reports", headers: {}, ...fields };
  return request;
}

function contextOf(request: NestHttpRequest, controller: Type, handler: (this: void) => string) {
  return new ExecutionContextHost([request], controller, handler);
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

describe("RouteAuthGuard", () => {
  it("lets the caller through and leaves it on the request for the route", async () => {
    const { core, authenticate, authorize } = fakeCore();
    authenticate.mockResolvedValue(keyCaller);
    const guard = await guardOver(core);
    const request = nestRequest({ headers: { "x-api-key": "rk_live_ab12.secret" } });

    await expect(guard.canActivate(contextOf(request, ReportsController, ReportsController.prototype.list))).resolves.toBe(true);

    expect(request.routeCaller).toEqual(keyCaller);
    expect(authenticate).toHaveBeenCalledTimes(1);
    expect(authorize).toHaveBeenCalledTimes(1);
    expect(authorize.mock.lastCall?.[0]).toBe(keyCaller);
  });

  // An access trail reads the caller of a refused call too: a key refused for a right is still named.
  it("leaves the authenticated caller on a request the rule refuses, and answers 403", async () => {
    const { core, authenticate, authorize } = fakeCore();
    authenticate.mockResolvedValue(keyCaller);
    authorize.mockRejectedValue(new RouteAuthError("ACCOUNT_RIGHT_MISSING", rightMissing));
    const guard = await guardOver(core);
    const request = nestRequest({ headers: { "x-api-key": "rk_live_ab12.secret" } });

    const exception = httpExceptionOf(
      await refusalOf(guard, contextOf(request, ReportsController, ReportsController.prototype.download))
    );

    expect(exception.getStatus()).toBe(403);
    expect(exception.getResponse()).toEqual({ code: "ACCOUNT_RIGHT_MISSING", message: rightMissing });
    expect(request.routeCaller).toEqual(keyCaller);
  });

  it("leaves no caller on a request refused before its caller is known", async () => {
    const { core, authenticate, authorize } = fakeCore();
    authenticate.mockRejectedValue(new RouteAuthError("API_KEY_INVALID", "Invalid API key"));
    const guard = await guardOver(core);
    const request = nestRequest({ headers: { "x-api-key": "bad.key" } });

    const exception = httpExceptionOf(
      await refusalOf(guard, contextOf(request, ReportsController, ReportsController.prototype.download))
    );

    expect(exception.getStatus()).toBe(401);
    expect(request.routeCaller).toBeUndefined();
    expect(authorize).not.toHaveBeenCalled();
  });

  // RouteAuth on the controller and RequireRights on the handler put the guard on the request twice: checking again
  // would spend a signed call's nonce a second time.
  it("checks a request once when the guard is declared on the controller and on the handler", async () => {
    const { core, authenticate, authorize } = fakeCore();
    authenticate.mockResolvedValue({ via: "hmac", clientId: "svc_app", fullAccess: true });
    const guard = await guardOver(core);
    const request = nestRequest({ headers: { "x-client-id": "svc_app", "x-signature": "abc" } });
    const context = contextOf(request, ReportsController, ReportsController.prototype.download);

    await expect(guard.canActivate(context)).resolves.toBe(true);
    await expect(guard.canActivate(context)).resolves.toBe(true);

    expect(authenticate).toHaveBeenCalledTimes(1);
    expect(authorize).toHaveBeenCalledTimes(1);
    expect(request.routeCaller).toEqual({ via: "hmac", clientId: "svc_app", fullAccess: true });
  });

  // A request is remembered only once its rule let it in: refused for its key, or for its rights once its key is
  // known, it is checked again and refused again.
  it("checks a refused request again, never letting it through on a second run", async () => {
    const { core, authenticate, authorize } = fakeCore();
    authenticate.mockRejectedValue(new RouteAuthError("API_KEY_INVALID", "Invalid API key"));
    const guard = await guardOver(core);
    const badKey = contextOf(
      nestRequest({ headers: { "x-api-key": "bad.key" } }),
      ReportsController,
      ReportsController.prototype.download
    );

    expect(httpExceptionOf(await refusalOf(guard, badKey)).getStatus()).toBe(401);
    expect(httpExceptionOf(await refusalOf(guard, badKey)).getStatus()).toBe(401);
    expect(authenticate).toHaveBeenCalledTimes(2);

    authenticate.mockResolvedValue(keyCaller);
    authorize.mockRejectedValue(new RouteAuthError("ACCOUNT_RIGHT_MISSING", rightMissing));
    const lackingRight = contextOf(
      nestRequest({ headers: { "x-api-key": "rk_live_ab12.secret" } }),
      ReportsController,
      ReportsController.prototype.download
    );

    expect(httpExceptionOf(await refusalOf(guard, lackingRight)).getStatus()).toBe(403);
    expect(httpExceptionOf(await refusalOf(guard, lackingRight)).getStatus()).toBe(403);
    expect(authenticate).toHaveBeenCalledTimes(4);
    expect(authorize).toHaveBeenCalledTimes(2);
  });

  it("hands authenticate the request as the library reads it", async () => {
    const { core, authenticate } = fakeCore();
    authenticate.mockResolvedValue(keyCaller);
    const guard = await guardOver(core);
    const headers = { "content-type": "application/json", "x-api-key": "rk_live_ab12.secret" };
    const request = nestRequest({
      method: "POST",
      url: "/download?format=csv",
      originalUrl: "/api/reports/download?format=csv",
      headers,
      rawBody: '{"from":"2026-01-01"}',
      ip: "203.0.113.7",
      ips: ["203.0.113.7"],
      socket: { remoteAddress: "10.0.0.2" },
    });

    await guard.canActivate(contextOf(request, ReportsController, ReportsController.prototype.download));

    expect(authenticate.mock.lastCall?.[0]).toEqual({
      method: "POST",
      path: "/api/reports/download?format=csv",
      headers,
      rawBody: '{"from":"2026-01-01"}',
      ip: "203.0.113.7",
      ips: ["203.0.113.7"],
      remoteAddress: "10.0.0.2",
      internal: false,
    });

    // Without the original URL, the path falls back on `url`.
    const bare = nestRequest({ url: "/reports?page=2" });
    await guard.canActivate(contextOf(bare, ReportsController, ReportsController.prototype.list));

    expect(authenticate.mock.lastCall?.[0].path).toBe("/reports?page=2");
  });

  it("hands authorize the rule of the route first, then the one of its controller, else none", async () => {
    const { core, authenticate, authorize } = fakeCore();
    authenticate.mockResolvedValue(keyCaller);
    const guard = await guardOver(core);

    await guard.canActivate(contextOf(nestRequest(), ReportsController, ReportsController.prototype.download));
    expect(authorize.mock.lastCall?.[1]).toEqual({ rights: ["reports.export"] });

    await guard.canActivate(contextOf(nestRequest(), ReportsController, ReportsController.prototype.list));
    expect(authorize.mock.lastCall?.[1]).toEqual({ rights: ["reports.read"] });

    await guard.canActivate(contextOf(nestRequest(), HealthController, HealthController.prototype.ping));
    expect(authorize.mock.lastCall?.[1]).toEqual({});
  });

  // Each refusal thrown where the core throws it: who is calling first, then what the route lets that caller do.
  const refusals: { code: RouteAuthCode; status: number; message: string; thrownBy: "authenticate" | "authorize" }[] = [
    { code: "API_KEY_MISSING", status: 401, message: "Missing API key or signed call", thrownBy: "authenticate" },
    { code: "ACCOUNT_RIGHT_MISSING", status: 403, message: rightMissing, thrownBy: "authorize" },
    {
      code: "ACCOUNT_RIGHTS_UNAVAILABLE",
      status: 503,
      message: "The rights of the account behind this key could not be read: call again later",
      thrownBy: "authorize",
    },
  ];

  it.each(refusals)("answers $code with $status and the body { code, message }", async ({ code, status, message, thrownBy }) => {
    const { core, authenticate, authorize } = fakeCore();
    const refusal = new RouteAuthError(code, message);
    if (thrownBy === "authenticate") {
      authenticate.mockRejectedValue(refusal);
    } else {
      authenticate.mockResolvedValue(keyCaller);
      authorize.mockRejectedValue(refusal);
    }
    const guard = await guardOver(core);

    const exception = httpExceptionOf(
      await refusalOf(guard, contextOf(nestRequest(), ReportsController, ReportsController.prototype.download))
    );

    expect(exception.getStatus()).toBe(status);
    expect(exception.getResponse()).toEqual({ code, message });
  });

  it("lets any other error through unchanged", async () => {
    const { core, authenticate } = fakeCore();
    const failure = new Error("The key store does not answer");
    authenticate.mockRejectedValue(failure);
    const guard = await guardOver(core);
    const request = nestRequest();

    const error = await refusalOf(guard, contextOf(request, ReportsController, ReportsController.prototype.list));

    expect(error).toBe(failure);
    expect(error).not.toBeInstanceOf(HttpException);
    expect(request.routeCaller).toBeUndefined();
  });

  it("asks the application whether the call came through its internal door", async () => {
    const { core, authenticate } = fakeCore();
    authenticate.mockResolvedValue({ via: "internal" });
    const isInternal = vi.fn((request: NestHttpRequest) => request.headers["x-stack-door"] === "internal");
    const guard = await guardOver(core, { isInternal });
    const inside = nestRequest({ headers: { "x-stack-door": "internal" } });
    const outside = nestRequest();

    await guard.canActivate(contextOf(inside, HealthController, HealthController.prototype.ping));
    expect(isInternal).toHaveBeenLastCalledWith(inside);
    expect(authenticate.mock.lastCall?.[0].internal).toBe(true);
    expect(inside.routeCaller).toEqual({ via: "internal" });

    await guard.canActivate(contextOf(outside, HealthController, HealthController.prototype.ping));
    expect(isInternal).toHaveBeenLastCalledWith(outside);
    expect(authenticate.mock.lastCall?.[0].internal).toBe(false);
  });

  it("never takes a call for an internal one when the application says nothing", async () => {
    const { core, authenticate } = fakeCore();
    authenticate.mockResolvedValue(keyCaller);
    const guard = await guardOver(core);

    await guard.canActivate(
      contextOf(nestRequest({ headers: { "x-stack-door": "internal" } }), HealthController, HealthController.prototype.ping)
    );

    expect(authenticate.mock.lastCall?.[0].internal).toBe(false);
  });
});
