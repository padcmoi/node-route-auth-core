import { BadRequestException, Body, Controller, Get, HttpCode, Inject, NotFoundException, Post } from "@nestjs/common";
import type { RouteCaller } from "@naskot/node-route-auth-core";
import { CurrentCaller, InternalOnly, RequireRights, RouteAuth } from "@naskot/node-route-auth-core/nestjs";

import { AccountDirectory } from "./accounts.js";
import { CREATE_DATABASES, MANAGE_ACCOUNTS, SHUTDOWN, VIEW_SERVERS } from "./rights.js";

// The body of the /poc/accounts routes.
function accountRightOf(body: unknown) {
  if (typeof body === "object" && body !== null && "account" in body && "right" in body) {
    const { account, right } = body;
    if (typeof account === "string" && typeof right === "string") return { account, right };
  }
  throw new BadRequestException("The body must read { account, right }");
}

function changed(account: string, rights: string[] | null) {
  if (rights === null) throw new NotFoundException(`No account ${account}`);
  return { account, rights };
}

@Controller()
export class PocController {
  // An explicit token: tsx compiles with esbuild, which emits no decorator metadata.
  constructor(@Inject(AccountDirectory) private readonly accounts: AccountDirectory) {}

  // Unguarded: docker compose waits on it.
  @Get("health")
  health() {
    return { ok: true };
  }

  // No right demanded: an API key or a signed call opens it.
  @Get("protected")
  @RouteAuth()
  protectedRoute(@CurrentCaller() caller: RouteCaller) {
    return { ok: true, via: caller.via };
  }

  @Get("servers")
  @RequireRights(VIEW_SERVERS)
  servers() {
    return { servers: ["alpha", "beta"] };
  }

  @Post("databases")
  @HttpCode(200)
  @RequireRights(CREATE_DATABASES)
  createDatabase(@Body() body: unknown, @CurrentCaller() caller: RouteCaller) {
    return { created: body, by: caller.via };
  }

  // A right no account holds: only root passes (a signed call, or the internal door, which holds every right).
  @Post("system/shutdown")
  @HttpCode(200)
  @RequireRights(SHUTDOWN)
  shutdown() {
    return { shutdown: "simulated" };
  }

  // What an account holds now: its keys feel the change at their very next call.
  @Post("poc/accounts/revoke")
  @HttpCode(200)
  @RequireRights(MANAGE_ACCOUNTS)
  revoke(@Body() body: unknown) {
    const { account, right } = accountRightOf(body);
    return changed(account, this.accounts.revoke(account, right));
  }

  @Post("poc/accounts/grant")
  @HttpCode(200)
  @RequireRights(MANAGE_ACCOUNTS)
  grant(@Body() body: unknown) {
    const { account, right } = accountRightOf(body);
    return changed(account, this.accounts.grant(account, right));
  }

  @Get("me")
  @RouteAuth()
  me(@CurrentCaller() caller: RouteCaller) {
    return caller;
  }

  @Get("internal/ping")
  @InternalOnly()
  ping() {
    return { pong: true };
  }
}
