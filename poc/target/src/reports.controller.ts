import { Controller, Get } from "@nestjs/common";
import type { RouteCaller } from "@naskot/node-route-auth-core";
import { CurrentCaller, RequireRights, RouteAuth } from "@naskot/node-route-auth-core/nestjs";

import { VIEW_SERVERS } from "./rights.js";

// A rule on the controller and another on the handler: Nest runs the guard twice, the library checks the request once.
@Controller("reports")
@RouteAuth()
export class ReportsController {
  @Get("export")
  @RequireRights(VIEW_SERVERS)
  exportReport(@CurrentCaller() caller: RouteCaller) {
    return { exported: true, by: caller.via };
  }
}
