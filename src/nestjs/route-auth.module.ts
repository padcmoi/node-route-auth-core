import { Module } from "@nestjs/common";
import type {
  DynamicModule,
  FactoryProvider,
  InjectionToken,
  ModuleMetadata,
  OptionalFactoryDependency,
  Provider,
} from "@nestjs/common";

import { createRouteAuth } from "../index.js";
import type { RouteAuth } from "../index.js";
import type { RouteAuthNestOptions } from "./request.js";
import { RouteAuthGuard } from "./route-auth.guard.js";
import { RouteAuthService } from "./route-auth.service.js";
import { ROUTE_AUTH, ROUTE_AUTH_NEST_OPTIONS } from "./tokens.js";

/** The options built from other providers: a config service, a key repository, a signature verifier. */
export interface RouteAuthModuleAsyncOptions<TArgs extends unknown[] = never[]> {
  imports?: ModuleMetadata["imports"];
  inject?: Array<InjectionToken | OptionalFactoryDependency>;
  useFactory: (...args: TArgs) => RouteAuthNestOptions | Promise<RouteAuthNestOptions>;
}

/** Global: registered once at the root, `@RouteAuth()` then guards any controller of the application. */
@Module({})
export class RouteAuthModule {
  static forRoot(options: RouteAuthNestOptions) {
    return RouteAuthModule.withOptions([], { provide: ROUTE_AUTH_NEST_OPTIONS, useValue: options });
  }

  // Generic over the factory's arguments, so `useFactory: (config: ConfigService) => ...` is typed without `any`.
  static forRootAsync<TArgs extends unknown[]>(options: RouteAuthModuleAsyncOptions<TArgs>) {
    return RouteAuthModule.withOptions(options.imports ?? [], {
      provide: ROUTE_AUTH_NEST_OPTIONS,
      useFactory: options.useFactory,
      inject: options.inject ?? [],
    });
  }

  private static withOptions(imports: NonNullable<ModuleMetadata["imports"]>, optionsProvider: Provider) {
    const coreProvider: FactoryProvider<RouteAuth> = {
      provide: ROUTE_AUTH,
      useFactory: (options: RouteAuthNestOptions) => createRouteAuth(options),
      inject: [ROUTE_AUTH_NEST_OPTIONS],
    };
    const dynamicModule: DynamicModule = {
      module: RouteAuthModule,
      global: true,
      imports,
      providers: [optionsProvider, coreProvider, RouteAuthService, RouteAuthGuard],
      exports: [ROUTE_AUTH_NEST_OPTIONS, ROUTE_AUTH, RouteAuthService, RouteAuthGuard],
    };
    return dynamicModule;
  }
}
