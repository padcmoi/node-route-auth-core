import "reflect-metadata";
import { createServer } from "node:http";
import type { RequestListener } from "node:http";
import { NestFactory } from "@nestjs/core";

import { AppModule } from "./app.module.js";
import { requiredEnv } from "./env.js";
import { internalRequests } from "./internal-door.js";

async function bootstrap() {
  const port = Number(requiredEnv("PORT"));
  const internalPort = Number(requiredEnv("INTERNAL_PORT"));

  // rawBody: true keeps the bytes the JSON parser read: what a signature covers.
  const app = await NestFactory.create(AppModule, { rawBody: true });
  await app.listen(port);

  // The internal door: a second listener on the same routes, never published outside the stack, marks each request.
  const handler: RequestListener = app.getHttpAdapter().getInstance();
  createServer((request, response) => {
    internalRequests.add(request);
    handler(request, response);
  }).listen(internalPort);

  console.info(`[target] listening on :${port} (public) and :${internalPort} (internal)`);
}

bootstrap().catch((error: unknown) => {
  console.error("[target] FATAL", error);
  process.exit(1);
});
