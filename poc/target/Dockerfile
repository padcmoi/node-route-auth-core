FROM node:24-slim

# Build the lib in /workspace so file:../.. resolves from /workspace/poc/target.
WORKDIR /workspace
COPY package.json package-lock.json tsconfig.json ./
COPY src ./src
RUN npm install --no-audit --no-fund \
 && npm run build

# POC target. --install-links packs the lib instead of symlinking it, so its @nestjs imports resolve to the
# POC's own copies: one Reflector, one set of decorators.
WORKDIR /workspace/poc/target
COPY poc/target/package.json poc/target/tsconfig.json ./
COPY poc/target/src ./src
RUN npm install --install-links --no-audit --no-fund

EXPOSE 3000 3001

CMD ["npm", "start"]
