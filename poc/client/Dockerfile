FROM node:24-slim

# The client only signs and calls: it needs the signature library, not this one.
WORKDIR /workspace/poc/client
COPY poc/client/package.json poc/client/tsconfig.json ./
COPY poc/client/src ./src
RUN npm install --no-audit --no-fund

CMD ["npm", "start"]
