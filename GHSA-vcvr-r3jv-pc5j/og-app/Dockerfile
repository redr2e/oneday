ARG BASE_IMAGE=node:24-bookworm-slim
FROM ${BASE_IMAGE}

ARG NEXT_VERSION=16.3.3

WORKDIR /app
COPY app/ /app/

RUN npm install --no-audit --no-fund \
    && npm install --no-audit --no-fund "next@${NEXT_VERSION}" \
    && NEXT_TELEMETRY_DISABLED=1 node ./node_modules/next/dist/bin/next build \
    && node -p "'next '+require('/app/node_modules/next/package.json').version" \
    && node -p "'sharp '+require('/app/node_modules/sharp/package.json').version" \
    && node --version

EXPOSE 3000
CMD ["node", "./node_modules/next/dist/bin/next", "start", "-H", "0.0.0.0", "-p", "3000"]
