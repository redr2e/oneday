FROM node:22-bookworm-slim

WORKDIR /app

ARG VERSION=15.5.21
ARG SHARP_VERSION=0.35.3
ENV NEXT_TELEMETRY_DISABLED=1

COPY package.json next.config.mjs ./
COPY app ./app

RUN npm pkg set \
      dependencies.next="${VERSION}" \
      dependencies.sharp="${SHARP_VERSION}" \
      overrides.sharp="${SHARP_VERSION}" \
 && npm install --no-audit --no-fund \
 && npm run build

EXPOSE 3000
CMD ["npm", "run", "start"]
