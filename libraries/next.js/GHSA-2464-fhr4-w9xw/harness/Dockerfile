# Minimal Next.js harness for GHSA-2464-fhr4-w9xw
#   next  -> /_next/image Image Optimization API (stock config, no dangerouslyAllowSVG)
#   sharp -> the real sink: sharp -> libvips -> librsvg
# VERSION selects the Next.js release, SHARP the sharp/libvips build that ships with it.
FROM node:22-bookworm-slim

ARG VERSION=15.5.21
ARG SHARP=0.34.5

ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /app

COPY app/ ./
COPY public/ ./public/

RUN npm init -y >/dev/null 2>&1 \
 && npm install --no-audit --no-fund "next@${VERSION}" "react@19" "react-dom@19" "sharp@${SHARP}" \
 && npx next build

ENV NODE_ENV=production PORT=8080
EXPOSE 8080
CMD ["npx", "next", "start", "-p", "8080"]
