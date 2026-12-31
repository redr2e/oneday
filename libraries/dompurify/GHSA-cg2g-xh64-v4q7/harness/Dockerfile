FROM node:22-bookworm-slim

# GHSA-cg2g-xh64-v4q7 harness. VERSION pins the DOMPurify release that is
# installed, so the same Dockerfile builds the vulnerable (3.4.16) and the
# fixed (3.4.17) side.
ARG VERSION=3.4.16

WORKDIR /app
COPY package.json ./
RUN npm install --no-audit --no-fund --omit=dev "dompurify@${VERSION}" "jsdom@26" \
 && npm cache clean --force

COPY server.js ./

ENV PORT=8080
EXPOSE 8080
CMD ["node", "server.js"]
