FROM node:22-bookworm-slim

ARG VERSION=3.4.7

WORKDIR /app

# Install the requested DOMPurify version plus jsdom (used as the DOM in Node).
RUN npm init -y >/dev/null 2>&1 \
 && npm install --no-audit --no-fund --loglevel=error "dompurify@${VERSION}" "jsdom@26.1.0"

COPY server.js /app/server.js

ENV PORT=8080
EXPOSE 8080

CMD ["node", "server.js"]
