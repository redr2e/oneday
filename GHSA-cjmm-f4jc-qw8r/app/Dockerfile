FROM node:22-bookworm-slim

ARG DOMPURIFY_VERSION=3.4.1
ARG JSDOM_VERSION=26.1.0

WORKDIR /app

COPY package.json server.js ./

RUN npm install --no-audit --no-fund --omit=dev --save-exact \
      dompurify@${DOMPURIFY_VERSION} jsdom@${JSDOM_VERSION} \
    && npm cache clean --force

ENV NODE_ENV=production
ENV PORT=3000
EXPOSE 3000

CMD ["node", "server.js"]
