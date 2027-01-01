FROM node:22-bookworm-slim

ARG NEXT_VERSION=16.3.3
ARG REACT_VERSION=19.3.0

WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1

COPY package.json ./
RUN npm pkg set dependencies.next="${NEXT_VERSION}" \
 && npm pkg set dependencies.react="${REACT_VERSION}" \
 && npm pkg set dependencies.react-dom="${REACT_VERSION}" \
 && npm install --legacy-peer-deps --no-audit --no-fund

COPY . ./
RUN npx next build
RUN chown -R node:node /app

USER node
ENV NODE_ENV=production
EXPOSE 3000
CMD ["npx", "next", "start", "-p", "3000"]
