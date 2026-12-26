# syntax=docker/dockerfile:1

# ---- Frontend: React + TypeScript + Vite -----------------------------------
FROM node:26-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
# vite.config.ts compila a ../internal/web/dist
RUN npm run build

# ---- Backend: Go puro (sin CGO) con la SPA embebida ------------------------
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/web/dist ./internal/web/dist
ARG VERSION=1.0.0
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${BUILD_DATE}" \
      -o /out/threatpanel ./cmd/threatpanel

# ---- Runtime mínimo ---------------------------------------------------------
FROM alpine:3.23 AS runtime
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S app \
    && adduser -S -G app -h /app app \
    && mkdir -p /data \
    && chown app:app /data
WORKDIR /app
COPY --from=build /out/threatpanel /app/threatpanel
USER app

# El contenedor escucha en todas las interfaces: define siempre
# THREATPANEL_ADMIN_PASSWORD (obligatoria fuera de loopback) y, si quieres que
# las sesiones sobrevivan a reinicios, THREATPANEL_SESSION_SECRET.
ENV THREATPANEL_LISTEN=0.0.0.0:8787 \
    THREATPANEL_DB_PATH=/data/threatpanel.db

EXPOSE 8787
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8787/api/health >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/app/threatpanel"]
CMD ["serve"]
