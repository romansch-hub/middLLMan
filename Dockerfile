# syntax=docker/dockerfile:1

# ── Stage 1: build the SPA ──────────────────────────────────────────
FROM node:22-alpine AS spa-builder
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ── Stage 2: build the Go binary ────────────────────────────────────
FROM golang:1.27-alpine AS go-builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The SPA dist from stage 1 replaces the committed dist (same content, fresh build).
COPY --from=spa-builder /web/dist ./internal/web/dist
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /middllman ./cmd/server

# ── Stage 3: runtime image ──────────────────────────────────────────
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=go-builder /middllman /middllman
EXPOSE 8080
ENV MLLM_ADDR=:8080
USER nonroot:nonroot
ENTRYPOINT ["/middllman"]
