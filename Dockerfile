# ---- Stage 1: Build C11 SIEM Backend ----
FROM gcc:13-bookworm AS backend-builder
WORKDIR /src
COPY Makefile ./
COPY backend ./backend
RUN make

# ---- Stage 2: Build React + Vite + Three.js Frontend ----
FROM node:20-bookworm-slim AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- Stage 3: Production Runtime (C11 Engine + Nginx Reverse Proxy) ----
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends nginx ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/nginx/sites-enabled/default /etc/nginx/conf.d/default.conf

COPY --from=backend-builder /src/backend/chronos_siem /usr/local/bin/chronos_siem
COPY --from=frontend-builder /app/frontend/dist /usr/share/nginx/html
COPY deploy/nginx.conf.template /etc/nginx/templates/chronos.conf.template
COPY deploy/entrypoint.sh /usr/local/bin/entrypoint.sh

RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh \
    && chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/chronos_siem

ENV PORT=10000
EXPOSE 10000

CMD ["/usr/local/bin/entrypoint.sh"]
