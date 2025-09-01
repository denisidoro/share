FROM caddy:2.10.2-builder-alpine AS builder
WORKDIR /app
COPY redirectssh ./redirectssh
RUN xcaddy build --with redirectssh=./redirectssh

FROM caddy:2.10.2
COPY --from=builder /app/caddy /usr/bin/caddy
COPY Caddyfile /etc/caddy/Caddyfile
