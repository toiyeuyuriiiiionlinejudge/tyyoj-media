# `tyyoj-media` Math Caching & Camo SSRF Security

## 1. Zero-Dependency Redis RESP2 Math Cache

`tyyoj-media` avoids heavyweight driver bloat by speaking Redis RESP2 over `node:net` sockets (`AUTH`, `SELECT`, `GET`, `SETEX`):
- Hot LaTeX expressions resolve directly from in-memory LRU (`1024` entries).
- Cache misses check Redis key `tyyoj:cache:math:v1:<sha256>` (and Nginx `proxy_cache` caches `HTTP 200` math SVGs at the edge on Port `7729`).

## 2. Camo SSRF Controls

1. Validates HMAC-SHA1 signature against raw URL before network I/O.
2. Resolves hostname via `dns.lookup({ all: true })` and verifies every returned IPv4/IPv6 address against private/loopback/reserved CIDR masks.
3. Streams outbound `http:` / `https:` requests directly via Node `http.get` / `https.get` (without automatic redirect following), explicitly rejects any `3xx` (`300–399`) upstream response with `HTTP 403`, enforces an image MIME allowlist (`image/png`, `image/jpeg`, `image/webp`, `image/gif`, falling back to `application/octet-stream`), and sets `X-Content-Type-Options: nosniff`.
