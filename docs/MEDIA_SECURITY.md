# `tyyoj-media` Math Caching & Camo SSRF Security

## 1. Zero-Dependency Redis RESP2 Math Cache

`tyyoj-media` avoids heavyweight driver bloat by speaking Redis RESP2 over `node:net` sockets (`AUTH`, `SELECT`, `GET`, `SETEX`):
- Hot LaTeX expressions resolve directly from in-memory LRU (`1024` entries).
- Cache misses check Redis key `tyyoj:cache:math:v1:<sha256>` (and Nginx `proxy_cache` caches `HTTP 200` math SVGs at the edge on Port `7729`).

## 2. Camo SSRF Controls

1. Validates HMAC-SHA1 signature against raw URL before network I/O.
2. Resolves hostname via `dns.lookup({ all: true })` and verifies every returned IPv4/IPv6 address against private/loopback/reserved CIDR masks.
3. Fetches with `redirect: 'manual'` (blocking open redirects into internal services) and enforces response size/MIME checks.
