# `tyyoj-media` — Offline KaTeX SVG Renderer & SSRF-Hardened Camo Proxy

Offline mathematical formula renderer and HMAC-signed external image proxy for **Toi Yêu Yuri Online Judge (`TYYOJ`)**, running internally on `:8081` behind Nginx Port `7729` (`/api/media/` and `/camo/`).

---

## 🧩 Capabilities (`src/server.js`)

- **100% Offline KaTeX Math SVG**: Renders LaTeX formulas on `/math`, `/api/media/math/svg`, and `/api/media/tex/render` using locally installed `katex` — zero external API calls.
- **Two-Tier Redis-First Math Cache**: Bounded in-memory LRU (`MATH_MEMORY_CACHE_MAX = 1024`) layered in front of a zero-dependency TCP RESP2 Redis client (`tyyoj:cache:math:v1:*`, 24h TTL).
- **SSRF-Hardened `/camo/<hmac>/<hex_url>` Proxy**:
  - Enforces strict HMAC-SHA1 signed `/camo/<digest>/<hex_url>` paths in constant time (`crypto.timingSafeEqual`); unsigned `/camo/?url=...` query bypass requests are rejected with `403`.
  - Performs DNS resolution pre-flight and blocks private RFC 1918 networks, loopback, link-local / cloud metadata (`169.254.169.254`), CGNAT, and unique-local IPv6 addresses.
  - Streams upstream `http:` / `https:` responses directly via Node `http.get` / `https.get` (without following redirects), rejects `300–399` responses with `403`, and enforces a `10 MiB` maximum image response size.
- **Health Endpoint**: `GET /health` exposes service state and `environment` (`TYYOJ_ENV`).

---

## ⚙️ Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8081` | Internal HTTP listener port |
| `TYYOJ_ENV` | `development` | `development` \| `test` \| `production` |
| `TYYOJ_REDIS_URL` / `REDIS_URL` | `redis://127.0.0.1:6379/0` | Redis TCP URL for distributed math SVG caching (DB `1` in isolated test mode) |
| `CAMO_KEY` | `tyyoj-secret-camo-key` | HMAC signing key matching `tyyoj-backend` |

---

## ✅ Verification

```bash
node --check src/server.js
```

See [Media Caching & Camo SSRF Defense](docs/MEDIA_SECURITY.md).
