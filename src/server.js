/**
 * @file TYYOJ Offline Math Rendering (KaTeX SVG) and SSRF-Hardened Camo Image Proxy.
 *
 * Serves math SVG endpoints (`/math`, `/api/media/math/svg`, `/api/media/tex/render`)
 * completely offline using bundled KaTeX and proxies external images (`/camo/*`)
 * with HMAC verification, DNS/IP private-range blocking, and redirect suppression.
 */

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const dns = require('dns').promises;
const net = require('net');
const {
  MAX_TEX_LENGTH,
  MathValidationError,
  resolveServerMathEngine,
  validateTexInput,
  renderFormulaSvg,
} = require('./mathRenderer');

const PORT = Number(process.env.PORT || 8081);
const CAMO_KEY = process.env.CAMO_KEY || process.env.TYYOJ_CAMO_KEY || 'tyyoj-secret-camo-key';
const RAW_TYYOJ_ENV = String(process.env.TYYOJ_ENV || process.env.TYYOJ_ENVIRONMENT || 'development').trim().toLowerCase();
const TYYOJ_ENV = ['production', 'test', 'development'].includes(RAW_TYYOJ_ENV)
  ? RAW_TYYOJ_ENV
  : RAW_TYYOJ_ENV === 'prod'
    ? 'production'
    : 'development';
const REDIS_URL_RAW = process.env.TYYOJ_REDIS_URL || process.env.REDIS_URL || 'redis://127.0.0.1:6379/0';
const MATH_MEMORY_CACHE_MAX = 1024;
const MATH_CACHE_TTL_SECS = 86400;
const mathMemoryCache = new Map();

/**
 * Parses `REDIS_URL_RAW` into TCP host, port, password, and DB index cleanly.
 *
 * @returns {{ host: string, port: number, password: string | null, db: number } | null} Parsed endpoint or null.
 */
function parseRedisConfig() {
  try {
    const parsed = new URL(REDIS_URL_RAW);
    if (parsed.protocol !== 'redis:') return null;
    const dbPart = parsed.pathname ? parsed.pathname.replace(/^\//, '') : '';
    const db = /^\d+$/.test(dbPart) ? Number(dbPart) : 0;
    return {
      host: parsed.hostname || '127.0.0.1',
      port: Number(parsed.port || 6379),
      password: parsed.password ? decodeURIComponent(parsed.password) : null,
      db,
    };
  } catch (_) {
    return null;
  }
}

/**
 * Encodes one Redis RESP2 command array buffer cleanly without external npm packages.
 *
 * @param {(string | number)[]} args - Command token arguments.
 * @returns {Buffer} Encoded RESP2 packet.
 */
function encodeRespCommand(args) {
  const parts = [`*${args.length}\r\n`];
  for (const arg of args) {
    const s = String(arg);
    const len = Buffer.byteLength(s, 'utf8');
    parts.push(`$${len}\r\n${s}\r\n`);
  }
  return Buffer.from(parts.join(''), 'utf8');
}

/**
 * Issues a single fire-and-forget or request/response RESP2 command over a short-lived socket
 * with a tight timeout so Redis glitches never stall SVG rendering.
 *
 * @param {(string | number)[]} args - Command and arguments (`['GET', key]` or `['SETEX', key, ttl, val]`).
 * @returns {Promise<string | null>} Bulk/simple string payload on success or `null`.
 */
function redisCommand(args) {
  const cfg = parseRedisConfig();
  if (!cfg) return Promise.resolve(null);

  return new Promise((resolve) => {
    const socket = net.createConnection({ host: cfg.host, port: cfg.port });
    let settled = false;
    let buf = Buffer.alloc(0);
    const preambleCount = (cfg.password ? 1 : 0) + (cfg.db > 0 ? 1 : 0);
    let pendingResponses = preambleCount + 1;

    const finish = (val) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(val);
    };

    socket.setTimeout(350);
    socket.on('timeout', () => finish(null));
    socket.on('error', () => finish(null));

    socket.on('connect', () => {
      const chunks = [];
      if (cfg.password) chunks.push(encodeRespCommand(['AUTH', cfg.password]));
      if (cfg.db > 0) chunks.push(encodeRespCommand(['SELECT', cfg.db]));
      chunks.push(encodeRespCommand(args));
      socket.write(Buffer.concat(chunks));
    });

    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (pendingResponses > 0) {
        const crlf = buf.indexOf('\r\n');
        if (crlf === -1) return;
        const prefix = buf[0];
        if (prefix === 43 || prefix === 45 || prefix === 58) {
          // '+', '-', ':' single-line response
          const line = buf.slice(1, crlf).toString('utf8');
          buf = buf.slice(crlf + 2);
          pendingResponses -= 1;
          if (prefix === 45 && pendingResponses === 0) return finish(null);
          if (pendingResponses === 0) return finish(line);
        } else if (prefix === 36) {
          // '$' bulk string
          const len = Number(buf.slice(1, crlf).toString('utf8'));
          if (len === -1) {
            buf = buf.slice(crlf + 2);
            pendingResponses -= 1;
            if (pendingResponses === 0) return finish(null);
            continue;
          }
          if (Number.isNaN(len) || len < 0) return finish(null);
          const totalNeeded = crlf + 2 + len + 2;
          if (buf.length < totalNeeded) return;
          const payload = buf.slice(crlf + 2, crlf + 2 + len).toString('utf8');
          buf = buf.slice(totalNeeded);
          pendingResponses -= 1;
          if (pendingResponses === 0) return finish(payload);
        } else {
          return finish(null);
        }
      }
    });
  });
}

/**
 * Fetches or generates a cached Math SVG via L1 process LRU and L2 Redis (`tyyoj:math:v2:*`).
 *
 * @param {string} tex - LaTeX mathematical expression.
 * @param {boolean} [displayMode=true] - Block display mode toggle.
 * @param {string} [requestedEngine] - Optional `mathjax`, `katex`, or `auto`.
 * @returns {Promise<{ svg: string, cacheStatus: string, engine: string }>} Rendered SVG, cache hit tier, and engine.
 */
async function getOrRenderSvg(tex, displayMode = true, requestedEngine) {
  validateTexInput(tex);
  const resolvedMode = resolveServerMathEngine(requestedEngine);
  const hash = crypto
    .createHash('sha256')
    .update(`${resolvedMode}:${displayMode ? '1' : '0'}:${tex}`)
    .digest('hex');

  const memHit = mathMemoryCache.get(hash);
  if (memHit && typeof memHit.svg === 'string') {
    mathMemoryCache.delete(hash);
    mathMemoryCache.set(hash, memHit);
    return { svg: memHit.svg, engine: memHit.engine, cacheStatus: 'HIT-MEM' };
  }

  const redisKey = `tyyoj:math:v2:${resolvedMode}:${displayMode ? '1' : '0'}:${hash}`;
  const redisHit = await redisCommand(['GET', redisKey]);
  if (typeof redisHit === 'string' && redisHit.includes('<svg')) {
    const inferredEngine = redisHit.includes('tyyoj-katex-svg') ? 'katex' : 'mathjax';
    const entry = { svg: redisHit, engine: inferredEngine };
    if (mathMemoryCache.size >= MATH_MEMORY_CACHE_MAX) {
      const oldest = mathMemoryCache.keys().next().value;
      if (oldest) mathMemoryCache.delete(oldest);
    }
    mathMemoryCache.set(hash, entry);
    return { svg: redisHit, engine: inferredEngine, cacheStatus: 'HIT-REDIS' };
  }

  const rendered = renderFormulaSvg(tex, displayMode, resolvedMode);
  if (mathMemoryCache.size >= MATH_MEMORY_CACHE_MAX) {
    const oldest = mathMemoryCache.keys().next().value;
    if (oldest) mathMemoryCache.delete(oldest);
  }
  mathMemoryCache.set(hash, rendered);
  // Populate Redis asynchronously without delaying the HTTP response.
  void redisCommand(['SETEX', redisKey, MATH_CACHE_TTL_SECS, rendered.svg]);
  return { svg: rendered.svg, engine: rendered.engine, cacheStatus: 'MISS' };
}

/**
 * Logs an internal failure detail to stderr and sends a generic user-facing JSON error.
 *
 * @param {import('http').ServerResponse} res - HTTP response stream.
 * @param {number} statusCode - HTTP status code to transmit.
 * @param {string} internalLog - Internal context logged server-side only.
 */
function sendSanitizedError(res, statusCode, internalLog) {
  if (internalLog) {
    console.error(`[Media Error ${statusCode}]`, internalLog);
  }
  const messages = {
    400: 'Invalid request. Please check your input and try again.',
    401: 'Please sign in to access this feature.',
    403: 'You do not have permission to perform this action.',
    404: 'The requested resource could not be found.',
    413: 'Uploaded file exceeds the maximum allowed size.',
    422: 'Submitted data could not be processed. Please review your input.',
    429: 'Too many requests. Please wait a moment before trying again.',
    500: 'An unexpected server error occurred. Please try again later.',
    502: 'An unexpected server error occurred. Please try again later.',
    503: 'An unexpected server error occurred. Please try again later.',
  };
  const msg = messages[statusCode] || 'An unexpected server error occurred. Please try again later.';
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify({ error: msg }));
}

/**
 * Decodes a hex-encoded URL slug used in HMAC-signed Camo proxy paths.
 *
 * @param {string} hexStr - Hexadecimal-encoded UTF-8 URL string.
 * @returns {string | null} Decoded URL or `null` on invalid hex input.
 */
function hexDecode(hexStr) {
  try {
    return Buffer.from(hexStr, 'hex').toString('utf8');
  } catch (_) {
    return null;
  }
}

/**
 * Compares two hexadecimal HMAC digests in constant time (case-insensitive).
 *
 * @param {string} a - Supplied hex HMAC digest.
 * @param {string} b - Expected hex HMAC digest.
 * @returns {boolean} True when both inputs match cleanly.
 */
function constantTimeHexEq(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a.toLowerCase(), 'utf8');
  const bufB = Buffer.from(b.toLowerCase(), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Returns `true` if a dotted-quad IPv4 string lies within loopback, RFC1918,
 * link-local/metadata, CGNAT, unspecified, or multicast space.
 *
 * @param {string} ip - IPv4 address literal.
 * @returns {boolean} Whether outbound requests to `ip` must be blocked.
 */
function isForbiddenIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 127) return true; // Loopback 127.0.0.0/8
  if (a === 10) return true; // RFC1918 10.0.0.0/8
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918 172.16.0.0/12
  if (a === 192 && b === 168) return true; // RFC1918 192.168.0.0/16
  if (a === 169 && b === 254) return true; // Link-Local / Cloud Metadata 169.254.0.0/16
  if (a === 0) return true; // Unspecified 0.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a >= 224) return true; // Multicast & Reserved 224.0.0.0/4+
  return false;
}

/**
 * Checks whether an IPv4, IPv6, or IPv4-mapped IPv6 address belongs to a
 * restricted internal range for Camo SSRF mitigation.
 *
 * @param {string} rawIp - IP address literal (with optional brackets or zone index).
 * @returns {boolean} True when the address is non-public or unparseable.
 */
function isForbiddenIp(rawIp) {
  if (!rawIp || typeof rawIp !== 'string') return true;
  let ip = rawIp.trim().toLowerCase();
  if (ip.startsWith('[') && ip.endsWith(']')) {
    ip = ip.slice(1, -1);
  }
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);

  const kind = net.isIP(ip);
  if (kind === 4) return isForbiddenIpv4(ip);
  if (kind === 6) {
    if (ip === '::1' || ip === '::') return true;
    if (ip.startsWith('::ffff:')) {
      const mapped = ip.slice('::ffff:'.length);
      if (net.isIP(mapped) === 4) return isForbiddenIpv4(mapped);
    }
    const firstSeg = parseInt(ip.split(':')[0] || '0', 16);
    if ((firstSeg & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
    if ((firstSeg & 0xffc0) === 0xfe80) return true; // Link-Local fe80::/10
    if ((firstSeg & 0xff00) === 0xff00) return true; // Multicast ff00::/8
    return false;
  }
  return true;
}

/**
 * Parses an external remote image URL and verifies via literal checks and DNS
 * resolution that it targets only public `http:` or `https:` addresses.
 *
 * @param {string} rawUrl - Untrusted destination URL.
 * @returns {Promise<URL>} Validated URL instance safe for outbound proxy fetch.
 * @throws {Error} When scheme, credentials, hostname, or resolved DNS records fail SSRF checks.
 */
async function resolveSafeRemoteUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_) {
    throw new Error('Invalid URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Disallowed protocol');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Embedded credentials disallowed');
  }
  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal'
  ) {
    throw new Error('Restricted hostname');
  }

  const strippedHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (net.isIP(strippedHost)) {
    if (isForbiddenIp(strippedHost)) {
      throw new Error('Restricted IP range');
    }
    return parsed;
  }

  const records = await dns.lookup(strippedHost, { all: true });
  if (!records || records.length === 0) {
    throw new Error('DNS resolution empty');
  }
  for (const rec of records) {
    if (isForbiddenIp(rec.address)) {
      throw new Error('Hostname resolved to restricted internal IP');
    }
  }
  return parsed;
}

const { MAX_RAW_IMAGE_BYTES, compressToLosslessWebp } = require('./webp');

function getInternalSecret() {
  const configured = String(process.env.TYYOJ_INTERNAL_BROADCAST_SECRET || '').trim();
  if (configured) return configured;
  return TYYOJ_ENV === 'production' ? '' : 'tyyoj-internal-realtime-secret';
}

function constantTimeInternalAuth(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string' || !expected) return false;
  const ha = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const hb = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return provided.length === expected.length && crypto.timingSafeEqual(ha, hb);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;

  // 1. Health check
  if (pathname === '/health' || pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'X-Content-Type-Options': 'nosniff' });
    return res.end(JSON.stringify({ status: 'ok', service: 'tyyoj-media', port: PORT, environment: TYYOJ_ENV }));
  }

  // 2. Math SVG Rendering: /api/media/math/svg or /math
  if (pathname === '/api/media/math/svg' || pathname === '/math') {
    const tex = url.searchParams.get('tex') || '';
    const displayParam = url.searchParams.get('display');
    const inlineParam = url.searchParams.get('inline');
    const displayMode = !(
      displayParam === '0' ||
      displayParam === 'false' ||
      inlineParam === '1' ||
      inlineParam === 'true'
    );
    const engineParam = url.searchParams.get('engine');
    if (!tex || tex.length > MAX_TEX_LENGTH) {
      return sendSanitizedError(res, 400, 'Invalid or missing tex parameter');
    }

    try {
      const { svg, cacheStatus, engine } = await getOrRenderSvg(tex, displayMode, engineParam);
      res.writeHead(200, {
        'Content-Type': 'image/svg+xml; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'",
        'X-Cache': cacheStatus,
        'X-Math-Engine': engine,
        'Cache-Control': 'public, max-age=604800, immutable',
      });
      return res.end(svg);
    } catch (err) {
      const code = err instanceof MathValidationError ? err.statusCode : 400;
      return sendSanitizedError(res, code, err && err.message ? err.message : 'Invalid math input');
    }
  }

  // 3. TeX / TikZ Rendering endpoint: /api/media/tex/render
  if (pathname === '/api/media/tex/render') {
    let body = '';
    let size = 0;
    let destroyed = false;
    req.on('data', (chunk) => {
      if (destroyed) return;
      size += chunk.length;
      if (size > 65536) {
        destroyed = true;
        if (!res.headersSent) {
          sendSanitizedError(res, 400, 'TeX payload exceeds 64 KiB limit');
        }
        req.destroy();
        return;
      }
      body += chunk.toString('utf8');
    });
    req.on('error', (err) => {
      if (destroyed) return;
      destroyed = true;
      if (!res.headersSent) {
        sendSanitizedError(res, 400, err && err.message ? err.message : 'Request stream error');
      }
    });
    req.on('end', async () => {
      if (destroyed) return;
      try {
        let tex = url.searchParams.get('tex') || '';
        let engineParam = url.searchParams.get('engine');
        if (!tex && body) {
          try {
            const parsed = JSON.parse(body);
            tex = (parsed && (parsed.tex || parsed.code)) || '';
            if (!engineParam && parsed && parsed.engine) engineParam = String(parsed.engine);
          } catch (_) {
            tex = body;
          }
        }

        if (typeof tex !== 'string' || !tex || tex.length > MAX_TEX_LENGTH) {
          return sendSanitizedError(res, 400, 'Invalid or missing TeX content');
        }

        const { svg, cacheStatus, engine } = await getOrRenderSvg(tex, true, engineParam);
        if (!res.headersSent) {
          res.writeHead(200, {
            'Content-Type': 'image/svg+xml; charset=utf-8',
            'X-Content-Type-Options': 'nosniff',
            'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'",
            'X-Cache': cacheStatus,
            'X-Math-Engine': engine,
            'Cache-Control': 'public, max-age=604800, immutable',
          });
          return res.end(svg);
        }
      } catch (err) {
        if (!res.headersSent) {
          const code = err instanceof MathValidationError ? err.statusCode : 500;
          return sendSanitizedError(res, code, err && err.message ? err.message : 'TeX render failure');
        }
      }
    });
    return;
  }

  // 4. Camo Image Proxy with Strict Constant-Time HMAC Validation, SSRF Protection & Byte Limit
  if (pathname.startsWith('/camo/')) {
    const parts = pathname.slice('/camo/'.length).split('/').filter(Boolean);
    if (parts.length < 2 || !parts[1]) {
      return sendSanitizedError(res, 403, 'Signed Camo HMAC path (/camo/<digest>/<hex_url>) required');
    }

    const providedDigest = parts[0];
    const targetUrl = hexDecode(parts[1]);
    if (!targetUrl) {
      return sendSanitizedError(res, 400, 'Invalid hex encoded camo URL');
    }
    const expectedDigest = crypto.createHmac('sha1', CAMO_KEY).update(targetUrl).digest('hex');
    if (!constantTimeHexEq(providedDigest, expectedDigest)) {
      return sendSanitizedError(res, 403, 'Invalid Camo HMAC signature');
    }

    if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
      return sendSanitizedError(res, 400, 'Missing or invalid Camo target URL');
    }

    let safeParsed;
    try {
      safeParsed = await resolveSafeRemoteUrl(targetUrl);
    } catch (e) {
      return sendSanitizedError(res, 403, `Blocked SSRF target in Camo: ${e.message}`);
    }

    const MAX_CAMO_BYTES = 10 * 1024 * 1024;
    try {
      const client = safeParsed.protocol === 'https:' ? https : http;
      client.get(safeParsed.toString(), { timeout: 5000 }, (remoteRes) => {
        if (remoteRes.statusCode >= 300 && remoteRes.statusCode < 400) {
          remoteRes.resume();
          return sendSanitizedError(res, 403, 'Camo upstream redirects blocked for SSRF safety');
        }
        const declaredLen = Number(remoteRes.headers['content-length'] || 0);
        if (Number.isFinite(declaredLen) && declaredLen > MAX_CAMO_BYTES) {
          remoteRes.destroy();
          return sendSanitizedError(res, 413, 'Remote image exceeds 10 MiB Camo limit');
        }
        const contentType = String(remoteRes.headers['content-type'] || 'application/octet-stream').toLowerCase();
        const isSafeImg = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'].some((m) => contentType.startsWith(m));
        res.writeHead(remoteRes.statusCode || 200, {
          'Content-Type': isSafeImg ? contentType : 'application/octet-stream',
          'X-Content-Type-Options': 'nosniff',
          'Cache-Control': 'public, max-age=604800',
        });
        let received = 0;
        remoteRes.on('data', (chunk) => {
          received += chunk.length;
          if (received > MAX_CAMO_BYTES) {
            remoteRes.destroy();
            if (!res.destroyed) res.destroy();
          }
        });
        remoteRes.pipe(res);
      }).on('error', () => {
        if (!res.headersSent) {
          res.writeHead(200, { 'Content-Type': 'image/svg+xml', 'X-Content-Type-Options': 'nosniff' });
          res.end('<svg xmlns="http://www.w3.org/2000/svg" width="120" height="40"><rect width="100%" height="100%" fill="#71717a"/><text x="60" y="25" fill="#fff" text-anchor="middle" font-size="12">Image Unavailable</text></svg>');
        }
      });
    } catch (e) {
      return sendSanitizedError(res, 502, e.message);
    }
    return;
  }

  // 5. Internal Lossless WebP Compression (restricted to authenticated tyyoj-backend)
  if (pathname === '/internal/compress-webp' && req.method === 'POST') {
    const providedKey = String(req.headers['x-tyyoj-internal-key'] || '');
    const expectedKey = getInternalSecret();
    if (!constantTimeInternalAuth(providedKey, expectedKey)) {
      return sendSanitizedError(res, 403, 'Unauthorized internal WebP compression call');
    }

    const declaredLen = Number(req.headers['content-length'] || 0);
    if (Number.isFinite(declaredLen) && declaredLen > MAX_RAW_IMAGE_BYTES) {
      return sendSanitizedError(res, 413, 'Raw image upload exceeds 20 MiB content-length limit');
    }

    const chunks = [];
    let received = 0;
    let aborted = false;

    req.on('data', (chunk) => {
      if (aborted) return;
      received += chunk.length;
      if (received > MAX_RAW_IMAGE_BYTES) {
        aborted = true;
        if (!res.headersSent) {
          sendSanitizedError(res, 413, 'Raw image upload stream exceeds 20 MiB limit');
        }
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('error', (err) => {
      if (aborted) return;
      aborted = true;
      if (!res.headersSent) {
        sendSanitizedError(res, 400, err && err.message ? err.message : 'Upload stream error');
      }
    });

    req.on('end', async () => {
      if (aborted) return;
      try {
        const inputBuf = Buffer.concat(chunks);
        const result = await compressToLosslessWebp(inputBuf);
        if (res.headersSent) return;

        if (url.searchParams.get('format') === 'json') {
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'X-Content-Type-Options': 'nosniff',
          });
          return res.end(
            JSON.stringify({
              mime_type: result.mimeType,
              original_size_bytes: result.originalSizeBytes,
              size_bytes: result.sizeBytes,
              width: result.width,
              height: result.height,
              is_animated: result.isAnimated,
              has_lossless_vp8l: result.hasLosslessVp8l,
              compression_saved_bytes: result.compressionSavedBytes,
              webp_base64: result.webpBuffer.toString('base64'),
            })
          );
        }

        res.writeHead(200, {
          'Content-Type': 'image/webp',
          'Content-Length': String(result.webpBuffer.length),
          'X-Content-Type-Options': 'nosniff',
          'X-Media-Mime': result.mimeType,
          'X-Media-Original-Size': String(result.originalSizeBytes),
          'X-Media-Compressed-Size': String(result.sizeBytes),
          'X-Media-Width': String(result.width),
          'X-Media-Height': String(result.height),
          'X-Media-Animated': result.isAnimated ? 'true' : 'false',
          'X-Media-Lossless-Vp8l': result.hasLosslessVp8l ? 'true' : 'false',
          'X-Media-Saved-Bytes': String(result.compressionSavedBytes),
        });
        return res.end(result.webpBuffer);
      } catch (err) {
        if (!res.headersSent) {
          const statusCode = err && Number.isInteger(err.statusCode) ? err.statusCode : 422;
          return sendSanitizedError(res, statusCode, err && err.message ? err.message : 'WebP compression failed');
        }
      }
    });
    return;
  }

  // 6. Media Upload handled securely by tyyoj-backend
  if (pathname === '/api/media/upload' && req.method === 'POST') {
    return sendSanitizedError(res, 403, 'Direct media upload to internal camo/math service is disabled');
  }

    return sendSanitizedError(res, 404, 'Endpoint not found');
  } catch (err) {
    if (!res.headersSent) {
      return sendSanitizedError(res, 500, err && err.message ? err.message : 'Internal server error');
    }
    res.destroy();
  }
});

if (require.main === module) {
  const shutdown = () => {
    server.close((error) => {
      if (error) {
        console.error('[Media] HTTP shutdown failed:', error.message);
        process.exitCode = 1;
      }
    });
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);

  server.listen(PORT, () => {
    console.log(`[Media] TYYOJ Media & Camo Service listening on port ${PORT}`);
  });
}

module.exports = server;
