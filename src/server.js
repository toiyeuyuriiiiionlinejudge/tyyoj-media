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
const katex = require('katex');

const PORT = Number(process.env.PORT || 8081);
const CAMO_KEY = process.env.CAMO_KEY || 'tyyoj-secret-camo-key';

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

/**
 * Renders a LaTeX math expression cleanly to an SVG `foreignObject` payload
 * using the local offline KaTeX library.
 *
 * @param {string} tex - LaTeX mathematical formula source.
 * @param {boolean} [displayMode=true] - Render in block display mode when true.
 * @returns {string} Self-contained UTF-8 SVG document.
 */
function generateSvgForTex(tex, displayMode = true) {
  try {
    const mathHtml = katex.renderToString(tex, {
      throwOnError: false,
      displayMode: displayMode,
      output: 'htmlAndMathml',
    });
    return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" class="tyyoj-katex-svg" width="100%" height="100%">
  <foreignObject width="100%" height="100%">
    <div xmlns="http://www.w3.org/1999/xhtml" style="display:inline-block; font-family:sans-serif; color:currentColor;">
      ${mathHtml}
    </div>
  </foreignObject>
</svg>`;
  } catch (e) {
    return `<svg xmlns="http://www.w3.org/2000/svg" width="300" height="40"><text x="10" y="25" fill="red">Render error</text></svg>`;
  }
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;

  // 1. Health check
  if (pathname === '/health' || pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'X-Content-Type-Options': 'nosniff' });
    return res.end(JSON.stringify({ status: 'ok', service: 'tyyoj-media', port: PORT }));
  }

  // 2. Math SVG Rendering: /api/media/math/svg or /math
  if (pathname === '/api/media/math/svg' || pathname === '/math') {
    const tex = url.searchParams.get('tex') || '';
    if (!tex || tex.length > 4096) {
      return sendSanitizedError(res, 400, 'Invalid or missing tex parameter');
    }

    const svg = generateSvgForTex(tex);
    res.writeHead(200, {
      'Content-Type': 'image/svg+xml; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'public, max-age=86400',
    });
    return res.end(svg);
  }

  // 3. TeX / TikZ Rendering endpoint: /api/media/tex/render
  if (pathname === '/api/media/tex/render') {
    let body = '';
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > 65536) {
        req.destroy();
        return;
      }
      body += chunk;
    });
    req.on('end', () => {
      let tex = url.searchParams.get('tex') || '';
      if (!tex && body) {
        try {
          const parsed = JSON.parse(body);
          tex = parsed.tex || parsed.code || '';
        } catch (_) {
          tex = body;
        }
      }

      if (!tex) {
        return sendSanitizedError(res, 400, 'Missing TeX content');
      }

      const svg = generateSvgForTex(tex, true);
      res.writeHead(200, {
        'Content-Type': 'image/svg+xml; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'public, max-age=86400',
      });
      return res.end(svg);
    });
    return;
  }

  // 4. Camo Image Proxy with SSRF Protection & Constant-Time HMAC Validation
  if (pathname.startsWith('/camo/')) {
    const parts = pathname.slice('/camo/'.length).split('/').filter(Boolean);
    let targetUrl = null;

    if (parts.length >= 2 && parts[1]) {
      const providedDigest = parts[0];
      targetUrl = hexDecode(parts[1]);
      if (!targetUrl) {
        return sendSanitizedError(res, 400, 'Invalid hex encoded camo URL');
      }
      const expectedDigest = crypto.createHmac('sha1', CAMO_KEY).update(targetUrl).digest('hex');
      if (!constantTimeHexEq(providedDigest, expectedDigest)) {
        return sendSanitizedError(res, 403, 'Invalid Camo HMAC signature');
      }
    } else if (url.searchParams.has('url')) {
      targetUrl = url.searchParams.get('url');
    }

    if (!targetUrl || (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://'))) {
      return sendSanitizedError(res, 400, 'Missing or invalid Camo target URL');
    }

    let safeParsed;
    try {
      safeParsed = await resolveSafeRemoteUrl(targetUrl);
    } catch (e) {
      return sendSanitizedError(res, 403, `Blocked SSRF target in Camo: ${e.message}`);
    }

    try {
      const client = safeParsed.protocol === 'https:' ? https : http;
      client.get(safeParsed.toString(), { timeout: 5000 }, (remoteRes) => {
        if (remoteRes.statusCode >= 300 && remoteRes.statusCode < 400) {
          remoteRes.resume();
          return sendSanitizedError(res, 403, 'Camo upstream redirects blocked for SSRF safety');
        }
        const contentType = String(remoteRes.headers['content-type'] || 'application/octet-stream').toLowerCase();
        const isSafeImg = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'].some((m) => contentType.startsWith(m));
        res.writeHead(remoteRes.statusCode || 200, {
          'Content-Type': isSafeImg ? contentType : 'application/octet-stream',
          'X-Content-Type-Options': 'nosniff',
          'Cache-Control': 'public, max-age=604800',
        });
        remoteRes.pipe(res);
      }).on('error', () => {
        res.writeHead(200, { 'Content-Type': 'image/svg+xml', 'X-Content-Type-Options': 'nosniff' });
        res.end('<svg xmlns="http://www.w3.org/2000/svg" width="120" height="40"><rect width="100%" height="100%" fill="#71717a"/><text x="60" y="25" fill="#fff" text-anchor="middle" font-size="12">Image Unavailable</text></svg>');
      });
    } catch (e) {
      return sendSanitizedError(res, 502, e.message);
    }
    return;
  }

  // 5. Media Upload handled securely by tyyoj-backend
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
  server.listen(PORT, () => {
    console.log(`[Media] TYYOJ Media & Camo Service listening on port ${PORT}`);
  });
}

module.exports = server;
