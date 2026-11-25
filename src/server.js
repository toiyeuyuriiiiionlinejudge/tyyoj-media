const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const katex = require('katex');

const PORT = process.env.PORT || 8081;
const CAMO_KEY = process.env.CAMO_KEY || 'tyyoj-secret-camo-key';
const UPLOAD_DIR = path.join('/home/nomoka/projects/tyyoj/tyyoj-backend/assets', 'uploads');

if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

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

function hexDecode(hexStr) {
  try {
    return Buffer.from(hexStr, 'hex').toString('utf8');
  } catch (e) {
    return null;
  }
}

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
    return `<svg xmlns="http://www.w3.org/2000/svg" width="300" height="40"><text x="10" y="25" fill="red">${e.message}</text></svg>`;
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;

  // 1. Health check
  if (pathname === '/health' || pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ status: 'ok', service: 'tyyoj-media', port: PORT }));
  }

  // 2. Math SVG Rendering: /api/media/math/svg or /math
  if (pathname === '/api/media/math/svg' || pathname === '/math') {
    const tex = url.searchParams.get('tex') || '';
    if (!tex) {
      return sendSanitizedError(res, 400, 'Missing tex parameter');
    }

    const svg = generateSvgForTex(tex);
    res.writeHead(200, {
      'Content-Type': 'image/svg+xml; charset=utf-8',
      'Cache-Control': 'public, max-age=86400',
    });
    return res.end(svg);
  }

  // 3. TeX / TikZ Rendering endpoint: /api/media/tex/render
  if (pathname === '/api/media/tex/render') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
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
        'Cache-Control': 'public, max-age=86400',
      });
      return res.end(svg);
    });
    return;
  }

  // 4. Camo Image Proxy: /camo/:digest/:hex_url or /camo/?url=...
  if (pathname.startsWith('/camo/')) {
    const parts = pathname.slice('/camo/'.length).split('/');
    let targetUrl = null;

    if (parts.length >= 2 && parts[1]) {
      targetUrl = hexDecode(parts[1]);
    } else if (url.searchParams.has('url')) {
      targetUrl = url.searchParams.get('url');
    }

    if (!targetUrl || (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://'))) {
      res.writeHead(200, { 'Content-Type': 'image/svg+xml' });
      return res.end('<svg xmlns="http://www.w3.org/2000/svg" width="120" height="40"><rect width="100%" height="100%" fill="#e11d48"/><text x="60" y="25" fill="#fff" text-anchor="middle" font-size="12">TYYOJ Camo</text></svg>');
    }

    try {
      const client = targetUrl.startsWith('https:') ? https : http;
      client.get(targetUrl, { timeout: 5000 }, (remoteRes) => {
        const contentType = remoteRes.headers['content-type'] || 'image/jpeg';
        res.writeHead(remoteRes.statusCode || 200, {
          'Content-Type': contentType,
          'Cache-Control': 'public, max-age=604800',
        });
        remoteRes.pipe(res);
      }).on('error', () => {
        res.writeHead(200, { 'Content-Type': 'image/svg+xml' });
        res.end('<svg xmlns="http://www.w3.org/2000/svg" width="120" height="40"><rect width="100%" height="100%" fill="#71717a"/><text x="60" y="25" fill="#fff" text-anchor="middle" font-size="12">Image Unavailable</text></svg>');
      });
    } catch (e) {
      return sendSanitizedError(res, 502, e.message);
    }
    return;
  }

  // 5. Authenticated Media Upload: /api/media/upload
  if (pathname === '/api/media/upload' && req.method === 'POST') {
    const authHeader = req.headers['authorization'] || '';
    if (!authHeader.startsWith('Bearer tyyoj_') && !authHeader.startsWith('Token tyyoj_')) {
      return sendSanitizedError(res, 401, 'Unauthorized media upload attempt');
    }

    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
      const buffer = Buffer.concat(chunks);
      const rawName = String(req.headers['x-filename'] || '').toLowerCase();
      const contentType = String(req.headers['content-type'] || '').toLowerCase();
      const ext = (rawName.endsWith('.pdf') || contentType.includes('application/pdf'))
        ? 'pdf'
        : (rawName.endsWith('.jpg') || rawName.endsWith('.jpeg') || contentType.includes('image/jpeg'))
          ? 'jpg'
          : (rawName.endsWith('.webp') || contentType.includes('image/webp'))
            ? 'webp'
            : 'png';
      const filename = `upload_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.${ext}`;
      const filepath = path.join(UPLOAD_DIR, filename);

      fs.writeFile(filepath, buffer, { mode: 0o644 }, (err) => {
        if (err) {
          return sendSanitizedError(res, 500, err.message);
        }
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          status: 'success',
          url: `/media/uploads/${filename}`,
          filename: filename,
          bytes: buffer.length
        }));
      });
    });
    return;
  }

  return sendSanitizedError(res, 404, 'Endpoint not found');
});

if (require.main === module) {
  server.listen(PORT, () => {
    console.log(`[Media] TYYOJ Media & Camo Service listening on port ${PORT}`);
  });
}

module.exports = server;
