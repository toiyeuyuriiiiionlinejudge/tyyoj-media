const http = require('http');
const katex = require('katex');

const PORT = process.env.PORT || 8081;

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

  if (url.pathname === '/health' || url.pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ status: 'ok', service: 'tyyoj-media', port: PORT }));
  }

  // KaTeX rendering endpoint: /math?tex=...
  if (url.pathname === '/math') {
    const tex = url.searchParams.get('tex') || '';
    try {
      const html = katex.renderToString(tex, { throwOnError: false });
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: e.message }));
    }
  }

  // Camo image proxy stub: /camo/:digest?url=...
  if (url.pathname.startsWith('/camo/')) {
    res.writeHead(200, { 'Content-Type': 'image/svg+xml' });
    return res.end('<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100"><rect width="100" height="100" fill="#e11d48"/><text x="50" y="55" fill="#fff" text-anchor="middle" font-family="sans-serif" font-size="12">TYYOJ Camo</text></svg>');
  }

  res.writeHead(404);
  res.end();
});

if (require.main === module) {
  server.listen(PORT, () => {
    console.log(`[Media] TYYOJ Media & Camo Service listening on port ${PORT}`);
  });
}

module.exports = server;
