// Local test runner for stateless SiteGuard Public (Port 3461)
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanSite, buildWhiteLabelReportHtml } from './lib/scanner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const INDEX_PATH = path.join(__dirname, 'public', 'index.html');
const PORT = Number(process.env.PORT || 3461);

const server = http.createServer((req, res) => {
  const urlObj = new URL(req.url, `http://localhost:${PORT}`);
  if (req.method === 'GET' && urlObj.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(fs.readFileSync(INDEX_PATH, 'utf8'));
  }
  if (req.method === 'POST' && urlObj.pathname === '/api/scan') {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', async () => {
      try {
        const payload = JSON.parse(body || '{}');
        const urls = (Array.isArray(payload.urls) ? payload.urls : []).map((u) => String(u).trim()).filter(Boolean).slice(0, 5);
        if (!urls.length) throw new Error('Please provide at least one URL');
        const results = await Promise.all(urls.map((u) => scanSite(u)));
        const reportId = 'SG-' + new Date().toISOString().replace(/[-:T.Z]/g, '').slice(0, 14);
        const reportHtml = buildWhiteLabelReportHtml(results, payload.agency || {});
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ reportId, reportHtml, results }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: String(err?.message || err) }));
      }
    });
    return;
  }
  res.writeHead(404);
  res.end('Not Found');
});

server.listen(PORT, '127.0.0.1', () => console.log(`[SiteGuard Public] http://localhost:${PORT}`));
