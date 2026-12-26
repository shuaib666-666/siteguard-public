// SiteGuard Public — Stateless Real TLS, Security Headers, Dead-Link & AI Search (GEO) Scanner
// Includes SSRF protection for safe public serverless deployment (Vercel / Netlify / Node 20+).

import tls from 'node:tls';

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 SiteGuard/1.0';

const PRIVATE_HOST_RE = /^(localhost|127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0|::1|fc00:|fe80:|172\.(1[6-9]|2\d|3[01])\.)/i;

function normalizeUrl(raw) {
  let u = String(raw || '').trim();
  if (!u) throw new Error('Please enter a valid URL');
  if (!/^https?:\/\//i.test(u)) u = 'https://' + u;
  const parsed = new URL(u);
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Only HTTP/HTTPS URLs are supported');
  if (PRIVATE_HOST_RE.test(parsed.hostname) || !parsed.hostname.includes('.')) {
    throw new Error('Private or invalid hostname is not allowed');
  }
  return parsed;
}

function probeTls(hostname, port = 443, timeoutMs = 5500) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (val) => { if (!done) { done = true; resolve(val); } };
    try {
      const socket = tls.connect(
        { host: hostname, port, servername: hostname, rejectUnauthorized: false },
        () => {
          const cert = socket.getPeerCertificate();
          const protocol = socket.getProtocol() || 'unknown';
          const authorized = socket.authorized;
          socket.end();
          if (!cert || !cert.valid_to) {
            return finish({ ok: false, error: 'Unable to read SSL certificate', daysLeft: null, protocol });
          }
          const validTo = new Date(cert.valid_to);
          const daysLeft = Math.floor((validTo.getTime() - Date.now()) / 86400000);
          finish({
            ok: daysLeft > 0,
            authorized,
            protocol,
            issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown CA',
            validTo: validTo.toISOString().slice(0, 10),
            daysLeft,
          });
        }
      );
      socket.setTimeout(timeoutMs, () => {
        socket.destroy();
        finish({ ok: false, error: 'TLS handshake timeout', daysLeft: null, protocol: 'timeout' });
      });
      socket.on('error', (err) => finish({ ok: false, error: err.message || 'TLS connection failed', daysLeft: null, protocol: 'error' }));
    } catch (err) {
      finish({ ok: false, error: err.message, daysLeft: null, protocol: 'error' });
    }
  });
}

async function fetchWithTimeout(url, opts = {}, timeoutMs = 8000) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  const start = performance.now();
  try {
    const res = await fetch(url, {
      ...opts,
      signal: ac.signal,
      redirect: opts.redirect || 'follow',
      headers: { 'User-Agent': UA, ...(opts.headers || {}) },
    });
    return { ok: true, res, ttfbMs: Math.round(performance.now() - start) };
  } catch (err) {
    return { ok: false, error: err.name === 'AbortError' ? 'Request timed out' : String(err.message || err), ttfbMs: Math.round(performance.now() - start) };
  } finally {
    clearTimeout(timer);
  }
}

function extractCandidates(html, baseUrl) {
  const links = new Set();
  const images = new Set();
  const hrefRe = /<a\b[^>]*?\bhref\s*=\s*["']([^"'#]+)["']/gi;
  const imgRe = /<img\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']/gi;
  let m;
  while ((m = hrefRe.exec(html)) !== null && links.size < 10) {
    const raw = m[1].trim();
    if (/^(mailto:|tel:|javascript:|data:)/i.test(raw)) continue;
    try {
      const abs = new URL(raw, baseUrl).href;
      if (/^https?:\/\//i.test(abs)) links.add(abs);
    } catch {}
  }
  while ((m = imgRe.exec(html)) !== null && images.size < 6) {
    const raw = m[1].trim();
    if (/^data:/i.test(raw)) continue;
    try {
      const abs = new URL(raw, baseUrl).href;
      if (/^https?:\/\//i.test(abs)) images.add(abs);
    } catch {}
  }
  return { links: [...links], images: [...images] };
}

async function checkResource(url, type) {
  let probe = await fetchWithTimeout(url, { method: 'HEAD' }, 4500);
  if (probe.ok && (probe.res.status === 405 || probe.res.status === 403)) {
    probe = await fetchWithTimeout(url, { method: 'GET' }, 4500);
  }
  if (!probe.ok) return { url, type, status: 0, broken: true, note: probe.error };
  const status = probe.res.status;
  try { await probe.res.body?.cancel(); } catch {}
  const isSocialWall = (status === 401 || status === 403 || status === 429) && /(instagram|facebook|twitter|x\.com|linkedin|tiktok|youtube|pinterest)/i.test(url);
  const broken = !isSocialWall && (status === 404 || status === 410 || status >= 500);
  return { url, type, status, broken, note: broken ? `HTTP ${status}` : (isSocialWall ? 'Social bot-wall' : 'OK') };
}

export async function scanSite(rawUrl) {
  const parsed = normalizeUrl(rawUrl);
  const origin = parsed.origin;
  const hostname = parsed.hostname;
  const scannedAt = new Date().toISOString();

  const [ssl, mainProbe, httpRedirect, robotsProbe, llmsProbe] = await Promise.all([
    probeTls(hostname, Number(parsed.port || 443)),
    fetchWithTimeout(parsed.href, { method: 'GET' }, 9500),
    fetchWithTimeout(`http://${hostname}/`, { method: 'GET', redirect: 'manual' }, 4500),
    fetchWithTimeout(`${origin}/robots.txt`, { method: 'GET' }, 4500),
    fetchWithTimeout(`${origin}/llms.txt`, { method: 'GET' }, 4500),
  ]);

  if (!mainProbe.ok) {
    return {
      url: parsed.href,
      hostname,
      scannedAt,
      reachable: false,
      score: 0,
      grade: 'F',
      ssl,
      performance: { status: 0, ttfbMs: mainProbe.ttfbMs, totalMs: mainProbe.ttfbMs, sizeKb: 0 },
      security: { score: 0, headers: [], httpsRedirect: false },
      seoGeo: { title: '', hasViewport: false, schemaCount: 0, hasLlmsTxt: false, blocksAiBots: false },
      resources: { checked: 0, brokenCount: 0, broken: [] },
      issues: [{ severity: 'critical', title: 'Site unreachable or timed out', detail: mainProbe.error, fix: 'Check origin server health, DNS records, and firewall rules immediately.' }],
    };
  }

  const res = mainProbe.res;
  const htmlStart = performance.now();
  const html = await res.text();
  const totalMs = mainProbe.ttfbMs + Math.round(performance.now() - htmlStart);
  const sizeKb = Math.round((Buffer.byteLength(html, 'utf8') / 1024) * 10) / 10;

  const secChecks = [
    { name: 'Strict-Transport-Security', key: 'strict-transport-security', weight: 30 },
    { name: 'Content-Security-Policy', key: 'content-security-policy', weight: 25 },
    { name: 'X-Frame-Options', key: 'x-frame-options', weight: 15 },
    { name: 'X-Content-Type-Options', key: 'x-content-type-options', weight: 15 },
    { name: 'Referrer-Policy', key: 'referrer-policy', weight: 15 },
  ];
  const headers = secChecks.map((h) => {
    const val = res.headers.get(h.key);
    return { name: h.name, present: Boolean(val), value: val ? val.slice(0, 80) : null, weight: h.weight };
  });
  const secScore = headers.reduce((acc, h) => acc + (h.present ? h.weight : 0), 0);

  let httpsRedirect = false;
  if (httpRedirect.ok) {
    const loc = httpRedirect.res.headers.get('location') || '';
    httpsRedirect = httpRedirect.res.status >= 300 && httpRedirect.res.status < 400 && loc.startsWith('https://');
    try { await httpRedirect.res.body?.cancel(); } catch {}
  }

  const title = (html.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] || '').replace(/\s+/g, ' ').trim();
  const desc = (html.match(/<meta[^>]*name=["']description["'][^>]*content=["']([^"']*)["']/i)?.[1] ||
    html.match(/<meta[^>]*content=["']([^"']*)["'][^>]*name=["']description["']/i)?.[1] || '').trim();
  const hasViewport = /<meta[^>]*name=["']viewport["']/i.test(html);
  const schemaCount = (html.match(/<script[^>]*type=["']application\/ld\+json["']/gi) || []).length;

  let robotsTxt = '';
  if (robotsProbe.ok && robotsProbe.res.status === 200) robotsTxt = await robotsProbe.res.text();
  const blocksAiBots = /User-agent:\s*(GPTBot|PerplexityBot|ClaudeBot)[\s\S]{0,120}Disallow:\s*\//i.test(robotsTxt);

  let hasLlmsTxt = false;
  if (llmsProbe.ok && llmsProbe.res.status === 200) {
    const ct = (llmsProbe.res.headers.get('content-type') || '').toLowerCase();
    const body = await llmsProbe.res.text();
    hasLlmsTxt = !ct.includes('text/html') && !/<!doctype html/i.test(body.slice(0, 120)) && body.trim().length > 40;
  }

  const { links, images } = extractCandidates(html, res.url || parsed.href);
  const targets = [
    ...links.slice(0, 8).map((u) => ({ u, type: 'link' })),
    ...images.slice(0, 6).map((u) => ({ u, type: 'image' })),
  ];
  const resourceResults = await Promise.all(targets.map((t) => checkResource(t.u, t.type)));
  const broken = resourceResults.filter((r) => r.broken);

  const issues = [];
  let score = 100;

  if (res.status >= 400) {
    score -= 40;
    issues.push({ severity: 'critical', title: `Homepage returned HTTP ${res.status}`, detail: `GET ${parsed.href} failed with status ${res.status}`, fix: 'Inspect server logs, CDN origin status, and routing rules.' });
  }
  if (!ssl.ok) {
    score -= 25;
    issues.push({ severity: 'critical', title: 'SSL certificate missing or invalid', detail: ssl.error || 'Certificate expired or untrusted', fix: 'Issue and deploy a valid TLS certificate via Let’s Encrypt or Cloudflare.' });
  } else if (ssl.daysLeft !== null && ssl.daysLeft <= 21) {
    score -= 15;
    issues.push({ severity: 'high', title: `SSL certificate expires in ${ssl.daysLeft} days (${ssl.validTo})`, detail: `Issuer: ${ssl.issuer}`, fix: 'Renew certificate and verify auto-renewal cron before browsers block visitors.' });
  }
  if (!httpsRedirect) {
    score -= 6;
    issues.push({ severity: 'medium', title: 'HTTP does not force 301 redirect to HTTPS', detail: `http://${hostname}/ did not return a standard HTTPS redirect`, fix: 'Enable Always Use HTTPS at your reverse proxy or CDN edge.' });
  }
  if (mainProbe.ttfbMs > 1200) {
    score -= 12;
    issues.push({ severity: 'high', title: `Slow server response (TTFB ${mainProbe.ttfbMs}ms)`, detail: `Total load: ${totalMs}ms · HTML payload: ${sizeKb} KB`, fix: 'Enable edge caching / CDN and optimize server-side queries.' });
  } else if (mainProbe.ttfbMs > 600) {
    score -= 5;
    issues.push({ severity: 'low', title: `Response time can be improved (TTFB ${mainProbe.ttfbMs}ms)`, detail: 'Benchmark for high-converting sites is under 500ms', fix: 'Review page caching and third-party script latency.' });
  }
  if (broken.length > 0) {
    score -= Math.min(24, broken.length * 8);
    issues.push({
      severity: 'high',
      title: `${broken.length} broken link(s) or image(s) detected`,
      detail: broken.slice(0, 3).map((b) => `[${b.type}] ${b.url} (${b.note})`).join(' · '),
      fix: 'Replace or redirect broken URLs to protect UX and search rankings.',
    });
  }
  if (secScore < 50) {
    score -= 10;
    const missing = headers.filter((h) => !h.present).map((h) => h.name).join(', ');
    issues.push({ severity: 'medium', title: `Missing critical security headers (${secScore}/100)`, detail: `Missing: ${missing}`, fix: 'Inject HSTS, X-Frame-Options, X-Content-Type-Options, and CSP at the edge.' });
  }
  if (!hasViewport) {
    score -= 8;
    issues.push({ severity: 'medium', title: 'Missing mobile viewport meta tag', detail: 'Mobile browsers may render zoomed-out desktop layout', fix: 'Add <meta name="viewport" content="width=device-width, initial-scale=1.0">.' });
  }
  if (!title || !desc) {
    score -= 6;
    issues.push({ severity: 'medium', title: 'Incomplete SEO meta tags', detail: `Title: ${title.length} chars · Meta description: ${desc.length} chars`, fix: 'Add a concise <title> (30–60 chars) and meta description (80–160 chars).' });
  }
  if (schemaCount === 0 || !hasLlmsTxt || blocksAiBots) {
    score -= 6;
    issues.push({
      severity: 'low',
      title: 'AI Search Visibility (GEO) gap detected',
      detail: `JSON-LD schemas: ${schemaCount} · /llms.txt: ${hasLlmsTxt ? 'Present' : 'Missing'} · AI crawlers blocked: ${blocksAiBots ? 'Yes' : 'No'}`,
      fix: 'Add Organization/Product JSON-LD and /llms.txt so ChatGPT & Perplexity cite this site accurately.',
    });
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 78 ? 'B' : score >= 62 ? 'C' : score >= 45 ? 'D' : 'F';

  return {
    url: res.url || parsed.href,
    hostname,
    scannedAt,
    reachable: true,
    score,
    grade,
    ssl,
    performance: { status: res.status, ttfbMs: mainProbe.ttfbMs, totalMs, sizeKb },
    security: { score: secScore, headers, httpsRedirect },
    seoGeo: { title, hasViewport, schemaCount, hasLlmsTxt, blocksAiBots },
    resources: { checked: targets.length, brokenCount: broken.length, broken },
    issues,
  };
}

function esc(s = '') {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export function buildWhiteLabelReportHtml(results, agency = {}) {
  const agencyName = agency.name || 'Your Web Studio';
  const agencyContact = agency.contact || 'Monthly Website Care & Security Retainer';
  const monthLabel = new Date().toISOString().slice(0, 7);
  const avgScore = results.length ? Math.round(results.reduce((a, r) => a + r.score, 0) / results.length) : 0;
  const totalIssues = results.reduce((a, r) => a + (r.issues?.length || 0), 0);
  const totalBroken = results.reduce((a, r) => a + (r.resources?.brokenCount || 0), 0);

  const cards = results.map((r) => {
    const col = r.score >= 85 ? '#059669' : r.score >= 65 ? '#D97706' : '#DC2626';
    const issueRows = (r.issues || []).length
      ? r.issues.map((i) => `
          <div class="issue ${i.severity}">
            <div class="issue-t">[${i.severity.toUpperCase()}] ${esc(i.title)}</div>
            <div class="issue-d">${esc(i.detail)}</div>
            <div class="issue-f">Recommended action: ${esc(i.fix)}</div>
          </div>`).join('')
      : '<div class="ok-box">All core security, TLS, and link health checks passed.</div>';

    return `
      <section class="site-card">
        <div class="site-head">
          <div>
            <div class="site-host">${esc(r.hostname)}</div>
            <div class="site-url">${esc(r.url)}</div>
          </div>
          <div class="score-badge" style="color:${col};border-color:${col}33;background:${col}10">
            <span class="score-num">${r.score}</span><span class="score-grade">/ 100 · ${r.grade}</span>
          </div>
        </div>
        <div class="kpi-row">
          <div class="kpi"><span>SSL Certificate</span><strong>${r.ssl?.ok ? `Valid · ${r.ssl.daysLeft}d left` : 'Invalid / Missing'}</strong></div>
          <div class="kpi"><span>Response TTFB</span><strong>${r.performance.ttfbMs} ms (HTTP ${r.performance.status || 'ERR'})</strong></div>
          <div class="kpi"><span>Security Headers</span><strong>${r.security.score} / 100</strong></div>
          <div class="kpi"><span>Broken Links/Imgs</span><strong>${r.resources.brokenCount} / ${r.resources.checked}</strong></div>
        </div>
        <div class="issues-wrap">${issueRows}</div>
      </section>`;
  }).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>${esc(agencyName)} · ${esc(monthLabel)} Client Site Health Report</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif; color: #0F172A; background: #F8FAFC; padding: 36px 24px 60px; line-height: 1.6; }
  .doc { max-width: 900px; margin: 0 auto; background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 18px; padding: 40px 44px; }
  .top { display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; padding-bottom: 22px; border-bottom: 2px solid #0F172A; flex-wrap: wrap; }
  .eyebrow { font-size: 12px; font-weight: 700; letter-spacing: 0.1em; color: #0284C7; text-transform: uppercase; }
  h1 { font-size: 26px; font-weight: 800; margin-top: 6px; letter-spacing: -0.02em; }
  .sub { font-size: 14px; color: #475569; margin-top: 4px; }
  .print-btn { background: #0F172A; color: #FFFFFF; border: none; padding: 10px 18px; border-radius: 999px; font-size: 14px; font-weight: 600; cursor: pointer; }
  .summary-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin: 24px 0 28px; }
  .sum-box { background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 12px; padding: 15px; }
  .sum-box span { font-size: 12px; color: #64748B; display: block; }
  .sum-box strong { font-size: 24px; font-weight: 800; color: #0F172A; margin-top: 4px; display: block; }
  .site-card { border: 1px solid #E2E8F0; border-radius: 14px; padding: 22px; margin-bottom: 18px; break-inside: avoid; }
  .site-head { display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }
  .site-host { font-size: 19px; font-weight: 800; }
  .site-url { font-size: 13px; color: #64748B; }
  .score-badge { border: 1px solid; border-radius: 12px; padding: 7px 14px; font-weight: 800; }
  .score-num { font-size: 22px; }
  .score-grade { font-size: 13px; margin-left: 4px; }
  .kpi-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-top: 14px; }
  .kpi { background: #F8FAFC; border-radius: 10px; padding: 10px 12px; }
  .kpi span { font-size: 12px; color: #64748B; display: block; }
  .kpi strong { font-size: 13.5px; color: #0F172A; margin-top: 2px; display: block; }
  .issues-wrap { margin-top: 14px; display: flex; flex-direction: column; gap: 10px; }
  .issue { border-left: 4px solid #CBD5E1; background: #F8FAFC; padding: 11px 14px; border-radius: 0 10px 10px 0; }
  .issue.critical { border-left-color: #DC2626; background: #FEF2F2; }
  .issue.high { border-left-color: #EA580C; background: #FFF7ED; }
  .issue.medium { border-left-color: #D97706; background: #FFFBEB; }
  .issue.low { border-left-color: #0284C7; background: #F0F9FF; }
  .issue-t { font-size: 14px; font-weight: 700; }
  .issue-d { font-size: 13px; color: #475569; margin-top: 3px; word-break: break-all; }
  .issue-f { font-size: 13px; color: #0F172A; margin-top: 4px; font-weight: 600; }
  .ok-box { background: #ECFDF5; color: #065F46; padding: 12px 14px; border-radius: 10px; font-weight: 600; font-size: 14px; }
  .foot { margin-top: 26px; padding-top: 16px; border-top: 1px solid #E2E8F0; display: flex; justify-content: space-between; font-size: 13px; color: #64748B; flex-wrap: wrap; gap: 10px; }
  @media print { body { background: #FFFFFF; padding: 0; } .doc { border: none; padding: 0; } .print-btn { display: none; } }
</style>
</head>
<body>
  <article class="doc">
    <header class="top">
      <div>
        <div class="eyebrow">MONTHLY SITE HEALTH &amp; SECURITY REPORT · ${esc(monthLabel)}</div>
        <h1>${esc(agencyName)}</h1>
        <div class="sub">Audited ${new Date().toUTCString()} · ${results.length} client site(s) inspected</div>
      </div>
      <button class="print-btn" onclick="window.print()">Print / Save PDF</button>
    </header>
    <section class="summary-grid">
      <div class="sum-box"><span>Sites Audited</span><strong>${results.length}</strong></div>
      <div class="sum-box"><span>Avg Health Score</span><strong>${avgScore} / 100</strong></div>
      <div class="sum-box"><span>Findings</span><strong>${totalIssues}</strong></div>
      <div class="sum-box"><span>Broken Assets</span><strong>${totalBroken}</strong></div>
    </section>
    ${cards}
    <footer class="foot">
      <div>Prepared by ${esc(agencyName)}</div>
      <div>${esc(agencyContact)}</div>
    </footer>
  </article>
</body>
</html>`;
}
