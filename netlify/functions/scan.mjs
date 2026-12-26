// Netlify Function: POST /.netlify/functions/scan (mapped from /api/scan)
import { scanSite, buildWhiteLabelReportHtml } from '../../lib/scanner.mjs';

export default async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' } });
  }
  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method not allowed' }), { status: 405, headers: { 'Content-Type': 'application/json' } });
  }
  try {
    const payload = await req.json();
    const urls = (Array.isArray(payload.urls) ? payload.urls : []).map((u) => String(u).trim()).filter(Boolean).slice(0, 5);
    if (!urls.length) return new Response(JSON.stringify({ error: 'Please provide at least one URL' }), { status: 400, headers: { 'Content-Type': 'application/json' } });
    const results = await Promise.all(urls.map((u) => scanSite(u)));
    const reportId = 'SG-' + new Date().toISOString().replace(/[-:T.Z]/g, '').slice(0, 14);
    const reportHtml = buildWhiteLabelReportHtml(results, payload.agency || {});
    return new Response(JSON.stringify({ reportId, reportHtml, results }), {
      status: 200,
      headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' },
    });
  } catch (err) {
    return new Response(JSON.stringify({ error: String(err?.message || err) }), { status: 400, headers: { 'Content-Type': 'application/json' } });
  }
};
