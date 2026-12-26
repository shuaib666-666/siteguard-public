// Vercel Node Serverless Function: POST /api/scan
import { scanSite, buildWhiteLabelReportHtml } from '../lib/scanner.mjs';

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  try {
    const payload = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const urls = (Array.isArray(payload.urls) ? payload.urls : [])
      .map((u) => String(u).trim())
      .filter(Boolean)
      .slice(0, 5);
    if (!urls.length) return res.status(400).json({ error: 'Please provide at least one URL' });

    const results = await Promise.all(urls.map((u) => scanSite(u)));
    const reportId = 'SG-' + new Date().toISOString().replace(/[-:T.Z]/g, '').slice(0, 14);
    const reportHtml = buildWhiteLabelReportHtml(results, payload.agency || {});
    return res.status(200).json({ reportId, reportHtml, results });
  } catch (err) {
    return res.status(400).json({ error: String(err?.message || err) });
  }
}
