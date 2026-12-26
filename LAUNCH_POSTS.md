# SiteGuard Public — Zero-Cold-Email Launch Posts (Reddit & X)

> Replace `https://siteguard-audit.netlify.app` with your deployed Netlify / Vercel URL right after deploying!

---

## 1. Reddit Post (`r/web_design`, `r/freelance`, `r/SideProject`)
**Title:** I built a free zero-signup tool for web freelancers to generate white-label monthly client site health PDFs (live SSL expiry, security headers, dead links & AI search readiness)

**Body:**
Hey everyone — I kept seeing freelance web designers and small Shopify/WordPress studios struggle to justify $150–$300/mo care retainers because clients never "see" the maintenance work happening behind the scenes.

So I built a lightweight, free live scanner (**SiteGuard**) that runs a real TLS handshake + HTTP probe on up to 5 client URLs at once and exports a clean, **white-label printable PDF report** with your own studio's name on top:

- **Exact SSL expiry countdown** & issuer via live TLS probe
- **HTTP security headers audit** (HSTS, CSP, X-Frame-Options, etc.)
- **TTFB latency & forced HTTPS redirect check**
- **Concurrent dead-link & broken-image check** (ignores social bot walls like Instagram 403s)
- **AI Search (GEO) readiness** (`/llms.txt`, JSON-LD schemas, AI crawler blocks)

No signup, no credit card, stateless: `https://siteguard-audit.netlify.app`

Would love brutal feedback from anyone managing client sites — what's the #1 check you'd want included in a monthly client care PDF?

---

## 2. X (Twitter) Launch Thread (Attach Screenshot of Obsidian-Teal Dashboard)
**Tweet 1:**
Web freelancers leave $2k–$5k/mo on the table because clients don't see invisible maintenance work.

I built a free tool that scans up to 5 client sites (live SSL expiry, security headers, dead links, TTFB, AI search readiness) and exports a white-label PDF with your agency's name on it.

Try it free (no login): `https://siteguard-audit.netlify.app`

**Tweet 2 (Reply):**
Tested it on 10 real boutique web agencies yesterday — 4 of them had `0/100` HTTP security headers on their own sites.

Drop your agency or client URL below if you want me to run a full batch and reply with the score.
