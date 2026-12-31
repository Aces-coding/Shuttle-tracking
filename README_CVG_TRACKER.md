# Vohnt — CVG Bus Shuttle Interior Cleaning Tracker

Mobile-first, password-protected web app for tracking interior cleaning across the **25-bus CVG shuttle fleet** (14 **Longterm** + 11 **Employee**), with **Quarter (`Q1–Q4`)** and **Weekly** totals, **one-tap Complete/Undo**, **auto-dated photo uploads**, **per-photo comments**, **revocable read-only share links**, and **Quarter/Week CSV exports** for invoicing.

---

## Why HTML/JS + Pure Python Instead of Pre-Alpha Blood?

You originally asked for **Blood** code. As of December 2026, the **Blood** programming language (`anomalyco/blood`, v0.0.25–v0.0.26) is **early pre-alpha** — it has no backward compatibility before 1.0, known ownership-checker gaps, unaudited crypto/TLS, no browser DOM UI runtime, and explicitly warns against real business/production data.

To give you something safe and usable on your phone **today**:
- The live app runs in **vanilla HTML/CSS/JS + pure Python 3 stdlib** (`server.py`, zero third-party packages).
- A documented reference module lives in **`blood_experiment/tracker_core.blood`** showing how Blood's typed effects (`needs`), refinement types (`Percent`), and built-in tests map to this tracker. It is **experimental reference only** (blocked from public web access by the server firewall).

---

## Fleet Pre-Loaded (Fresh Baseline)

All **25 buses** from your **"Vohnt - CVG Bus Shuttle Interior Cleaning Q4"** sheet are pre-loaded with **Bus #**, **Group (`Longterm` / `Employee`)**, **Model**, **Year**, **License Plate #**, and editable **Priority** (`Lowest`, `Alternate`, `Highest`):
- **Longterm (14 buses):** `#50–#63`
- **Employee (11 buses):** `#11–#13`, `#16–#23`
- **Fresh start applied:** **25 Total · 0 Complete · 25 Remaining**, with blank notes and **no prior cleaning dates or old Q4 statuses carried over**.

> **Quick note on duplicate plates from the original sheet:**
> Two plate numbers appear on two buses each (`KD6506` on **#11 & #12**, and `F2G639` on **#16 & #17**). Both were kept exactly as printed on your sheet so you can double-check them on site and tap **Edit** to update if needed.

---

## Step-by-Step: Upload to GitHub & Deploy on Railway (HTTPS on Your Phone)

1. **Create a Private GitHub repository:**
   - Go to GitHub → **New repository** → name it e.g. `cvg-shuttle-tracker` → choose **Private**.
   - Unzip `cvg_shuttle_tracker.zip` and upload all files directly to the root of the repo (`server.py`, `index.html`, `styles.css`, `app.js`, `manifest.json`, `Procfile`, `railway.json`, `runtime.txt`, `requirements.txt`, `.gitignore`, `.env.example`, `README_CVG_TRACKER.md`, `blood_experiment/`).
2. **Deploy on Railway:**
   - Go to Railway → **New Project** → **Deploy from GitHub repo** → pick your `cvg-shuttle-tracker` repo.
   - Railway automatically detects `railway.json` + `Procfile` and starts `python3 server.py` with `/api/health` healthcheck.
3. **Add a Persistent Volume (Important so photos never wipe on redeploy!):**
   - In your Railway service → **Volumes** → **Add Volume** → Mount Path: **`/app/data`**.
4. **Set Environment Variables (Variables tab):**
   - `ADMIN_PASSWORD` = *(pick a strong password only you know)*
   - `VIEWER_PASSWORD` = *(optional separate read-only password for CVG/Vohnt contacts)*
   - `DATA_DIR` = `/app/data`
   - `FORCE_HTTPS_COOKIES` = `true`
   - `TRUST_PROXY` = `true`
   - `ALLOWED_IPS` = *(leave blank so you can open it from any phone/cell network)*
5. **Generate Domain & Open on Your Phone:**
   - Railway → **Settings → Networking → Generate Domain**.
   - Open that `https://...up.railway.app` link on your phone, tap your browser menu → **Add to Home Screen**.
   - Sign in with your **Admin** password. Tap **Share Link** to create or revoke a **read-only Viewer link** anytime for CVG/Vohnt.

---

## Local Test on Windows PowerShell

```powershell
cd path\to\cvg_shuttle_tracker
$env:ADMIN_PASSWORD="YourStrongAdminPassword"
$env:VIEWER_PASSWORD="YourViewerPassword"
python server.py
```
Open `http://127.0.0.1:8080` in your browser. *(No Cloudflare quick tunnel needed — use Railway above for safe HTTPS sharing.)*

**Windows Defender Firewall Note:** When testing locally (`127.0.0.1`), Windows Firewall does not expose your PC to the internet. If you pass `--lan` on home Wi-Fi, only allow Python on **Private networks** (never Public networks).

---

## Security & Firewall Controls Built Into `server.py`

- **Password-only login (no username field):** Admin & optional Read-Only Viewer roles; zero hardcoded passwords in code.
- **PBKDF2-SHA256 hashing + `hmac.compare_digest`:** Salted password verification and constant-time comparison.
- **Hardened session cookies:** Salted SHA-256 hashed server-side session tokens, `HttpOnly`, `SameSite=Strict`, `Secure` on HTTPS, 7-day sliding expiration, instant logout.
- **Revocable share links (`/share/<token>`):** Read-only Viewer access; revoking immediately logs out active share sessions (`401`).
- **Strict static-file allowlist:** Only `/`, `/styles.css`, `/app.js`, `/manifest.json` are served publicly. Direct requests to `server.py`, `*.py`, `*.json`, `*.blood`, `*.md`, `data/`, dotfiles (`.env`), or `..` traversal return `403`.
- **Upload firewall:** 8 MB cap, real **magic-byte verification** (JPEG, PNG, WebP only — rejects disguised HTML/SVG/JS scripts with `400`), random UUID filenames, authenticated serving via `/api/photos/<uuid>`.
- **Brute-force lockout:** 5 failed login attempts lock out the IP for 10 minutes (`429 Too Many Requests` + `Retry-After`).
- **Strict headers:** `Content-Security-Policy` (no unsafe inline scripts/styles), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API/photo responses.

---

## Automated Security & Bug-Check Results

Verified on Python 3.11.2 + Node v18.20.4 before packaging:
- **Syntax & Static Scans:** `py_compile` passed on `server.py`; `node --check` passed on `app.js`; zero hardcoded passwords, API keys, or private IPs.
- **Quarter & Week Math:** Confirmed `Q1` (Jan–Mar), `Q2` (Apr–Jun), `Q3` (Jul–Sep), `Q4` (Oct–Dec), year rollover (`Dec 31, 2026 -> Jan 1, 2027` switching `2026-Q4 -> 2027-Q1` while preserving shared Mon `2026-12-28` week), DST noon-local date safety, and full **per-quarter isolation** (marking Bus #50 Complete in `2026-Q4` leaves `2027-Q1` at `0 Complete`).
- **XSS & CSV Safety:** Verified HTML escaping (`<script>` neutralized) and spreadsheet formula-injection neutralization (`=`, `+`, `-`, `@`).
- **Live Fleet Baseline:** Confirmed exact **25 buses** (14 Longterm, 11 Employee), **0 Complete**, **25 Remaining**, blank notes.
- **Firewall & Auth Tests:**
  - `GET /api/health` returns minimal `200 {"ok": true}`.
  - Unauthenticated `/api/state`, `/api/photos/*`, `/api/export/json` return `401`.
  - Probes for `/server.py`, `/data/db.json`, `/../etc/passwd`, `/.env`, `/blood_experiment/tracker_core.blood`, `/README_CVG_TRACKER.md`, `/railway.json` all return `403`.
  - Disguised `<script>` payload uploaded as `image/jpeg` rejected with `400`.
  - Brute-force test triggered `429` lockout on the 5th failed attempt and held lockout on the 6th.
  - Read-Only Viewer allowed reads (`200`) and blocked on all 10 mutating/export endpoints (`403`).
  - Share link created Viewer session (`302 -> 200`), and revoking invalidated both the session and link immediately (`401`).
- **False-positive audit check caught:** Our static regex `on[a-z]+=` flagged the word `Content=` inside an HTML meta tag or non-handler text — verified zero inline event handlers (`onclick=`, `onload=`, etc.), zero inline `<script>`, and zero inline `style=` attributes exist in `index.html`.
