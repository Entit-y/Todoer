# Todoer Dual-Mode Deployment — Implementation Specification

**Status:** planning document only. No application code has been changed.
**Repository state:** `66ccad8` (`auth: add WebAuthn passkeys with passkey sign-in`).
**Audience:** an implementation agent with no prior context.
**Goal:** one codebase, one set of images, two runtime modes:

1. **Online** — the current production behaviour: nginx-proxy + Let’s Encrypt, Brevo SMTP, Google OAuth, Discord webhooks, CDN assets.
2. **Offline** — no internet at runtime: local SMTP inbox, local Discord-compatible webhook sink for 2FA and VDP, local Google-compatible IdP, local assets, and loopback-only ports.

The application is intentionally vulnerable. **Do not fix the intentional vulnerabilities listed in §1.3.** This specification changes deployment plumbing only.

Line numbers refer to commit `66ccad8`. If the file has moved, locate the code by the quoted function or route name; the names are stable.

---

## 0. How to Use This Document

Implement the changes in the order in §4. Every phase is independently deployable and defaults to the current online behaviour. Before starting:

1. Read §1 (invariants) and §3 (configuration model) completely.
2. Back up `.env`, `docker-compose.override.yml`, `todoer.db`, `uploads/`, and the support database/volume.
3. Run `git status`; do not overwrite user work in `.env` or `docker-compose.override.yml`.
4. After each phase, run the relevant checks in §8.

The “one-shot” path is:

- Phase 1–3: make the app configurable without changing defaults.
- Phase 4–5: keep online Compose and assets working.
- Phase 6–7: add the offline stack.
- Phase 8: installer, docs, and CI.
- §8–§9: verify and roll back if needed.

---

## 1. Invariants

These rules override convenience. If a proposed change conflicts with one, stop and re-read this section.

### 1.1 One codebase, no fork

- Online and offline must run the same `server.js`, `admin/server.js`, and `support/server.js`.
- They must use the same application images. Mode differences come from environment variables, Compose services, and local service containers only.
- Do not create `server.offline.js`, an `offline/` branch, or a separate image with patched business logic.
- Do not add mode checks to business logic beyond the explicit configuration gates in this document (mail transport, URL selection, cookie security, DB/uploads paths, webhook HTTP relaxation if ever enabled).

### 1.2 Online is the default

- If `DEPLOYMENT_MODE` is unset, the app behaves as `online`.
- If a new environment variable is unset, its default must reproduce the current behaviour.
- Existing `.env`, `docker-compose.override.yml`, and `docker compose up -d --build` must continue to work.
- Existing database files must open without migration beyond additive changes.
- Existing email, OAuth, 2FA, VDP, support, admin, passkey, feed, file, and workspace behaviour must not change in online mode.

### 1.3 Do not fix intentional vulnerabilities

The following are deliberate and must remain reachable and unchanged in both modes:

- Distinct username/email enumeration in registration, login, and password reset.
- Raw username and `time_format` XSS sinks in feed/task rendering.
- Webhook change without re-authentication.
- Predictable password-reset tokens: `base64(userId:timestamp)`, no randomness, no expiry, old tokens not invalidated.
- Password-reset email delivered to the **original user-supplied address**, not the normalized DB address.
- Google OAuth state handling flaws, including the `/oauth-error` `postMessage` gadget and the error redirect forwarding `code`.
- First-party OAuth redirect-URI prefix validation and body-supplied `redirect_uri` override.
- 2FA prototype-chain lookup bypass (`pending2faCodes[code]` truthiness gate) and plaintext OTP logging to `sms_log`/console.
- Passkey login challenge handling, including accepting the client-supplied challenge.
- Admin default credentials (`Entityy` / `followmeonX:@entit_yy`), reflected login XSS, and hard-coded JWT/admin secrets.
- CORS reflection (`origin: true, credentials: true`) and internal-IP WebSocket trust.
- File download IDOR: `GET /api/files/:id/download` looks up files by the client-supplied ID only; any authenticated user can download any personal or workspace file.
- Any other `// VULNERABLE:` comment in the source.

If a deployment change makes one of these unreachable by accident, that is a regression. Fix the deployment, not the vulnerability.

### 1.4 Fail open online, fail loudly offline

- Online mode must not require new secrets or services to boot. The app already boots with no environment variables; keep that property.
- Offline mode may fail fast when a required local service is missing, because a half-working offline stack is worse than a clear error.
- Never silently fall back from offline to an internet service. If `DEPLOYMENT_MODE=offline` and the mail/OAuth/webhook configuration is wrong, log a clear error and fail the send/login rather than contacting the internet.

### 1.5 No destructive migration

- No schema changes are required for this plan.
- The only data mutation is an idempotent support-status component URL refresh (§5.2). Back up the support DB first.
- Do not rewrite `users.webhook_url`, `settings`, uploaded file paths, or OAuth rows automatically. Document manual migration instead.

---

## 2. Architecture

### 2.1 Online (unchanged topology)

```
browser
  │  80/443
  ▼
nginx-proxy + acme-companion
  ├── app:3000       (public + API + WS)
  ├── admin:3001     (admin UI/API/SSE; WS relay to app)
  └── support:3002   (support UI/API; OAuth client of app)
        │
        ├── Brevo SMTP (smtp-relay.brevo.com:587)
        ├── Google OAuth (accounts.google.com / oauth2.googleapis.com)
        └── Discord webhooks (discord.com)
```

Only the proxy publishes 80/443. App/admin/support remain `expose`-only. The proxy and ACME services stay in the base Compose project so the default `docker compose up` keeps working.

### 2.2 Offline (additive, separate Compose project)

```
browser (host loopback only by default)
  │  127.0.0.1:3000 / 3001 / 3002 / 8025 / 5556 / 8088
  ▼
todoer-offline project (no nginx-proxy, no ACME)
  ├── app:3000
  │     ├── mailpit:1025 (SMTP)
  │     ├── dex:5556 (Google-compatible OAuth)
  │     └── webhook-sink:443 (TLS, DNS extra_hosts discord.com → 172.30.0.10)
  ├── admin:3001  ──WS relay──► app:3000
  ├── support:3002 ──OAuth───► app:3000 (public browser URL) + app:3000 (server-side)
  ├── mailpit UI:8025
  ├── dex UI:5556
  └── webhook-sink UI:8088
```

The offline project uses its own data directory (`./offline-data`), its own named volumes, its own container names, and its own Compose project name. It can coexist with an online deployment on the same Docker host without sharing databases or ports (except the deliberately chosen loopback ports).

### 2.3 URL split (critical)

Offline browsers use `localhost`; containers use service names. One URL cannot serve both roles. Every component therefore has:

- a **public/browser-facing URL** (used in redirects, links, cookies, CSP);
- an **internal/server-to-server URL** (used by `fetch` from inside a container).

The app’s browser-facing Google authorization URL is public. Its token and userinfo calls are server-side and use internal URLs with Dex.

---

## 3. Configuration Model

### 3.1 Precedence and loading

- Docker Compose reads `.env` for interpolation, then passes only the variables listed in `environment:` to containers.
- `.env` is **not** loaded automatically by `node server.js`. For bare-metal runs use `node --env-file=.env server.js` (Node ≥20.6) or export the variables.
- `.env.offline` is the offline stack’s env file, used with `docker compose --env-file .env.offline -f docker-compose.offline.yml ...`.
- Never commit `.env` or `.env.offline`; both contain secrets. Commit only `.env.example` and `.env.offline.example`.
- New variables are additive. Missing values must fall back to the current hard-coded values.

### 3.2 Core variables

| Variable | Default | Used by | Meaning |
|---|---|---|---|
| `DEPLOYMENT_MODE` | `online` | app, support, installer | `online` or `offline`. Only for validation and explicit offline-only relaxation. |
| `APP_URL` | unset (app falls back to request host for passkeys; links become invalid) | app, support, compose | Public browser origin, no trailing slash. `https://todoer.site` online; `http://localhost:3000` offline. |
| `APP_INTERNAL_URL` | `APP_URL` | support (as `TODOER_APP_INTERNAL_URL`) | Server-to-server app origin. Offline `http://app:3000`. Reserved for future app-internal calls. |
| `SUPPORT_URL` | `''` in app; `http://localhost:3002` in support | app, support | Public support origin. Also the first-party OAuth redirect base in app. |
| `SUPPORT_INTERNAL_URL` | `SUPPORT_URL` | support | Server-to-server support origin used by status probes. Offline `http://localhost:3002`. |
| `DB_PATH` | app `./todoer.db`; admin `/app/todoer.db` | app, admin | SQLite file. Offline `/app/data/todoer.db`. |
| `UPLOADS_DIR` | `<app dir>/uploads`; admin `/app/uploads` | app, admin | Upload root. Offline `/app/uploads`. |
| `PORT` | `3000` / `3001` / `3002` | app/admin/support | Unchanged. |
| `NODE_ENV` | unset | all | Compose sets `production`. Offline also sets `production`; support cookie is overridden separately. |

`APP_INTERNAL_URL` is not currently read by the app. It exists so the support service can be configured with one obvious name and so future server-side app callers have a canonical value. The support service reads `TODOER_APP_INTERNAL_URL`; Compose maps `APP_INTERNAL_URL` to it in the online file and sets it explicitly offline.

### 3.3 Mail variables

| Variable | Default | Meaning |
|---|---|---|
| `MAIL_TRANSPORT` | `smtp` | `smtp` or `webhook`. |
| `MAIL_FROM` | `BREVO_FROM` | Envelope/header sender. If it contains `<...>`, used verbatim; otherwise formatted as `"Todoer" <address>`. |
| `SMTP_HOST` | `smtp-relay.brevo.com` | SMTP host. Offline `mailpit`. |
| `SMTP_PORT` | `587` | SMTP port. Offline `1025`. |
| `SMTP_SECURE` | `false` | Implicit TLS. Offline `false`. |
| `SMTP_USER` | `BREVO_USER` | SMTP username. Offline empty. |
| `SMTP_PASS` | `BREVO_KEY` | SMTP password. Offline empty. |
| `SMTP_REQUIRE_TLS` | `false` | Force STARTTLS. Only set when `true`. |
| `SMTP_TLS_REJECT_UNAUTHORIZED` | unset (Node default true) | Only set when explicitly provided. |
| `SMTP_CONNECTION_TIMEOUT_MS` | unset (nodemailer default) | Only set when provided. |
| `SMTP_GREETING_TIMEOUT_MS` | unset (nodemailer default) | Only set when provided. |
| `SMTP_SOCKET_TIMEOUT_MS` | unset (nodemailer default) | Only set when provided. |
| `MAIL_WEBHOOK_URL` | unset | Required when `MAIL_TRANSPORT=webhook`. Offline `http://webhook-sink:8080/mail`. |
| `MAIL_WEBHOOK_TOKEN` | unset | Optional `Authorization: Bearer` token. |
| `MAIL_WEBHOOK_TIMEOUT_MS` | `10000` | Webhook request timeout. |

`BREVO_*` remain supported and are the fallbacks. Do not remove them.

### 3.4 Google/OAuth variables

| Variable | Default | Meaning |
|---|---|---|
| `GOOGLE_CLIENT_ID` | unset | OAuth client ID. Offline `todoer-offline`. |
| `GOOGLE_CLIENT_SECRET` | unset | OAuth client secret. Offline `todoer-offline-secret`. |
| `GOOGLE_REDIRECT_URI` | unset | Public callback URL. Offline `http://localhost:3000/auth/oauth/callback`. |
| `GOOGLE_AUTH_URL` | `https://accounts.google.com/o/oauth2/v2/auth` | Browser authorization endpoint. Offline `http://localhost:5556/dex/auth`. |
| `GOOGLE_TOKEN_URL` | `https://oauth2.googleapis.com/token` | Server-side token endpoint. Offline `http://dex:5556/dex/token`. |
| `GOOGLE_USERINFO_URL` | `https://www.googleapis.com/oauth2/v3/userinfo` | Server-side userinfo endpoint. Offline `http://dex:5556/dex/userinfo`. |

Online must use HTTPS for `GOOGLE_TOKEN_URL` and `GOOGLE_USERINFO_URL`. Offline may use HTTP only for Dex inside the Docker network. Do not enforce this at startup in a way that prevents the app from booting with no OAuth configuration.

### 3.5 Support variables

| Variable | Default | Meaning |
|---|---|---|
| `TODOER_APP_URL` | `APP_URL`, then `http://localhost:3000` | Public app origin for browser redirects, links, CSP, and display. |
| `TODOER_APP_INTERNAL_URL` | `TODOER_APP_URL` | Server-side app origin for `/oauth/token`, `/oauth/userinfo`, and status checks. |
| `SUPPORT_URL` | `http://localhost:3002` | Public support origin; also the OAuth `redirect_uri` base. |
| `SUPPORT_INTERNAL_URL` | `SUPPORT_URL` | Support self-probe origin. |
| `SUPPORT_COOKIE_SECURE` | `NODE_ENV === 'production'` | Explicit override for the session cookie’s `Secure` flag. Offline `false`. |
| `SESSION_SECRET` | random per boot | Must be set in Compose; otherwise sessions die on restart. |

### 3.6 Admin variables

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `3001` | Unchanged. |
| `DB_PATH` | `/app/todoer.db` | Main app SQLite file. Offline `/app/data/todoer.db`. |
| `UPLOADS_DIR` | `/app/uploads` | Upload root used by the destructive reset endpoint. Offline `/app/uploads`. |
| `MAIN_APP_WS` | `ws://app:3000` | Main app WebSocket relay. |
| `RELAY_COOKIE` | empty | Optional JWT cookie for the relay when the peer IP is not trusted. |
| `ADMIN_USERNAME` | `Entityy` | Intentional default; do not change in code. |
| `ADMIN_PASSWORD` | `followmeonX:@entit_yy` | Intentional default; do not change in code. |

### 3.7 Offline-only variables

| Variable | Default | Meaning |
|---|---|---|
| `OFFLINE_BIND` | `127.0.0.1` | Host interface for published ports. `0.0.0.0` requires explicit opt-in and a warning. |
| `OFFLINE_SUBNET` | `172.30.0.0/24` | Offline Docker network. Keep it in `172.16.0.0/12` so the app’s existing WS internal-IP trust works. |
| `OFFLINE_SINK_IP` | `172.30.0.10` | Static IP of `webhook-sink`; also the `discord.com` extra-host target. |
| `APP_PORT` | `3000` | Host port for app. Changing it requires updating Dex redirect URIs and `APP_URL`. |
| `ADMIN_PORT` | `3001` | Host port for admin. |
| `SUPPORT_PORT` | `3002` | Host port for support. |
| `MAILPIT_UI_PORT` | `8025` | Host port for Mailpit UI. |
| `DEX_PORT` | `5556` | Host port for Dex. |
| `SINK_UI_PORT` | `8088` | Host port for the webhook sink inbox. |
| `SUPPORT_SESSION_SECRET` | placeholder | Generated by `offline-up.sh`/`setup.py`. |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | intentional defaults | Keep defaults to preserve the vulnerability; change for LAN exposure. |

### 3.8 Default-behaviour guarantee

For every variable in §3.2–§3.6, the default must produce byte-for-byte-equivalent online behaviour at the integration boundary:

- same Brevo host/port/auth/from;
- same Google URLs;
- same support public URL and cookie security;
- same admin DB path and reset upload path;
- same app DB path and uploads path;
- same redirects, cookie names, and session semantics;
- same HTTP status codes and error strings on mail/OAuth failures.

If a default cannot reproduce current behaviour, the change is wrong. The only deliberate online behaviour changes are bug fixes that make an already-intended feature reachable: passing `SUPPORT_URL` to the app and correcting support’s app URL. Call these out in the change log (§9.1).

---

## 4. Implementation Order

Each step is a shippable checkpoint. Do not combine phases across a production deploy.

| Phase | Change | Ship gate |
|---|---|---|
| 0 | Baseline capture and backups | `git status` clean except this doc; DB/support/uploads backed up; `docker compose config` captured. |
| 1 | `lib/mailer.js` + app mail/DB/uploads/Google env | Online registration/reset/invite/verification still work; app boots with no env. |
| 2 | Support URL split, cookie override, status upsert | Online support OAuth and status page still work; offline-capable URLs configurable. |
| 3 | Admin DB/uploads paths | Online admin stats/reset still work; local admin can point at a DB. |
| 4 | Online Compose parameterisation | `docker compose up -d --build` with existing `.env` + override starts the same stack. |
| 5 | Vendored assets | No runtime CDN requests; pages render. |
| 6 | Dockerfiles, lockfiles, air-gap bundle | All four images build reproducibly; bundle loads on a clean host. |
| 7 | Offline services + Compose + scripts | Offline stack boots with no WAN; E2E matrix passes. |
| 8 | Installer, env examples, README, CI | Online installer unchanged; offline installer works; docs reviewed. |
| 9 | Verification, rollout, rollback rehearsal | §8 and §11 complete; rollback tested. |

Implementation notes:

- Keep each phase in its own commit so it can be reverted independently.
- Never commit `.env`, `.env.offline`, `docker-compose.override.yml`, `offline-data/`, generated certificates, or image tarballs.
- Run `node --check` on every edited JavaScript file after each phase.
- After Phase 4, run `docker compose config` and diff it against the baseline. Only the expected environment keys may change.

---

## 5. Detailed Changes

### 5.1 Phase 1a — mail transport adapter

Create `lib/mailer.js`. It is the only place that knows about SMTP, Brevo, or the mail webhook. The rest of the app calls `sendMail({ to, subject, html, text, kind })`.

Requirements:

- Default `MAIL_TRANSPORT=smtp` reproduces the current Brevo configuration exactly.
- `MAIL_FROM` falls back to `BREVO_FROM`; `SMTP_USER` falls back to `BREVO_USER`; `SMTP_PASS` falls back to `BREVO_KEY`.
- `from` is formatted exactly as the current call sites: `"Todoer" <address>`, unless the configured value already contains angle brackets.
- The original `to` value is passed through untouched. Do not normalize, validate, or replace it. This preserves the password-reset homograph behaviour.
- Timeouts are set only when the corresponding env var is present, so online nodemailer defaults do not change.
- The SMTP transport is created lazily on first send, so the app still boots with no mail configuration.
- The webhook transport sends a JSON body containing `to`, `from`, `subject`, `html`, `text`, `kind`, `envelope.to`, `envelope.from`, and `receivedAt`.
- In `online` mode, a webhook URL must be `https:`. In `offline` mode, `http:` is allowed only for the local sink. Reject all other schemes.
- Never log the mail body, verification code, reset token, or webhook token.

```js
'use strict';

const nodemailer = require('nodemailer');

const bool = (value, fallback = false) => {
  if (value === undefined) return fallback;
  return /^(1|true|yes|on)$/i.test(String(value));
};

const int = (value, fallback) => {
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
};

const MODE = (process.env.DEPLOYMENT_MODE || 'online').toLowerCase();
const TRANSPORT = (process.env.MAIL_TRANSPORT || 'smtp').toLowerCase();
const FROM_ADDRESS = process.env.MAIL_FROM || process.env.BREVO_FROM || 'noreply@localhost';
const FROM = /<[^>]+>/.test(FROM_ADDRESS) ? FROM_ADDRESS : `"Todoer" <${FROM_ADDRESS}>`;

let smtpTransport = null;

function getSmtpTransport() {
  if (smtpTransport) return smtpTransport;

  const options = {
    host: process.env.SMTP_HOST || 'smtp-relay.brevo.com',
    port: int(process.env.SMTP_PORT, 587),
    secure: bool(process.env.SMTP_SECURE, false)
  };

  const user = process.env.SMTP_USER || process.env.BREVO_USER;
  const pass = process.env.SMTP_PASS || process.env.BREVO_KEY;
  if (user || pass) options.auth = { user, pass };

  if (bool(process.env.SMTP_REQUIRE_TLS, false)) options.requireTLS = true;
  if (process.env.SMTP_TLS_REJECT_UNAUTHORIZED !== undefined) {
    options.tls = { rejectUnauthorized: bool(process.env.SMTP_TLS_REJECT_UNAUTHORIZED, true) };
  }
  if (process.env.SMTP_CONNECTION_TIMEOUT_MS !== undefined) {
    options.connectionTimeout = int(process.env.SMTP_CONNECTION_TIMEOUT_MS, 10000);
  }
  if (process.env.SMTP_GREETING_TIMEOUT_MS !== undefined) {
    options.greetingTimeout = int(process.env.SMTP_GREETING_TIMEOUT_MS, 10000);
  }
  if (process.env.SMTP_SOCKET_TIMEOUT_MS !== undefined) {
    options.socketTimeout = int(process.env.SMTP_SOCKET_TIMEOUT_MS, 15000);
  }

  smtpTransport = nodemailer.createTransport(options);
  return smtpTransport;
}

async function sendViaWebhook({ to, subject, html, text, kind }) {
  const url = process.env.MAIL_WEBHOOK_URL;
  if (!url) throw new Error('MAIL_WEBHOOK_URL is required when MAIL_TRANSPORT=webhook');

  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('MAIL_WEBHOOK_URL is not a valid URL');
  }
  if (parsed.protocol !== 'https:' && !(MODE === 'offline' && parsed.protocol === 'http:')) {
    throw new Error('MAIL_WEBHOOK_URL must use https:// (http:// is allowed only in offline mode)');
  }

  const headers = { 'Content-Type': 'application/json' };
  if (process.env.MAIL_WEBHOOK_TOKEN) {
    headers.Authorization = `Bearer ${process.env.MAIL_WEBHOOK_TOKEN}`;
  }

  const response = await fetch(url, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      kind: kind || 'transactional',
      to,
      from: FROM,
      subject,
      html: html || '',
      text: text || '',
      envelope: { to, from: FROM },
      receivedAt: new Date().toISOString()
    }),
    signal: AbortSignal.timeout(int(process.env.MAIL_WEBHOOK_TIMEOUT_MS, 10000))
  });

  if (!response.ok) {
    throw new Error(`Mail webhook returned HTTP ${response.status}`);
  }
  return { messageId: `webhook-${Date.now()}`, response: `HTTP ${response.status}` };
}

async function sendMail({ to, subject, html, text, kind }) {
  if (TRANSPORT === 'webhook') {
    return sendViaWebhook({ to, subject, html, text, kind });
  }
  if (TRANSPORT !== 'smtp') {
    throw new Error(`Unsupported MAIL_TRANSPORT: ${TRANSPORT}`);
  }
  return getSmtpTransport().sendMail({
    from: FROM,
    to,
    subject,
    html,
    text
  });
}

module.exports = { sendMail };
```

Do not export `FROM` or the transport. Do not add a test-only injection point that business code can reach.

### 5.2 Phase 1b — main app changes

#### 5.2.1 Requires and constants

At the top of `server.js`:

- Remove `const nodemailer = require('nodemailer');` and add `const mailer = require('./lib/mailer');`.
- Add:

```js
const DEPLOYMENT_MODE = (process.env.DEPLOYMENT_MODE || 'online').toLowerCase();
const DB_PATH = path.resolve(process.env.DB_PATH || './todoer.db');
const UPLOADS_DIR = path.resolve(process.env.UPLOADS_DIR || path.join(__dirname, 'uploads'));

const GOOGLE_AUTH_URL = process.env.GOOGLE_AUTH_URL || 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_URL = process.env.GOOGLE_TOKEN_URL || 'https://oauth2.googleapis.com/token';
const GOOGLE_USERINFO_URL = process.env.GOOGLE_USERINFO_URL || 'https://www.googleapis.com/oauth2/v3/userinfo';
```

Keep `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`, and `SUPPORT_URL` as they are.

#### 5.2.2 Remove the hard-coded transporter

Delete the block currently at `server.js:184–193`:

```js
// Brevo SMTP transporter
const transporter = nodemailer.createTransport({ ... });
```

Replace it with a comment pointing at `lib/mailer.js`. Do not leave a second transport.

#### 5.2.3 Replace the four mail call sites

There are exactly four `transporter.sendMail` calls. Replace each `from:`/`transporter.sendMail` with `mailer.sendMail` and add a stable `kind`. Keep the surrounding `try/catch`, status codes, and error strings unchanged.

1. Registration verification (`server.js:645`):
   - `to: email` — the original submitted address.
   - `kind: 'verify-email'`.
2. Resend verification (`server.js:780`):
   - `to: email` — the original submitted address.
   - `kind: 'verify-email'`.
3. Password reset (`server.js:1716`):
   - `to: email` — the original un-normalized address. **Do not change this to `user.email`.**
   - `kind: 'password-reset'`.
4. Workspace invitation (`server.js:2463`):
   - `to: email` — the invited address.
   - `kind: 'workspace-invite'`.

Example shape:

```js
await mailer.sendMail({
  to: email,
  subject: 'Verify your Todoer account',
  kind: 'verify-email',
  html: `...unchanged...`
});
```

Do not change the HTML templates, subjects, link construction, or the surrounding responses. In particular:

- registration still returns `500 {"error":"Failed to send verification email"}` on failure;
- resend still returns the same;
- reset still returns `500 {"error":"Failed to send reset email"}` on failure;
- invite still returns `500 {"error":"Failed to send invitation email"}` on failure.

#### 5.2.4 DB and uploads paths

Replace `new sqlite3.Database('./todoer.db', ...)` with `new sqlite3.Database(DB_PATH, ...)`.

Before opening the database, add a preflight that turns the Docker single-file bind-mount failure into a clear error:

```js
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
if (fs.existsSync(DB_PATH) && fs.statSync(DB_PATH).isDirectory()) {
  console.error(`[fatal] DB_PATH ${DB_PATH} is a directory. Create the SQLite file before starting.`);
  process.exit(1);
}
fs.mkdirSync(UPLOADS_DIR, { recursive: true });
```

Replace the three upload-path occurrences:

- `path.join(__dirname, 'uploads', req.user?.id?.toString() || 'temp')` → `path.join(UPLOADS_DIR, req.user?.id?.toString() || 'temp')`;
- `path.join(__dirname, 'uploads', req.user.id.toString())` (account deletion) → `path.join(UPLOADS_DIR, req.user.id.toString())`;
- `path.join(__dirname, 'uploads', req.user.id.toString(), archiveNameFinal)` (archive creation) → `path.join(UPLOADS_DIR, ...)`.

Search for `__dirname, 'uploads'` after editing; there must be zero remaining occurrences in `server.js` except the `UPLOADS_DIR` default.

The default `UPLOADS_DIR` is still `<app dir>/uploads` (`/app/uploads` in the container), so existing DB `filepath` values and mount points keep working.

#### 5.2.5 Google endpoints

Replace the hard-coded values only:

- In `/auth/oauth/google`, `res.redirect(\`https://accounts.google.com/o/oauth2/v2/auth?${params}\`)` → `res.redirect(\`${GOOGLE_AUTH_URL}?${params}\`)`.
- In `/auth/oauth/callback`, `fetch('https://oauth2.googleapis.com/token', ...)` → `fetch(GOOGLE_TOKEN_URL, ...)`.
- In `/auth/oauth/callback`, `fetch('https://www.googleapis.com/oauth2/v3/userinfo', ...)` → `fetch(GOOGLE_USERINFO_URL, ...)`.

Do not change the OAuth state logic, the error redirect that forwards `code`, the `postMessage` gadget, the auto-link-by-email behaviour, or the query parameters. Dex ignores the extra `access_type=online`; Google continues to accept it.

#### 5.2.6 2FA and VDP

**No code changes.** Do not relax the `https://` validation at `server.js:1201`, do not change the Discord-prefix validation in the admin dashboard, and do not change the `fetch(webhook_url, ...)` calls. Offline fidelity comes from the local TLS certificate and the `discord.com` host mapping (§5.7).

#### 5.2.7 Startup safety

The app must still start with no environment variables. In particular:

- Do not require `MAIL_*`, `SMTP_*`, `GOOGLE_*`, `APP_URL`, or `SUPPORT_URL` at startup.
- Do not call `getSmtpTransport()` at module load.
- If `MAIL_TRANSPORT` is invalid or `webhook` without a URL, throw only when a mail is actually sent. A clear error in the registration response is better than a boot loop.
- A malformed `DB_PATH` directory is the one intentional startup failure; it prevents silent data loss.

#### 5.2.8 Health endpoint

Add an unauthenticated, read-only health route to all three services. It is additive and does not affect online behaviour. It must not expose versions, paths, environment values, counts, or user data.

In `server.js` (after the database is initialised and routes are being registered):

```js
app.get('/healthz', (req, res) => {
  db.get('SELECT COUNT(*) AS n FROM users', (err) => {
    if (err) return res.status(503).json({ ok: false });
    res.json({ ok: true });
  });
});
```

In `support/server.js`:

```js
app.get('/healthz', (req, res) => {
  db.get('SELECT COUNT(*) AS n FROM components', (err) => {
    if (err) return res.status(503).json({ ok: false });
    res.json({ ok: true });
  });
});
```

In `admin/server.js`:

```js
app.get('/healthz', (req, res) => {
  db.get('SELECT COUNT(*) AS n FROM users', (err) => {
    if (err) return res.status(503).json({ ok: false });
    res.json({ ok: true });
  });
});
```

The offline Compose healthchecks use `/healthz` so admin/support do not start querying an empty or half-migrated database. Online Compose healthchecks remain `/` and are unchanged.

### 5.3 Phase 2 — support service

Edit `support/server.js`.

#### 5.3.1 URL split

Replace the current lines 12–14 with:

```js
const TODOER_APP_URL = (process.env.TODOER_APP_URL || process.env.APP_URL || 'http://localhost:3000').replace(/\/$/, '');
const TODOER_APP_INTERNAL_URL = (process.env.TODOER_APP_INTERNAL_URL || TODOER_APP_URL).replace(/\/$/, '');
const SUPPORT_URL = (process.env.SUPPORT_URL || 'http://localhost:3002').replace(/\/$/, '');
const SUPPORT_INTERNAL_URL = (process.env.SUPPORT_INTERNAL_URL || SUPPORT_URL).replace(/\/$/, '');
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const COOKIE_SECURE = process.env.SUPPORT_COOKIE_SECURE !== undefined
  ? /^(1|true|yes|on)$/i.test(process.env.SUPPORT_COOKIE_SECURE)
  : process.env.NODE_ENV === 'production';
```

Usage rules:

- **Public:** `/auth/login` redirect to `${TODOER_APP_URL}/oauth/authorize`; `redirect_uri` `${SUPPORT_URL}/auth/callback`; `serveHtml` replacements; CSP `frame-ancestors`; status component descriptions.
- **Internal:** `fetch(`${TODOER_APP_INTERNAL_URL}/oauth/token`)`; `fetch(`${TODOER_APP_INTERNAL_URL}/oauth/userinfo`)`; app status `check_url`s.
- **Support self:** `SUPPORT_INTERNAL_URL` for the Authentication and Support Chat `check_url`s. `SUPPORT_URL` remains the public redirect/display URL.

Do not use the public URL for server-side token/userinfo calls. Do not use the internal URL in browser redirects.

#### 5.3.2 Cookie

Replace `secure: process.env.NODE_ENV === 'production'` with `secure: COOKIE_SECURE`. Keep `httpOnly: true`, `maxAge`, and the store unchanged. Do not set `sameSite` unless a test proves the iframe/callback flow breaks; the current browser default is already Lax-like.

#### 5.3.3 Status components

The current seed uses `INSERT OR IGNORE`, so existing volumes keep stale `localhost` or placeholder URLs forever. Replace the seed `forEach` with an idempotent upsert that refreshes only the description and `check_url`, preserving status/latency:

```js
seedComponents.forEach(c => {
  db.run(
    `INSERT INTO components (name, description, check_url) VALUES (?, ?, ?)
     ON CONFLICT(name) DO UPDATE SET
       description = excluded.description,
       check_url   = excluded.check_url`,
    [c.name, c.description, c.check_url]
  );
});
```

Build `seedComponents` with:

- `description`: public host (`TODOER_APP_URL`/`SUPPORT_URL` with scheme stripped), unchanged wording.
- App checks: `${TODOER_APP_INTERNAL_URL}/...`.
- Support checks: `${SUPPORT_INTERNAL_URL}/...`.

This runs on every boot. It does not modify incident history, status, latency, or `checked_at`. Back up the support DB before the first boot; there is no admin UI for components, so the overwrite risk is limited to manual SQL edits.

#### 5.3.4 Do not change

- OAuth state validation.
- Support chat, auto-reply, message deletion, unread counts.
- Status subscription SSRF behaviour (it already fetches user-supplied URLs).
- `trust proxy`.
- `connect-sqlite3` DB path.
- CSP beyond the public app URL.

### 5.4 Phase 3 — admin service

Edit `admin/server.js`.

At the top, after `PORT`:

```js
const DB_PATH = path.resolve(process.env.DB_PATH || '/app/todoer.db');
const UPLOADS_DIR = path.resolve(process.env.UPLOADS_DIR || path.join(__dirname, 'uploads'));
```

Before opening the database:

```js
if (fs.existsSync(DB_PATH) && fs.statSync(DB_PATH).isDirectory()) {
  console.error(`[fatal] DB_PATH ${DB_PATH} is a directory. Create the SQLite file before starting.`);
  process.exit(1);
}
```

Change `new sqlite3.Database('/app/todoer.db', ...)` to `new sqlite3.Database(DB_PATH, ...)`.

Change the destructive reset endpoint’s `const uploadsDir = path.join(__dirname, 'uploads');` to `const uploadsDir = UPLOADS_DIR;`.

Keep:

- `MAIN_APP_WS` default `ws://app:3000`.
- `RELAY_COOKIE` behaviour.
- Admin default credentials.
- Reflected login XSS.
- VDP webhook UI validation (`https://discord.com/api/webhooks/`).
- Hard-coded admin JWT secret.
- No rate limiting.

The default DB path and upload path in the container are unchanged (`/app/todoer.db`, `/app/uploads`), so online admin behaviour is identical. The env vars exist so the offline stack can use `/app/data/todoer.db` and local admin can point at a real file.

### 5.5 Phase 4 — online Compose parameterisation

`docker-compose.yml` must remain the online default. Keep all five services (`app`, `admin`, `support`, `nginx-proxy`, `letsencrypt-companion`), keep the `expose`-only topology, and keep the default `docker compose up -d --build` behaviour.

#### 5.5.1 Host/domain variables

Add to `.env.example` (and have `setup.py` fill them for new installs):

```dotenv
APP_DOMAIN=yourdomain.com
ADMIN_DOMAIN=admin.yourdomain.com
SUPPORT_DOMAIN=support.yourdomain.com
LE_EMAIL=you@example.com
```

Existing `.env` files may not have these. Use `${VAR:-current-placeholder}` defaults in Compose so an old `.env` still renders:

```yaml
- VIRTUAL_HOST=${APP_DOMAIN:-your-domain.com}
- LETSENCRYPT_HOST=${APP_DOMAIN:-your-domain.com}
- LETSENCRYPT_EMAIL=${LE_EMAIL:-your-email@example.com}
```

The current `docker-compose.override.yml` on the server already sets `VIRTUAL_HOST`, `LETSENCRYPT_HOST`, `LETSENCRYPT_EMAIL`, `APP_URL`, and `SUPPORT_URL`; Compose merges those values over the base. Do not edit or delete the user’s override file.

#### 5.5.2 App service environment

Keep the existing entries and add the following. The final app environment should be:

```yaml
    environment:
      - NODE_ENV=production
      - PORT=3000
      - DEPLOYMENT_MODE=${DEPLOYMENT_MODE:-online}
      - VIRTUAL_HOST=${APP_DOMAIN:-your-domain.com}
      - LETSENCRYPT_HOST=${APP_DOMAIN:-your-domain.com}
      - LETSENCRYPT_EMAIL=${LE_EMAIL:-your-email@example.com}
      - APP_URL=${APP_URL:-https://your-domain.com}
      - SUPPORT_URL=${SUPPORT_URL:-https://support.your-domain.com}
      - DB_PATH=/app/todoer.db
      - UPLOADS_DIR=/app/uploads
      - BREVO_USER=${BREVO_USER}
      - BREVO_KEY=${BREVO_KEY}
      - BREVO_FROM=${BREVO_FROM}
      # Mail adapter defaults preserve Brevo. Override only deliberately.
      - MAIL_TRANSPORT=${MAIL_TRANSPORT:-smtp}
      - MAIL_FROM=${MAIL_FROM}
      - SMTP_HOST=${SMTP_HOST:-smtp-relay.brevo.com}
      - SMTP_PORT=${SMTP_PORT:-587}
      - SMTP_SECURE=${SMTP_SECURE:-false}
      - SMTP_USER=${SMTP_USER}
      - SMTP_PASS=${SMTP_PASS}
      - MAIL_WEBHOOK_URL=${MAIL_WEBHOOK_URL}
      - MAIL_WEBHOOK_TOKEN=${MAIL_WEBHOOK_TOKEN}
      - GOOGLE_CLIENT_ID=${GOOGLE_CLIENT_ID}
      - GOOGLE_CLIENT_SECRET=${GOOGLE_CLIENT_SECRET}
      - GOOGLE_REDIRECT_URI=${GOOGLE_REDIRECT_URI}
      - GOOGLE_AUTH_URL=${GOOGLE_AUTH_URL:-https://accounts.google.com/o/oauth2/v2/auth}
      - GOOGLE_TOKEN_URL=${GOOGLE_TOKEN_URL:-https://oauth2.googleapis.com/token}
      - GOOGLE_USERINFO_URL=${GOOGLE_USERINFO_URL:-https://www.googleapis.com/oauth2/v3/userinfo}
```

Notes:

- `SUPPORT_URL` was missing from the base app service. Without it, the first-party OAuth client’s redirect base falls back to `http://localhost:3002`, so support login cannot work in production. Adding it is a required bug fix, not a vulnerability fix.
- The `:-` defaults preserve the current base placeholders when an older `.env` lacks the new keys. A real `docker-compose.override.yml` still wins because Compose merges it after the base file.
- `MAIL_FROM=${MAIL_FROM}` passes an empty string when unset; the adapter treats empty as falsy and falls back to `BREVO_FROM`. This is intentional.
- `SMTP_USER`/`SMTP_PASS` empty strings fall back to `BREVO_*` in the adapter.
- Do not add `ports:` to app. The proxy remains the only public entry point.
- Do not remove `LETSENCRYPT_*`; the ACME companion still needs them.

#### 5.5.3 Admin service environment

Add:

```yaml
      - DB_PATH=/app/todoer.db
      - UPLOADS_DIR=/app/uploads
      - MAIN_APP_WS=ws://app:3000
```

Keep the existing `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `VIRTUAL_HOST`, and ACME entries. The DB and uploads mounts stay `./todoer.db:/app/todoer.db` and `./uploads:/app/uploads`. Do not change to a directory mount online; that would break existing deployments and is out of scope.

#### 5.5.4 Support service environment

Replace/augment so the final relevant block is:

```yaml
      - NODE_ENV=production
      - PORT=3002
      - TODOER_APP_URL=${APP_URL:-https://your-domain.com}
      - TODOER_APP_INTERNAL_URL=${APP_URL:-https://your-domain.com}
      - SUPPORT_URL=${SUPPORT_URL:-https://support.your-domain.com}
      - SUPPORT_INTERNAL_URL=${SUPPORT_URL:-https://support.your-domain.com}
      - SESSION_SECRET=${SUPPORT_SESSION_SECRET}
```

Keep `VIRTUAL_HOST`/ACME. Do not set `SUPPORT_COOKIE_SECURE`; the support code derives it from `NODE_ENV` exactly as before. Do not use `TODOER_APP_INTERNAL_URL=http://app:3000` online: public HTTPS is the current working path and avoids surprising certificate/proxy differences.

#### 5.5.5 Compose validation

After editing:

```bash
cp .env.example /tmp/todoer-env-check
docker compose --env-file /tmp/todoer-env-check config > /tmp/compose-new.yml
```

Compare service names, ports, volumes, and the five services against the baseline. The diff must be limited to environment keys and the domain defaults. In particular:

- `nginx-proxy` still publishes 80/443.
- `letsencrypt-companion` still exists.
- app/admin/support still have only `expose`.
- volumes are unchanged.
- restart policies and healthchecks are unchanged.

If the user has a `docker-compose.override.yml`, test with it present as well; that is the real production merge.

### 5.6 Phase 5 — vendored front-end assets

The offline runtime must not request any third-party origin. There are exactly four external asset classes today:

| File | Current reference | Vendored target | Notes |
|---|---|---|---|
| `public/home.html:10` | `https://cdn.jsdelivr.net/npm/handlebars@4.5.3/dist/handlebars.min.js` | `public/vendor/handlebars-4.5.3.min.js` | Exact version; MIT. |
| `admin/public/dashboard.html:8` | `https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js` | `admin/public/vendor/chart.umd.min.js` | Exact version; MIT. |
| `support/public/chat.html:9` | `https://cdnjs.cloudflare.com/ajax/libs/dompurify/3.1.6/purify.min.js` | `support/public/vendor/purify-3.1.6.min.js` | Exact version; do not substitute 3.4.2, to keep sanitizer behaviour identical. |
| `public/report.html:7–9` | Google Fonts: Fraunces, Archivo, JetBrains Mono | `public/vendor/fonts/*.woff2` + local `@font-face` | Cosmetic; fallback stack is acceptable if files cannot be vendored. |
| `admin/public/styles.css:1` | Google Fonts: Sora, JetBrains Mono | `admin/public/vendor/fonts/*.woff2` + local `@font-face` | Same. |

Implementation:

1. Download each JavaScript file with the exact URL and record its SHA-256 in `docs/third-party-assets.md`.
2. Change the HTML to absolute local paths:
   - `/vendor/handlebars-4.5.3.min.js`
   - `/vendor/chart.umd.min.js`
   - `/vendor/purify-3.1.6.min.js`
3. Remove `crossorigin="anonymous"` from local script tags.
4. For fonts, either:
   - **Preferred:** vendor the WOFF2 files and replace the Google Fonts link/import with `@font-face` rules pointing at `/vendor/fonts/...`; or
   - **Fallback:** delete the Google Fonts link/import and keep the existing font stacks with system fallbacks. Do not leave a remote `@import`.
5. Add `THIRD_PARTY_NOTICES.md` with licenses for Handlebars, Chart.js, DOMPurify, and the fonts (SIL OFL).
6. Add a CI grep that fails if `public/`, `admin/public/`, or `support/public/` contains `fonts.googleapis.com`, `fonts.gstatic.com`, `cdn.jsdelivr.net`, or `cdnjs.cloudflare.com`.

Do not upgrade Handlebars/Chart.js/DOMPurify as part of this change. Version changes can alter rendering/sanitization and would be an unrelated regression risk.

### 5.7 Phase 6 — reproducible images and air-gap packaging

#### 5.7.1 Lockfiles

- Root already has `package-lock.json`; use `npm ci`.
- Generate `admin/package-lock.json` and `support/package-lock.json` with Node 20 on Linux:
  ```bash
  (cd admin && npm install --package-lock-only)
  (cd support && npm install --package-lock-only)
  ```
  Commit both. Run `npm ci` in a clean container to prove they are in sync.
- Do not upgrade dependency ranges in `package.json` during this change.

#### 5.7.2 Dockerfiles

Root `Dockerfile`:

```dockerfile
FROM node:20-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN apk add --no-cache --virtual .build-deps python3 make g++ \
 && npm ci --omit=dev \
 && apk del .build-deps

COPY . .

RUN mkdir -p uploads

EXPOSE 3000
CMD ["node", "server.js"]
```

`admin/Dockerfile`:

```dockerfile
FROM node:20-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN apk add --no-cache --virtual .build-deps python3 make g++ \
 && npm ci --omit=dev \
 && apk del .build-deps

COPY . .

EXPOSE 3001
CMD ["node", "server.js"]
```

`support/Dockerfile`:

```dockerfile
FROM node:20-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN apk add --no-cache --virtual .build-deps python3 make g++ \
 && npm ci --omit=dev \
 && apk del .build-deps

COPY . .

RUN mkdir -p public/assets data

EXPOSE 3002
CMD ["node", "server.js"]
```

Notes:

- Pin the `node:20-alpine` image by digest at implementation time. At the time of writing, the multi-arch index digest is `sha256:fb4cd12c85ee03686f6af5362a0b0d56d50c58a04632e6c0fb8363f609372293`, but verify it before committing; if `sqlite3` fails to load on the resulting Alpine version, use the last known-good `node:20.x-alpine3.x` digest and record it.
- Do not upgrade to Node 22/24 in this change. Node 20 is EOL; schedule a separate runtime upgrade with a full vulnerability/regression pass.
- Keep running as root for now. The app writes to bind-mounted DB/uploads and the admin reset expects to delete files. A non-root migration is a separate change; document the security trade-off.
- `sqlite3` may use a prebuilt binary or fall back to `node-gyp` during `npm ci`. The `apk add --virtual .build-deps python3 make g++` line makes the Alpine build deterministic in both cases; the build dependencies are removed in the same layer. Offline targets must use the prebuilt images, not `docker compose build`.
- Test `node -e "require('sqlite3')"` inside each built image on both amd64 and arm64. A successful `npm ci` does not prove the native module loads.
- If the prebuilt route is unavailable and the source build is too slow for CI, switch all three images to `node:20-bookworm-slim` in a separate change; do not mix Alpine and glibc images.

#### 5.7.3 Ignore files

Root `.dockerignore` additions:

```text
admin
support
local-services
docs
scripts
dist
offline-data
certs
vhost.d
html
acme
*.tar
*.tar.gz
```

Keep the existing exclusions (`.env`, `*.db`, `uploads/*`, `data/*`). Do not exclude `public/vendor`.

Create `admin/.dockerignore`:

```text
node_modules
npm-debug.log
*.db
uploads
```

Create `support/.dockerignore`:

```text
node_modules
npm-debug.log
data
*.db
```

These prevent local `node_modules` (wrong platform) and runtime data from entering the images.

Also add to the repository `.gitignore` (not `.dockerignore`):

```text
.env.offline
offline-data/
dist/
certs/
*.tar
*.tar.gz
```

`.env`, `uploads/`, `backup/`, and `todoer.db` are already ignored. Do not ignore `docker-compose.offline.yml`, `.env.offline.example`, or `local-services/`; they are source.

#### 5.7.4 Offline bundle script

Create `scripts/offline-bundle.sh` (run on an internet-connected prep host that matches the target architecture):

```bash
#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

HOST_PLATFORM="linux/amd64"
case "$(uname -m)" in
  x86_64)        HOST_PLATFORM="linux/amd64" ;;
  aarch64|arm64) HOST_PLATFORM="linux/arm64" ;;
  *) echo "Unsupported host architecture: $(uname -m)" >&2; exit 1 ;;
esac

PLATFORM="${PLATFORM:-$HOST_PLATFORM}"
export DOCKER_DEFAULT_PLATFORM="$PLATFORM"
BUNDLE="${BUNDLE:-$ROOT/dist/todoer-offline-bundle}"
IMAGES=(
  todoer-app:offline
  todoer-admin:offline
  todoer-support:offline
  todoer-webhook-sink:offline
  todoer-certgen:offline
  axllent/mailpit:v1.34.0
  ghcr.io/dexidp/dex:v2.46.1
)

rm -rf "$BUNDLE"
mkdir -p "$BUNDLE/images" "$BUNDLE/src"

echo "[1/5] Building application and local-service images for $PLATFORM"
docker compose -f docker-compose.offline.yml build

echo "[2/5] Pulling pinned third-party images"
docker pull axllent/mailpit:v1.34.0
docker pull ghcr.io/dexidp/dex:v2.46.1

echo "[3/5] Saving images"
docker save "${IMAGES[@]}" -o "$BUNDLE/images/todoer-offline-images.tar"

echo "[4/5] Copying deployment files"
git archive --format=tar HEAD | tar -x -C "$BUNDLE/src"
cp .env.offline.example "$BUNDLE/src/.env.offline.example"
cp docs/dual-mode-deployment-plan.md "$BUNDLE/src/docs/" 2>/dev/null || true

echo "[5/5] Writing checksums and manifest"
(
  cd "$BUNDLE"
  sha256sum images/todoer-offline-images.tar > SHA256SUMS
  {
    echo "git_commit=$(git rev-parse HEAD)"
    echo "built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "platform=$PLATFORM"
    docker image inspect "${IMAGES[@]}" --format '{{.RepoTags}} {{.ID}} {{.Architecture}}'
  } > MANIFEST.txt
)

echo "Bundle: $BUNDLE"
```

Notes:

- `PLATFORM` defaults to the prep host’s architecture and is exported as `DOCKER_DEFAULT_PLATFORM`, so `docker compose build` and the image pulls target the same architecture. If you override it (for example `PLATFORM=linux/arm64` on amd64), Docker buildx/emulation must be installed and working; otherwise build on a native host. `sqlite3` is architecture-specific; never mix architectures.
- If the repo is dirty, `git archive HEAD` omits uncommitted changes. Commit first or use a controlled `rsync` excluding `.git`, `.env`, data, and `node_modules`.
- The script builds images using `docker-compose.offline.yml`; that file must exist and reference the same Dockerfiles as online.
- Record the Mailpit/Dex digests in `MANIFEST.txt`; tags are mutable.
- The bundle intentionally contains no `.env`, database, uploads, certificates, or private keys.

On the target:

```bash
docker load -i images/todoer-offline-images.tar
cd src
cp .env.offline.example .env.offline
# edit .env.offline if needed
./scripts/offline-up.sh
```

### 5.8 Phase 7 — offline stack

The offline stack is a separate Compose project, not a fork. It uses the same `Dockerfile`s and the same application code. It adds five local services: `mailpit`, `dex`, `webhook-sink`, `certgen`, and the three app services. It intentionally excludes `nginx-proxy` and `letsencrypt-companion`.

**Do not try to disable the online proxy services via profiles or overrides.** A standalone `docker-compose.offline.yml` is deliberate: it cannot accidentally start ACME or publish 80/443, and it is independent of the user’s gitignored `docker-compose.override.yml`.

#### 5.8.1 Offline network and the `discord.com` mapping

The app validates 2FA webhooks with `/^https:\/\//` and the admin UI validates VDP webhooks with a `https://discord.com/api/webhooks/` prefix. Offline must preserve both validations. The solution is:

- a local HTTPS sink with a certificate for `discord.com`, signed by a local CA;
- the app trusts that CA through `NODE_EXTRA_CA_CERTS`;
- the app resolves `discord.com` to the sink’s static container IP through `extra_hosts`.

This keeps the app code and validations unchanged. It also means the sink must listen on container port **443**, not 8443, because the URL prefix cannot contain a port.

Use a fixed subnet in the `172.16.0.0/12` range so the app’s existing internal WebSocket trust (`172.x`) accepts the admin relay. Default `172.30.0.0/24`, sink `172.30.0.10`. If the user changes the subnet:

- keep it in `172.16.0.0/12`, or set `RELAY_COOKIE` for the admin relay;
- update `OFFLINE_SINK_IP` to an address in the new subnet;
- re-run `docker compose ... up -d --force-recreate app admin`.

Do not use `10.x` or `192.168.x` with the default relay behaviour; the app will reject the admin relay’s WebSocket and the admin live feed will silently stop updating.

#### 5.8.2 File layout

Create:

```text
docker-compose.offline.yml
.env.offline.example
scripts/offline-up.sh
scripts/offline-bundle.sh
scripts/offline-verify.sh
local-services/certgen/Dockerfile
local-services/certgen/gen-certs.sh
local-services/webhook-sink/Dockerfile
local-services/webhook-sink/server.js
local-services/dex/config.yaml
```

The offline data directory (`./offline-data`) is created at runtime and gitignored.

#### 5.8.3 `docker-compose.offline.yml`

Create this file exactly as a standalone project. It must not be merged with `docker-compose.yml`.

```yaml
name: todoer-offline

services:
  certgen:
    build:
      context: ./local-services/certgen
    image: todoer-certgen:offline
    pull_policy: never
    restart: "no"
    volumes:
      - offline_certs:/certs
    networks:
      - offline

  webhook-sink:
    build:
      context: ./local-services/webhook-sink
    image: todoer-webhook-sink:offline
    pull_policy: never
    container_name: todoer-offline-sink
    restart: unless-stopped
    depends_on:
      certgen:
        condition: service_completed_successfully
    environment:
      - SINK_PORT=8080
      - SINK_TLS_PORT=443
      - SINK_DATA_DIR=/data
      - SINK_CERT_DIR=/certs
      - SINK_RETENTION_DAYS=7
      - SINK_MAX_EVENTS=10000
    volumes:
      - offline_certs:/certs:ro
      - offline_sink:/data
    ports:
      - "${OFFLINE_BIND:-127.0.0.1}:${SINK_UI_PORT:-8088}:8080"
    networks:
      offline:
        ipv4_address: ${OFFLINE_SINK_IP:-172.30.0.10}
    healthcheck:
      test: ["CMD", "node", "-e", "fetch('http://localhost:8080/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
      interval: 15s
      timeout: 5s
      retries: 5
      start_period: 5s

  mailpit:
    image: axllent/mailpit:v1.34.0
    pull_policy: never
    container_name: todoer-offline-mailpit
    restart: unless-stopped
    # Local lab: run as root so the named volume is writable on first start.
    user: "0:0"
    environment:
      - MP_DATABASE=/data/mailpit.db
    volumes:
      - offline_mailpit:/data
    ports:
      - "${OFFLINE_BIND:-127.0.0.1}:${MAILPIT_UI_PORT:-8025}:8025"
    networks:
      - offline

  dex:
    image: ghcr.io/dexidp/dex:v2.46.1
    pull_policy: never
    container_name: todoer-offline-dex
    restart: unless-stopped
    # Local lab: run as root so /var/dex is writable on first start.
    user: "0:0"
    command: ["serve", "/etc/dex/config.yaml"]
    volumes:
      - ./local-services/dex/config.yaml:/etc/dex/config.yaml:ro
      - offline_dex:/var/dex
    ports:
      - "${OFFLINE_BIND:-127.0.0.1}:${DEX_PORT:-5556}:5556"
    networks:
      - offline

  app:
    build:
      context: .
      dockerfile: Dockerfile
    image: todoer-app:offline
    pull_policy: never
    container_name: todoer-offline-app
    restart: unless-stopped
    depends_on:
      certgen:
        condition: service_completed_successfully
      webhook-sink:
        condition: service_started
      mailpit:
        condition: service_started
      dex:
        condition: service_started
    environment:
      - NODE_ENV=production
      - PORT=3000
      - DEPLOYMENT_MODE=offline
      - APP_URL=http://localhost:3000
      - SUPPORT_URL=http://localhost:3002
      - DB_PATH=/app/data/todoer.db
      - UPLOADS_DIR=/app/uploads
      - MAIL_TRANSPORT=smtp
      - SMTP_HOST=mailpit
      - SMTP_PORT=1025
      - SMTP_SECURE=false
      - SMTP_USER=
      - SMTP_PASS=
      - MAIL_FROM=noreply@todoer.local
      - GOOGLE_CLIENT_ID=todoer-offline
      - GOOGLE_CLIENT_SECRET=todoer-offline-secret
      - GOOGLE_REDIRECT_URI=http://localhost:3000/auth/oauth/callback
      - GOOGLE_AUTH_URL=http://localhost:5556/dex/auth
      - GOOGLE_TOKEN_URL=http://dex:5556/dex/token
      - GOOGLE_USERINFO_URL=http://dex:5556/dex/userinfo
      - NODE_EXTRA_CA_CERTS=/certs/offline-ca.crt
    volumes:
      - ./offline-data:/app/data
      - ./offline-data/uploads:/app/uploads
      - offline_certs:/certs:ro
    ports:
      - "${OFFLINE_BIND:-127.0.0.1}:${APP_PORT:-3000}:3000"
    extra_hosts:
      - "discord.com:${OFFLINE_SINK_IP:-172.30.0.10}"
    networks:
      - offline
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost:3000/healthz"]
      interval: 15s
      timeout: 5s
      retries: 10
      start_period: 10s

  admin:
    build:
      context: ./admin
      dockerfile: Dockerfile
    image: todoer-admin:offline
    pull_policy: never
    container_name: todoer-offline-admin
    restart: unless-stopped
    depends_on:
      app:
        condition: service_healthy
    environment:
      - NODE_ENV=production
      - PORT=3001
      - DB_PATH=/app/data/todoer.db
      - UPLOADS_DIR=/app/uploads
      - MAIN_APP_WS=ws://app:3000
      - ADMIN_USERNAME=${ADMIN_USERNAME:-Entityy}
      - ADMIN_PASSWORD=${ADMIN_PASSWORD:-followmeonX:@entit_yy}
    volumes:
      - ./offline-data:/app/data
      - ./offline-data/uploads:/app/uploads
    ports:
      - "${OFFLINE_BIND:-127.0.0.1}:${ADMIN_PORT:-3001}:3001"
    networks:
      - offline
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost:3001/healthz"]
      interval: 15s
      timeout: 5s
      retries: 10
      start_period: 10s

  support:
    build:
      context: ./support
      dockerfile: Dockerfile
    image: todoer-support:offline
    pull_policy: never
    container_name: todoer-offline-support
    restart: unless-stopped
    depends_on:
      app:
        condition: service_healthy
    environment:
      - NODE_ENV=production
      - PORT=3002
      - TODOER_APP_URL=http://localhost:3000
      - TODOER_APP_INTERNAL_URL=http://app:3000
      - SUPPORT_URL=http://localhost:3002
      - SUPPORT_INTERNAL_URL=http://localhost:3002
      - SUPPORT_COOKIE_SECURE=false
      - SESSION_SECRET=${SUPPORT_SESSION_SECRET:-change-me-before-use}
    volumes:
      - offline_support:/app/data
    ports:
      - "${OFFLINE_BIND:-127.0.0.1}:${SUPPORT_PORT:-3002}:3002"
    networks:
      - offline
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost:3002/healthz"]
      interval: 15s
      timeout: 5s
      retries: 10
      start_period: 10s

networks:
  offline:
    enable_ipv6: false
    ipam:
      config:
        - subnet: ${OFFLINE_SUBNET:-172.30.0.0/24}

volumes:
  offline_certs:
  offline_sink:
  offline_mailpit:
  offline_dex:
  offline_support:
```

Rationale and guardrails:

- `pull_policy: never` prevents an offline host from waiting on a registry. If the image is missing, Compose fails with a clear “image not found” error. Remove it only if users intentionally build online.
- `app` and `admin` mount `./offline-data` as a **directory**, not a single file. SQLite journal/WAL files are created next to the database, so a single-file bind mount would lose them and risk corruption. The online single-file mount remains unchanged for compatibility.
- `app` and `admin` use `/app/data/todoer.db`; uploads stay at `/app/uploads` so existing DB `filepath` values remain valid.
- `support` uses a named volume, so its SQLite journal files persist.
- `mailpit` and `dex` run as root (`user: "0:0"`) because their named-volume mount points may be root-owned on first start. This follows the local-lab posture; do not copy it to a hardened deployment.
- `certgen` runs before `webhook-sink` and `app`. `app` needs the CA file at Node startup.
- `webhook-sink` has a static IP because `extra_hosts` must point at a stable address. Do not remove the static IP or the `extra_hosts` entry.
- `enable_ipv6: false` keeps the WS relay source addresses in the `172.x` range the app trusts.
- The Dex `issuer` and redirect URI are fixed to `http://localhost:5556/dex` and `http://localhost:3000/...`. Do not change `APP_PORT` without updating `local-services/dex/config.yaml` and `GOOGLE_REDIRECT_URI`.
- The app port is hard-coded to 3000 in the Dex config. The Compose port mapping may be changed, but the browser-facing URL must remain `http://localhost:3000` unless Dex is reconfigured. Keep it simple: leave `APP_PORT=3000`.

#### 5.8.4 `local-services/certgen`

`Dockerfile`:

```dockerfile
FROM alpine/openssl:3.5.9
COPY gen-certs.sh /gen-certs.sh
ENTRYPOINT ["/bin/sh", "/gen-certs.sh"]
```

`gen-certs.sh`:

```sh
#!/bin/sh
set -eu

DIR="${CERT_DIR:-/certs}"
mkdir -p "$DIR"

if [ -f "$DIR/offline-ca.crt" ] \
  && [ -f "$DIR/offline-ca.key" ] \
  && [ -f "$DIR/discord.crt" ] \
  && [ -f "$DIR/discord.key" ] \
  && openssl x509 -checkend 2592000 -noout -in "$DIR/discord.crt" >/dev/null 2>&1; then
  echo "[certgen] certificates are valid for at least 30 days"
  exit 0
fi

echo "[certgen] generating local CA and discord.com certificate"
umask 077

openssl genrsa -out "$DIR/offline-ca.key" 4096
openssl req -x509 -new -nodes -key "$DIR/offline-ca.key" -sha256 -days 3650 \
  -subj "/CN=Todoer Offline CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$DIR/offline-ca.crt"

cat > "$DIR/discord.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:discord.com,DNS:webhook-sink,DNS:localhost,IP:127.0.0.1
EOF

openssl genrsa -out "$DIR/discord.key" 2048
openssl req -new -key "$DIR/discord.key" -subj "/CN=discord.com" -out "$DIR/discord.csr"
openssl x509 -req -in "$DIR/discord.csr" \
  -CA "$DIR/offline-ca.crt" -CAkey "$DIR/offline-ca.key" -CAcreateserial \
  -out "$DIR/discord.crt" -days 825 -sha256 -extfile "$DIR/discord.ext"

chmod 644 "$DIR/offline-ca.crt" "$DIR/discord.crt"
chmod 600 "$DIR/offline-ca.key" "$DIR/discord.key"
rm -f "$DIR/discord.csr" "$DIR/discord.ext"

echo "[certgen] wrote $DIR/offline-ca.crt and $DIR/discord.crt"
```

Operational rules:

- The CA is long-lived (10 years); the server certificate is 825 days. `certgen` renews when fewer than 30 days remain.
- If the CA is regenerated, the app must restart to reload `NODE_EXTRA_CA_CERTS`; the sink must restart to reload its certificate. `offline-up.sh` should detect a changed CA fingerprint and restart both.
- The CA private key stays in the `offline_certs` volume. It is not mounted into the app or exposed to the browser. Back it up if you want to avoid re-trusting after a volume loss.
- Do not commit generated certificates or keys.
- The certificate must include `DNS:discord.com`; without it, Node rejects the sink and 2FA/VDP fail with a TLS error.
- Ensure the host clock is correct before first start. A clock far in the past/future can make the certificate appear not-yet-valid or expired. Use NTP if available; on an air-gapped host, set the clock manually before `offline-up.sh`.

#### 5.8.5 `local-services/webhook-sink`

`Dockerfile`:

```dockerfile
FROM node:20-alpine
WORKDIR /app
COPY server.js .
EXPOSE 8080 443
CMD ["node", "server.js"]
```

`server.js` (no npm dependencies; Node core only):

```js
'use strict';

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');

const HTTP_PORT = Number(process.env.SINK_PORT || 8080);
const TLS_PORT = Number(process.env.SINK_TLS_PORT || 443);
const DATA_DIR = process.env.SINK_DATA_DIR || '/data';
const CERT_DIR = process.env.SINK_CERT_DIR || '/certs';
const MAX_EVENTS = Number(process.env.SINK_MAX_EVENTS || 10000);
const RETENTION_MS = Number(process.env.SINK_RETENTION_DAYS || 7) * 86400000;
const MAIL_TOKEN = process.env.SINK_MAIL_TOKEN || '';
const EVENTS_FILE = path.join(DATA_DIR, 'events.jsonl');

fs.mkdirSync(DATA_DIR, { recursive: true });

let events = [];
try {
  events = fs.readFileSync(EVENTS_FILE, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(line => {
      try { return JSON.parse(line); } catch { return null; }
    })
    .filter(Boolean)
    .slice(-MAX_EVENTS);
} catch {
  events = [];
}

function persist() {
  const tmp = `${EVENTS_FILE}.tmp`;
  const body = events.map(e => JSON.stringify(e)).join('\n') + (events.length ? '\n' : '');
  fs.writeFileSync(tmp, body);
  fs.renameSync(tmp, EVENTS_FILE);
}

function add(kind, channel, payload, req) {
  const now = Date.now();
  events.push({
    id: `${now.toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
    at: new Date(now).toISOString(),
    kind,
    channel,
    payload,
    ip: req.socket.remoteAddress || null
  });
  events = events
    .filter(e => {
      const t = Date.parse(e.at);
      return Number.isFinite(t) && now - t <= RETENTION_MS;
    })
    .slice(-MAX_EVENTS);
  try { persist(); } catch (err) { console.error('[sink] persist failed:', err.message); }
  console.log(`[sink] ${kind} ${channel}`);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      if (body.length > 1024 * 1024) {
        req.destroy();
        reject(new Error('body too large'));
      }
    });
    req.on('end', () => {
      try { resolve(body ? JSON.parse(body) : {}); }
      catch { reject(new Error('invalid JSON')); }
    });
    req.on('error', reject);
  });
}

function send(res, code, body, type = 'application/json; charset=utf-8') {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store' });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
}

function page() {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Todoer offline sink</title>
<style>
  body { font: 14px/1.5 system-ui, sans-serif; margin: 24px; background: #111; color: #eee; }
  h1 { font-size: 20px; margin: 0 0 4px; }
  .warn { color: #e8a020; margin-bottom: 20px; }
  input { width: 320px; padding: 8px; margin-bottom: 16px; background: #222; color: #eee; border: 1px solid #444; border-radius: 6px; }
  details { border: 1px solid #333; border-radius: 6px; margin: 8px 0; padding: 8px 12px; background: #1a1a1a; }
  summary { cursor: pointer; }
  pre { overflow: auto; background: #0b0b0b; padding: 12px; border-radius: 6px; }
  .meta { color: #999; font-size: 12px; }
</style>
</head>
<body>
<h1>Todoer offline sink</h1>
<div class="warn">Local lab only. Verification codes and reset links are visible here. Do not expose this port.</div>
<input id="filter" placeholder="Filter by recipient, channel, or text">
<div id="list"></div>
<script>
  const list = document.getElementById('list');
  const filter = document.getElementById('filter');
  let all = [];
  function matches(e) {
    const q = filter.value.trim().toLowerCase();
    if (!q) return true;
    return JSON.stringify(e).toLowerCase().includes(q);
  }
  function render() {
    list.textContent = '';
    for (const e of all.slice().reverse()) {
      if (!matches(e)) continue;
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      const payload = e.payload || {};
      const label = payload.to || payload.channel || e.channel || '';
      summary.textContent = e.at + ' · ' + e.kind + ' · ' + label;
      const meta = document.createElement('div');
      meta.className = 'meta';
      meta.textContent = 'source ' + (e.ip || 'unknown');
      const pre = document.createElement('pre');
      pre.textContent = JSON.stringify(payload, null, 2);
      details.append(summary, meta, pre);
      list.append(details);
    }
  }
  async function load() {
    try {
      all = await (await fetch('/api/events')).json();
      render();
    } catch (err) {
      list.textContent = 'Failed to load events: ' + err.message;
    }
  }
  filter.addEventListener('input', render);
  load();
  setInterval(load, 3000);
</script>
</body>
</html>`;
}

async function handler(req, res) {
  const url = new URL(req.url, 'http://sink');

  if (req.method === 'GET' && url.pathname === '/health') {
    return send(res, 200, { ok: true, events: events.length });
  }
  if (req.method === 'GET' && url.pathname === '/api/events') {
    const since = url.searchParams.get('since');
    const result = since ? events.filter(e => e.at > since) : events;
    return send(res, 200, result);
  }
  if (req.method === 'GET' && url.pathname === '/') {
    return send(res, 200, page(), 'text/html; charset=utf-8');
  }
  if (req.method !== 'POST') {
    return send(res, 404, { error: 'not found' });
  }

  let body;
  try {
    body = await readBody(req);
  } catch (err) {
    return send(res, 400, { error: err.message });
  }

  if (url.pathname === '/mail') {
    if (MAIL_TOKEN && req.headers.authorization !== `Bearer ${MAIL_TOKEN}`) {
      return send(res, 401, { error: 'unauthorized' });
    }
    if (!body.to || typeof body.to !== 'string') {
      return send(res, 400, { error: 'to is required' });
    }
    add('mail', body.to, body, req);
    return send(res, 200, { ok: true });
  }

  if (url.pathname.startsWith('/api/webhooks/')) {
    add('discord', url.pathname, body, req);
    return send(res, 200, { ok: true });
  }

  add('status', url.pathname, body, req);
  return send(res, 200, { ok: true });
}

const httpServer = http.createServer(handler);
httpServer.listen(HTTP_PORT, '0.0.0.0', () => {
  console.log(`[sink] HTTP inbox http://0.0.0.0:${HTTP_PORT}`);
});

let key;
let cert;
try {
  key = fs.readFileSync(path.join(CERT_DIR, 'discord.key'));
  cert = fs.readFileSync(path.join(CERT_DIR, 'discord.crt'));
} catch (err) {
  console.error('[sink] TLS certificate missing:', err.message);
  process.exit(1);
}

const httpsServer = https.createServer({ key, cert }, handler);
httpsServer.listen(TLS_PORT, '0.0.0.0', () => {
  console.log(`[sink] Discord-compatible HTTPS on 0.0.0.0:${TLS_PORT}`);
});
```

Why this works:

- The app’s `fetch('https://discord.com/...')` resolves to this container and validates the certificate against `discord.com`. The local CA is in `NODE_EXTRA_CA_CERTS`.
- The sink accepts any `/api/webhooks/...` path and returns 200. The app records `HTTP 200` in `sms_log`; VDP resolves the status.
- Mail webhook payloads include the original `to`; the UI and JSON preserve it.
- Support status test webhooks can POST to `http://webhook-sink:8080/status` and get a stored event.
- The UI renders payloads with `textContent`, so captured email HTML cannot execute in the sink.
- The HTTP listener is internal-only except for the published loopback UI port. The HTTPS listener is internal-only; it is never published.

#### 5.8.6 `local-services/dex/config.yaml`

```yaml
issuer: http://localhost:5556/dex

storage:
  type: sqlite3
  config:
    file: /var/dex/dex.db

web:
  http: 0.0.0.0:5556

oauth2:
  skipApprovalScreen: true
  passwordConnector: local

logger:
  level: info

staticClients:
  - id: todoer-offline
    name: Todoer
    secret: todoer-offline-secret
    redirectURIs:
      - http://localhost:3000/auth/oauth/callback

enablePasswordDB: true
staticPasswords:
  - email: demo@todoer.local
    username: demo
    userID: demo-user
    # bcrypt hash of the password "todoer"
    hash: "$2b$10$Lsx9OQU.o8O9Xfk0WaREqug97kfuv7NPZsbESFY0RFfTE3nlFH.vG"
```

Usage:

- Browser: `http://localhost:5556/dex/auth`.
- App server: `http://dex:5556/dex/token` and `http://dex:5556/dex/userinfo`.
- Demo login: `demo@todoer.local` / `todoer`.
- The app creates a local Todoer account on first login with `verified=1`, matching Google’s flow.
- `skipApprovalScreen: true` mimics a first-party Google client. If Dex still shows a consent page, accept it; this is not a failure.
- The fixed client secret and demo password are intentional local-lab conveniences. For LAN exposure, change both:
  1. generate a new bcrypt hash (the app image has `bcryptjs`):
     ```bash
     docker run --rm --entrypoint node todoer-app:offline \
       -e "console.log(require('bcryptjs').hashSync(process.env.NEW_PASSWORD, 10))" \
       -e NEW_PASSWORD='your-new-password'
     ```
  2. replace `hash:` in `config.yaml`;
  3. replace `secret:` and the app’s `GOOGLE_CLIENT_SECRET` in `docker-compose.offline.yml`;
  4. `docker compose ... up -d --force-recreate dex app`.
- Do not expose Dex beyond loopback without HTTPS and a changed secret.

#### 5.8.7 Mailpit

- Image: `axllent/mailpit:v1.34.0` (pin the digest at bundle time).
- SMTP: `mailpit:1025` from the app container.
- UI: `http://127.0.0.1:8025`.
- Persistence: `MP_DATABASE=/data/mailpit.db` on the `offline_mailpit` volume.
- No SMTP auth is configured; the SMTP port is not published to the host. Only containers on the offline network can reach it.
- Mailpit captures every message, including the original un-normalized `to` address. This is how the reset homograph behaviour remains testable offline.

Optional one-inbox mode (mail + 2FA + VDP in the sink UI):

```yaml
      - MAIL_TRANSPORT=webhook
      - MAIL_WEBHOOK_URL=http://webhook-sink:8080/mail
```

Add those to the `app` environment and restart the app. The sink `/mail` endpoint stores the full payload, including `to`. Mailpit can stay running; it simply receives no mail in this mode. The default remains SMTP + Mailpit because it preserves the most email semantics (SMTP envelope, HTML rendering, attachments, Mailpit API).

#### 5.8.8 `scripts/offline-up.sh`

```bash
#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is required." >&2
  exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "Docker Compose v2 is required." >&2
  exit 1
fi

if [ ! -f .env.offline ]; then
  cp .env.offline.example .env.offline
  secret="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  tmp="$(mktemp)"
  awk -v s="$secret" '/^SUPPORT_SESSION_SECRET=/{print "SUPPORT_SESSION_SECRET=" s; next} {print}' \
    .env.offline > "$tmp"
  mv "$tmp" .env.offline
  chmod 600 .env.offline
  echo "Created .env.offline with a random support session secret."
fi

mkdir -p offline-data/uploads

COMPOSE=(docker compose --env-file .env.offline -f docker-compose.offline.yml)

for image in \
  todoer-app:offline \
  todoer-admin:offline \
  todoer-support:offline \
  todoer-webhook-sink:offline \
  todoer-certgen:offline \
  axllent/mailpit:v1.34.0 \
  ghcr.io/dexidp/dex:v2.46.1; do
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    echo "Missing image: $image" >&2
    echo "Load the offline bundle first: docker load -i images/todoer-offline-images.tar" >&2
    exit 1
  fi
done

echo "Generating/renewing offline certificates..."
read_ca_fingerprint() {
  docker run --rm -v todoer-offline_offline_certs:/certs \
    --entrypoint cat todoer-app:offline /certs/offline-ca.crt 2>/dev/null \
    | sha256sum | awk '{print $1}' || true
}
CA_BEFORE="$(read_ca_fingerprint)"
"${COMPOSE[@]}" run --rm --pull never certgen
CA_AFTER="$(read_ca_fingerprint)"

echo "Starting Todoer offline stack..."
"${COMPOSE[@]}" up -d --no-build

if [ "$CA_BEFORE" != "$CA_AFTER" ]; then
  echo "Local CA changed; recreating app so NODE_EXTRA_CA_CERTS is reloaded."
  "${COMPOSE[@]}" up -d --no-build --force-recreate app
fi
# The sink always reloads its server certificate; force it even when only the leaf changed.
"${COMPOSE[@]}" up -d --no-build --force-recreate webhook-sink

echo "Waiting for the app to become healthy..."
for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:3000/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if ! curl -fsS http://127.0.0.1:3000/healthz >/dev/null 2>&1; then
  echo "App did not become healthy. Recent logs:" >&2
  "${COMPOSE[@]}" logs --tail 80 app >&2
  exit 1
fi

echo
echo "Todoer offline is up:"
echo "  App:      http://localhost:3000"
echo "  Admin:    http://localhost:3001"
echo "  Support:  http://localhost:3002"
echo "  Mailpit:  http://localhost:8025"
echo "  Dex:      http://localhost:5556/dex/auth"
echo "  Sink:     http://localhost:8088"
echo
echo "Dex demo login: demo@todoer.local / todoer"
echo "Admin login:    ${ADMIN_USERNAME:-Entityy} / ${ADMIN_PASSWORD:-followmeonX:@entit_yy}"
echo
echo "For 2FA, set a profile webhook to https://discord.com/api/webhooks/local/<name>."
echo "For VDP, set the admin webhook to https://discord.com/api/webhooks/local/vdp."
```

Notes:

- If `OFFLINE_BIND` is changed to `0.0.0.0`, the printed `localhost` URLs still work only on the Docker host. Read the LAN warning in §10.4.
- If `curl` is unavailable, use `wget -qO-`; do not make the whole stack depend on curl.
- `offline-up.sh` fingerprints `offline-ca.crt` before and after `certgen`, runs `certgen` with `--pull never`, and force-recreates `app` when the CA changed and `webhook-sink` on every run. This closes the “new certificate, old process” gap. See §10.3 for manual rotation.
- If `docker compose run` still tries to build because the image is absent, the earlier image preflight fails first. Do not remove that preflight.
- `--no-build` is intentional. Building offline is not supported; images come from the bundle.

#### 5.8.9 `.env.offline.example`

```dotenv
# Todoer offline stack. Copy to .env.offline and keep it private.
# All ports bind to loopback by default. Do not set 0.0.0.0 unless you
# understand the LAN/TLS/passkey implications in the deployment doc.

OFFLINE_BIND=127.0.0.1
OFFLINE_SUBNET=172.30.0.0/24
OFFLINE_SINK_IP=172.30.0.10

APP_PORT=3000
ADMIN_PORT=3001
SUPPORT_PORT=3002
MAILPIT_UI_PORT=8025
DEX_PORT=5556
SINK_UI_PORT=8088

# offline-up.sh replaces this placeholder with 32 random bytes.
SUPPORT_SESSION_SECRET=replace-with-random-hex

# These defaults preserve the app's intentional default-credential vulnerability.
# For LAN exposure, change them and store the values in a password manager.
ADMIN_USERNAME=Entityy
ADMIN_PASSWORD=followmeonX:@entit_yy
```

`docker compose` may warn about the `@`/`:` characters only if the value is quoted incorrectly. Do not wrap values in quotes unless they contain `#` or leading/trailing spaces.

### 5.9 Phase 8 — installer, env examples, README, CI

#### 5.9.1 `.env.example` (online)

Merge new keys into the existing file; do not remove existing keys. Keep comments explaining that unset mail values fall back to Brevo. Proposed final content:

```dotenv
# ── Online deployment ─────────────────────────────────────────────
DEPLOYMENT_MODE=online
APP_DOMAIN=yourdomain.com
ADMIN_DOMAIN=admin.yourdomain.com
SUPPORT_DOMAIN=support.yourdomain.com
LE_EMAIL=you@example.com
APP_URL=https://yourdomain.com
SUPPORT_URL=https://support.yourdomain.com

# ── Mail (Brevo by default; override only deliberately) ───────────
BREVO_USER=yourdetails@smtp-brevo.com
BREVO_KEY=Your-brevo-key
BREVO_FROM=noreply@yourdomain.com
MAIL_TRANSPORT=smtp
# MAIL_FROM=noreply@yourdomain.com
# SMTP_HOST=smtp-relay.brevo.com
# SMTP_PORT=587
# SMTP_SECURE=false
# SMTP_USER=
# SMTP_PASS=
# MAIL_WEBHOOK_URL=
# MAIL_WEBHOOK_TOKEN=

# ── Google OAuth (defaults are Google; override only for offline) ─
GOOGLE_CLIENT_ID=your-google-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-google-client-secret
GOOGLE_REDIRECT_URI=https://yourdomain.com/auth/oauth/callback
# GOOGLE_AUTH_URL=https://accounts.google.com/o/oauth2/v2/auth
# GOOGLE_TOKEN_URL=https://oauth2.googleapis.com/token
# GOOGLE_USERINFO_URL=https://www.googleapis.com/oauth2/v3/userinfo

# ── Admin / support ───────────────────────────────────────────────
ADMIN_USERNAME=Admin-username
ADMIN_PASSWORD=admin-password
SUPPORT_SESSION_SECRET=support-session-key
```

Important: `setup.py`’s `create_env()` parses this file line by line and substitutes keys present in its `values` dict. Keep one `KEY=value` per line, keep comments, and do not add Compose `${...}` expressions here. Compose handles interpolation in `docker-compose.yml`.

#### 5.9.2 `setup.py`

Goal: preserve the online wizard and add an offline path. Existing `--config` files without `MODE` must default to online.

Required changes:

1. Add `--mode {online,offline}` and an interactive first question:
   - `online` (default)
   - `offline`
2. Make config validation mode-aware:
   - `REQUIRED_ONLINE_CONFIG`: current `DOMAIN`, `LE_EMAIL`, `BREVO_*`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`.
   - `REQUIRED_OFFLINE_CONFIG`: nothing beyond optional admin fields; all offline defaults are valid.
   - `MODE=offline` in a config file must not require domain/Brevo/Google keys.
3. `check_prereqs(mode)`:
   - both: Docker, Docker Compose v2.
   - online: git only if the repository is not already present.
   - offline: no git requirement; the bundle contains the files.
4. `get_repo(mode)`:
   - online: unchanged behaviour.
   - offline: if `server.js` and `docker-compose.offline.yml` exist, use the current directory; otherwise die with “extract the offline bundle first”. Never attempt `git clone`.
5. `get_domain_info()` and the `ifconfig.me` call: online only. Offline never makes an outbound request.
6. `get_brevo()` and `get_google_oauth()`: online only.
7. `get_admin_creds(mode)`:
   - online: unchanged.
   - offline: default to the intentional `Entityy` / `followmeonX:@entit_yy` values; print a prominent warning. Allow the user to set different values. Do not silently generate random credentials, because that changes the intentional default-credential behaviour.
8. `create_dirs(mode)`:
   - online: unchanged (`certs`, `vhost.d`, `html`, `acme`, `data`, `uploads`, touch `todoer.db`).
   - offline: `offline-data`, `offline-data/uploads`; do not create proxy directories or touch the online DB.
9. `create_env()`: online only, unchanged except new keys.
10. New `create_offline_env(values)`:
    - copy `.env.offline.example` to `.env.offline`;
    - substitute `SUPPORT_SESSION_SECRET` with `secrets.token_hex(32)`;
    - substitute `ADMIN_USERNAME`/`ADMIN_PASSWORD` if the user chose non-default values;
    - substitute any port/subnet values from the config;
    - `chmod 600`.
11. New `launch_offline()`:
    - `docker compose --env-file .env.offline -f docker-compose.offline.yml run --rm --pull never certgen`;
    - `docker compose --env-file .env.offline -f docker-compose.offline.yml up -d --no-build`;
    - on failure, print the compose output and exit;
    - never call `git pull` or `docker compose pull`.
12. New `wait_for_offline()`:
    - poll `http://127.0.0.1:3000/healthz`, `3001/healthz`, `3002/healthz`, `8025/`, `8088/health`, and Dex discovery `http://127.0.0.1:5556/dex/.well-known/openid-configuration`;
    - timeout 120 s;
    - print recent logs on failure.
13. New `success_offline()`:
    - print app/admin/support/Mailpit/Dex/sink URLs;
    - print Dex demo credentials and the admin credentials actually in use;
    - print the 2FA/VDP local webhook examples;
    - print the loopback warning and where to find logs.
14. Online `main()` path: keep the current prompts, output, `create_docker_override`, `launch`, `wait_for_https`, and `success` exactly as they are, apart from the mode selection and new env values.
15. Offline `main()` path must not call `create_docker_override`, `ifconfig.me`, Brevo prompts, Google prompts, or Let’s Encrypt waits.

CLI examples:

```bash
python3 setup.py --mode online
python3 setup.py --mode offline
MODE=offline
OFFLINE_BIND=127.0.0.1
ADMIN_USERNAME=Entityy
ADMIN_PASSWORD=followmeonX:@entit_yy
python3 setup.py --config offline.conf
```

Do not change the banner, colour helpers, or existing online success output unless required for the new keys.

#### 5.9.3 `README.md`

Add a “Deployment modes” section near the top and an “Offline deployment” section after the online quickstart. The offline section must include:

- **What offline means:** no internet at runtime; all dependencies are local containers. Building the images and pulling Dex/Mailpit happen on a connected prep host.
- **Bundle import:**
  ```bash
  docker load -i images/todoer-offline-images.tar
  cd src
  cp .env.offline.example .env.offline
  ./scripts/offline-up.sh
  ```
- **URLs and credentials:** app `http://localhost:3000`, admin `http://localhost:3001`, support `http://localhost:3002`, Mailpit `http://localhost:8025`, Dex `http://localhost:5556/dex/auth`, sink `http://localhost:8088`; Dex `demo@todoer.local` / `todoer`; admin defaults (with warning).
- **Email:** use Mailpit; read verification/reset/invite mail there. Optional webhook mode via `MAIL_TRANSPORT=webhook` and `MAIL_WEBHOOK_URL=http://webhook-sink:8080/mail`.
- **2FA:** set profile webhook to `https://discord.com/api/webhooks/local/<name>`; codes appear in the sink. Do not use a real Discord URL offline.
- **VDP:** set admin webhook to `https://discord.com/api/webhooks/local/vdp`; reports appear in the sink.
- **Google:** use “Sign in with Google”; Dex demo login; local accounts are auto-created/verified.
- **Support:** OAuth login works; status probes use internal container URLs. For status webhook subscriptions, use `http://webhook-sink:8080/status` because support fetches server-side from its own container, not from the browser.
- **Passkeys:** use `http://localhost:3000`, never `http://127.0.0.1:3000`; WebAuthn’s RP ID must match. LAN passkeys require HTTPS and a trusted certificate; they are not supported by the default loopback profile.
- **LAN warning:** default bind is `127.0.0.1`; `0.0.0.0` exposes admin/support/Mailpit/sink with default credentials and plain HTTP. Use SSH tunnels or a TLS reverse proxy.
- **Backups:** `offline-data/`, support volume, Dex volume, sink volume, cert volume. Stop services before copying SQLite.
- **Upgrades:** load new images, `docker compose ... up -d --no-build`; back up first.
- **Troubleshooting:** the playbooks in §10.
- **Security:** the app is intentionally vulnerable; do not expose any port to an untrusted network.
- Link to this specification.

Do not replace the online instructions. Keep them valid.

#### 5.9.4 CI

Add a non-deploy workflow (`.github/workflows/ci.yml` or extend an existing CI file) with:

```yaml
name: CI
on:
  pull_request:
  push:
    branches: [master]

jobs:
  config:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Validate online compose
        run: docker compose config -q
      - name: Validate offline compose
        run: docker compose --env-file .env.offline.example -f docker-compose.offline.yml config -q
      - name: Check for runtime CDN references
        run: |
          ! grep -RInE --include='*.html' --include='*.css' \
            'fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com' \
            public admin/public support/public
      - name: Syntax check
        run: |
          node --check server.js
          node --check lib/mailer.js
          node --check admin/server.js
          node --check support/server.js
          node --check local-services/webhook-sink/server.js
      - name: Shell check
        run: shellcheck scripts/*.sh local-services/certgen/gen-certs.sh

  build:
    runs-on: ubuntu-latest
    needs: config
    steps:
      - uses: actions/checkout@v4
      - name: Build app images
        run: docker compose -f docker-compose.offline.yml build app admin support webhook-sink certgen
      - name: Pull pinned local-service images
        run: |
          docker pull axllent/mailpit:v1.34.0
          docker pull ghcr.io/dexidp/dex:v2.46.1
      - name: Smoke boot
        run: |
          cp .env.offline.example .env.offline
          docker compose --env-file .env.offline -f docker-compose.offline.yml up -d --no-build
          # poll /healthz, then always print logs and tear down
```

Notes:

- Do not run the offline E2E on every push unless CI has Docker and enough time; a periodic/manual job is fine.
- The existing `.github/workflows/deploy.yml` remains unchanged: `git pull && docker compose up -d --build` must keep working with the base + user override.
- Do not add `--no-build` to the deploy workflow; online still builds from source.

---

## 6. Risk Register

This section is mandatory reading. Each risk has an explicit mitigation and a test. If a mitigation is not implementable, stop and redesign; do not ship the risk silently.

### 6.1 Mail adapter (`lib/mailer.js`)

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| A new env var is missing online | Mail silently stops working | Defaults reproduce Brevo exactly; `BREVO_*` remain fallbacks; never require `MAIL_*` at boot | Boot with only the current `.env`; send a test verification email |
| `MAIL_FROM`/`BREVO_FROM` unset | Nodemailer `from` error or changed sender | Fallback `noreply@localhost`; preserve `"Todoer" <addr>` formatting | Send with `BREVO_FROM` set and unset |
| `SMTP_USER`/`SMTP_PASS` empty | Auth fails or empty auth sent | Only set `auth` when user or pass exists; fallback to `BREVO_*` | Offline Mailpit (no auth) and online Brevo (auth) |
| `SMTP_PORT` parsed as string | Wrong port/TLS | Parse integer with default 587 | `docker compose config` + send |
| `SMTP_SECURE` truthiness bug | TLS handshake fails | Central `bool()` parser accepts only `1/true/yes/on` | Unit test each value |
| Timeouts set by default | Slow Brevo sends now fail | Set timeout options only when env vars are defined | Online send with defaults; compare nodemailer options |
| Webhook URL missing/invalid | Registration 500 | Throw only on send, with a clear message; same 500 shape as SMTP failure | Set `MAIL_TRANSPORT=webhook` with no URL; register |
| Webhook uses `http://` online | Credentials/codes in cleartext | Reject non-HTTPS in online mode; allow HTTP only for offline sink | Unit test both modes |
| Webhook SSRF | App posts to an attacker host | URL is operator-controlled env, not user input; document; optional bearer token | Code review; no user-controlled URL path |
| Webhook token leaked in logs | Secret disclosure | Never log headers or URL; log only HTTP status | Grep logs after a send |
| `to` accidentally normalized | Breaks intentional reset homograph vulnerability | Pass `to` through untouched; no trimming/normalization in adapter | Send reset to `vìctim@example.com`; inspect Mailpit recipient |
| Reset goes to DB address | Vulnerability fixed by accident | Keep `to: email` at the reset call site; code review + test | Register victim, request reset with homograph, check `to` |
| Duplicate sends/retries | Multiple codes/links | Do not retry inside the adapter; callers already control retries | Mailpit count after one request |
| Large HTML/attachments | Sink rejects or memory spike | Sink 1 MB limit; current mails are small; document attachment limitation | Oversize body test returns 400, app surfaces 500 |
| Mail body/code logged | Secret disclosure | Adapter logs no body; caller error logging already exists but does not include HTML | Inspect logs after registration |
| `fetch` hangs | Request hangs | `AbortSignal.timeout` (default 10 s) for webhook | Point at a blackhole IP; request returns 500 in ~10 s |
| Webhook returns non-2xx | Silent failure | Throw on non-2xx; caller returns existing 500 | Sink returns 500; register |
| Mailpit SMTP auth mismatch | Mail not delivered | Offline sets no auth; adapter omits auth | Send offline |
| Brevo STARTTLS behaviour changes | Online mail fails | Keep `secure:false`, port 587, do not set `requireTLS` by default | Staging send |

### 6.2 Main app configuration

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| `DB_PATH` points at a directory | `SQLITE_CANTOPEN` / crash | Preflight detects directory and exits with a clear message; installer touches file | Create a directory named `todoer.db`, start app |
| `DB_PATH` parent missing | Open fails | `mkdirSync(dirname, {recursive:true})` before open | Point at a new nested path |
| `UPLOADS_DIR` missing | Upload/extract fails | `mkdirSync` at startup; default unchanged | Delete dir, restart, upload |
| `UPLOADS_DIR` changed but DB paths old | Downloads 404 | Do not change online default; offline uses same `/app/uploads`; document migration | Import DB, download existing file |
| Google URL typo | OAuth login fails | Defaults are exact current URLs; validate only when set | Click Google login online/offline |
| Offline token URL left on HTTPS Google | No internet; login fails | Offline Compose sets all three URLs; setup checks discovery | Dex login E2E |
| Online token URL changed to HTTP | Token/secret in cleartext | Document HTTPS requirement; do not add code that rewrites it | Code review; staging |
| App now boots with no env | Must remain true | No top-level throw from mailer/OAuth | `env -i node server.js` (with DB path) |
| Passkey RP ID mismatch | Passkeys fail | Offline `APP_URL=http://localhost:3000`; docs forbid `127.0.0.1` | Register/login passkey at localhost |
| OAuth state timer leak | Memory growth | Existing intentional bug; do not fix; offline lab usage low | Note in operations |
| Health endpoint leaks data | Info disclosure | Return only `{ok:true/false}`; no counts/paths/versions | Curl `/healthz` |
| Health endpoint DB error hides | False healthy | Query a real table; return 503 on error | Rename DB, check 503 |
| `DEPLOYMENT_MODE` mis-set | Webhook HTTP gate wrong | Lowercase parse; default online; validate `offline` explicitly | Config tests |

### 6.3 Support service

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| Public/internal URL swapped | Browser redirected to `app:3000` or server calls `localhost` | Explicit constants; code review each use; comments | Offline support login; online support login |
| `TODOER_APP_URL` not passed | Falls back to localhost | Compose passes `${APP_URL}`; code falls back to `APP_URL` | `docker compose config`; support login |
| `SUPPORT_URL` not passed to app | OAuth redirect base `localhost:3002` | Add `SUPPORT_URL` to app env | Support OAuth online |
| Secure cookie on HTTP | Login loop | `SUPPORT_COOKIE_SECURE=false` offline; default online unchanged | Support login offline; cookie inspect |
| Insecure cookie on HTTPS online | Session theft | Default remains `NODE_ENV=production`; do not set false online | Cookie inspect online |
| Component upsert overwrites manual URLs | Status checks wrong | Only description/check_url; back up DB; no admin UI | Compare before/after; custom SQL edit test |
| Existing support DB keeps stale URLs | Status outage | Upsert on boot; document restart | Upgrade existing volume |
| `ON CONFLICT(name)` unsupported | Boot SQL error | Node sqlite3 bundled SQLite supports it; test on existing DB | Boot with old DB |
| CSP blocks iframe | Support widget blank | CSP uses public app URL; offline localhost | Open widget |
| Status probes use public URL | Offline probes fail | Internal URLs for app; self internal for support | `/api/status` offline |
| Support status webhook uses `localhost:8088` | Support container hits itself | Document `http://webhook-sink:8080/status` | Subscribe and inspect sink |
| Session secret random per boot | Users logged out | Compose/offline-up set a fixed secret | Restart support; session survives |
| Support DB volume permissions | SQLite write fails | Runs as root; named volume; test | Chat send |
| OAuth state mismatch | Login fails | Public `SUPPORT_URL` must match app’s client base exactly | Login E2E |

### 6.4 Admin service

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| `DB_PATH` wrong | Admin 500 / `SQLITE_CANTOPEN` | Env + preflight; default `/app/todoer.db`; offline `/app/data/todoer.db` | Admin stats offline |
| `UPLOADS_DIR` wrong | Reset leaves/erases wrong files | Env; default `/app/uploads`; offline same as app | Create file, reset, check |
| Admin starts before schema | Stats queries fail | Offline `depends_on: app: service_healthy`; healthz queries users | Cold start |
| Relay IP not trusted | Live feed silent | Offline subnet `172.30.x`; docs warn against 10.x; `RELAY_COOKIE` fallback | Open feed, post message, admin SSE |
| Relay cookie invalid | Relay reconnects forever | Document; prefer 172.x subnet | Logs |
| Default credentials exposed | Admin takeover | Intentional vuln preserved; loopback default; LAN warning | Login with defaults |
| VDP URL validation rejects local | VDP not configured | Local URL uses exact `https://discord.com/api/webhooks/` prefix | Save setting |
| Admin reset destroys data | Data loss | Intentional feature; back up; requires `RESET` | Staging only |
| Chart.js local path wrong | Dashboard charts blank | Absolute `/vendor/chart.umd.min.js`; check console | Dashboard load |

### 6.5 Online Compose

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| `${APP_DOMAIN}` unset | Proxy routes to placeholder | `:-` defaults; override remains authoritative | `docker compose config` |
| `SUPPORT_URL` interpolation empty | Support OAuth broken | `.env.example` includes it; app falls back as before | Config + login |
| `SUPPORT_URL` added to app changes behaviour | None negative; enables intended OAuth | Document as bug fix; test OAuth | Support login |
| Environment list duplicates | Last value wins unpredictably | Keep list syntax; rely on Compose merge; test with real override | `docker compose config` |
| `MAIL_FROM` empty string | Adapter fallback must work | `||` fallback; test | Send online |
| `SMTP_HOST` default typo | Mail fails | Exact `smtp-relay.brevo.com`; test | Send |
| Proxy removed accidentally | Outage | Do not touch proxy/acme services; diff config | `docker compose up` |
| Ports added to app | Direct HTTP exposure | No `ports:`; review | `docker compose config` |
| `.env` committed | Secret leak | `.gitignore` covers; no commit | `git status` |
| Override file overwritten | Production config lost | Never write it; installer only writes for new online setups | `git status`/backup |
| DB file mount directory | App crash | Installer touches file; preflight clear error; README note | Fresh manual setup |
| Image names changed | Deploy pulls wrong image | Keep builds; no `image:` change online | Deploy staging |

### 6.6 Assets

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| Handlebars missing | Home page JS error | Vendor exact file; check network/console | Home load |
| Chart.js missing | Admin charts blank | Vendor exact file | Dashboard |
| DOMPurify missing | Chat XSS/sanitization broken | Vendor exact 3.1.6 | Chat render |
| Version drift | XSS or rendering change | Exact versions; checksums; no upgrades | Diff checksums |
| Fonts missing | Cosmetic fallback | Local `@font-face` or remove import + fallback | Visual check |
| Remote `@import` left | Offline request/hang | CI grep; manual devtools | Offline load |
| SRI/crossorigin left | Local script blocked | Remove `crossorigin`; no SRI needed | Console |
| Caching old CDN | Mixed behavior | Versioned filename; browser hard reload | Cache-bust |
| Supply-chain tamper | Malicious JS | Checksums; pinned URLs; review | SHA-256 |

### 6.7 Build and air-gap

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| `npm ci` lock mismatch | Build fails | Generate locks; `npm ci` in clean container | CI build |
| `sqlite3` native binary missing | Container crash | Build on matching platform; test `require('sqlite3')`; bundle final images | Boot |
| Node base digest wrong/arch | Build/pull fails | Pin multi-arch digest; test amd64/arm64; record | `docker buildx` |
| Alpine version changes | Native module ABI issue | Pin digest; fallback known-good tag | Boot |
| `.dockerignore` missing per context | Wrong `node_modules` copied | Add admin/support ignore files | Inspect image |
| Root `.dockerignore` too broad | Missing public assets | Keep `public`, `package*.json`; review | Build + load |
| Image tags mutable | Offline bundle drift | Save images; record digests; `pull_policy: never` | `docker image inspect` |
| Dirty git tree | Bundle missing changes | Commit before bundle; or controlled rsync | Manifest commit hash |
| Architecture mismatch | Exec format error | `PLATFORM` + manifest; verify `Architecture` | `docker run` |
| Bundle too large | Disk full | Document size; prune build cache; use `docker save` only needed images | `du` |
| Offline host lacks Docker | Cannot start | Prerequisite docs; offline Docker packages | Preflight |
| Rootless Docker | Port/volume issues | Test; document; avoid <1024 host ports | Rootless test |
| SELinux | Bind mount denied | Document `:Z`/chcon; test Fedora | Mount |
| Build needs internet | Offline build fails | Prebuild images; never claim offline source builds | Air-gap test |

### 6.8 Offline Compose and networking

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| Port 3000/3001/3002/8025/5556/8088 in use | Start fails | Configurable ports; `offline-up.sh` clear error; `ss -ltn` check | Occupy port |
| Subnet `172.30.0.0/24` collides | Network create fails | Configurable `OFFLINE_SUBNET`; preflight `docker network inspect`; docs | Collision test |
| Sink IP outside subnet | Compose error / unreachable | Validate `OFFLINE_SINK_IP` in subnet; docs; script check | Bad IP test |
| Sink IP changes without `extra_hosts` | TLS connection to real/nowhere | Both use `OFFLINE_SINK_IP`; restart app | Change both |
| `extra_hosts` missing | App hits real Discord | Compose includes; verify `getent hosts discord.com` in app | Exec test |
| Online and offline same project name | Container/volume collision | `name: todoer-offline`; distinct container names; distinct data | Run both |
| Online and offline share DB | Corruption/leak | Offline `./offline-data`; docs; no same bind | Inspect mounts |
| DB file created as directory | App crash | Directory mount + DB_PATH; preflight | Fresh start |
| SQLite journal lost | Corruption | Directory mount; named volumes | Restart/crash test |
| Certgen not run | App TLS fails | `depends_on` completed; `offline-up.sh run` | Fresh start |
| Cert volume permission | Sink/app cannot read | Root containers; 644 CA/cert; 600 key; test | Start |
| App starts before sink | 2FA later fails | Sink healthcheck + depends; app doesn't need sink at boot | Boot then 2FA |
| Admin starts before schema | Stats fail | app healthy dependency | Cold start |
| IPv6 source address | WS relay rejected | `enable_ipv6: false`; 172.x | Relay |
| Docker Desktop networking | Static IP/host mapping quirks | Document supported profiles; test Docker Desktop | mac/Windows |
| Rootless port 443 in container | Bind fails | Test; fallback HTTP relaxation (last resort) | Rootless |
| `pull_policy` unsupported | Compose error | Require Compose ≥2.22 or remove key; docs | Version check |
| Offline compose drifts from online | Different app env | CI config compare; checklist; shared Dockerfiles | Review |
| `--env-file` not used | `.env` online values leak | `offline-up.sh` always passes; docs | Inspect config |

### 6.9 TLS, CA, and `discord.com` mapping

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| Cert lacks `DNS:discord.com` | Node TLS rejects | SAN includes it; certgen test | `openssl x509 -text` |
| CA not trusted by Node | TLS rejects | `NODE_EXTRA_CA_CERTS`; restart app | 2FA send |
| CA path typo/unreadable | TLS rejects | Compose path `/certs/offline-ca.crt:ro`; permissions | Inspect |
| Cert expired/clock skew | TLS rejects | 825 days; `-checkend`; NTP/manual clock docs | `openssl x509 -dates` |
| CA rotated without app restart | TLS rejects | Restart app on CA fingerprint change | Rotation test |
| Sink listens on 8443 | URL must include port, admin regex rejects | Listen on 443; no port in URL | Save VDP URL |
| Real Discord reachable | Webhooks leak to internet | `extra_hosts`; offline host no WAN; verify | `getent`/fetch test |
| `extra_hosts` affects online | Online uses no offline compose | No alias in online file | Online 2FA |
| Cert/key world-readable | Local key theft | 600 key, 644 cert/CA; volume not published | `ls -l` |
| CA key lost | Future rotations fail | Back up volume; regenerate + restart | Backup/restore |
| Browser visits sink HTTPS | Cert warning/untrusted | Sink HTTPS is internal; users use HTTP 8088 UI | Docs |
| Host clock wrong | Cert not yet valid | Set clock first; regenerate after fix | Date check |
| Docker DNS override ignored | App hits real Discord | Static IP + `/etc/hosts`; verify from container | Exec |
| HTTP relaxation enabled online | Webhook downgrade | Never enable outside `offline`; code gate | Config test |

### 6.10 Webhook sink

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| UI exposed to LAN | OTP/reset leakage | Default loopback; warning; docs; no `0.0.0.0` without TLS | Port scan |
| Captured HTML XSS | Sink compromise | Render with `textContent`, not `innerHTML` | Submit `<img onerror>` |
| Disk fills | Host outage | Retention 7 days, max 10k, 1 MB body; volume monitoring | Load test |
| JSONL corruption | Events lost | Parse per line; atomic tmp+rename; backup | Kill -9 test |
| Event loss on crash | Missing codes | Persist each event synchronously; acceptable lab risk | Crash test |
| Body parser DoS | Memory | 1 MB limit; destroy request | Oversize test |
| Mail token not set | Anyone on network can post | Internal HTTP only; optional token; loopback UI | Network test |
| Generic POST accepts anything | Noise | Intentional convenience for status tests; cap/retention | Post garbage |
| No auth on API | Local data read | Loopback; docs; optional future token | Curl from LAN |
| Time zone confusion | Wrong ordering | ISO UTC timestamps | Compare |
| Sink restart loses in-memory | Events missing | JSONL load on boot | Restart |
| Sink image missing | No 2FA/VDP | Bundle check; `pull_policy: never` clear error | Remove image |

### 6.11 Dex

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| Redirect URI mismatch | Dex refuses login | Exact `http://localhost:3000/auth/oauth/callback` in config and app | Login |
| Issuer/public vs internal | Token/userinfo fail | Browser public `localhost:5556`; app internal `dex:5556` | Login |
| Static hash wrong | Demo login fails | Verified bcrypt hash for `todoer`; test | Login |
| Fixed client secret | Local account takeover | Loopback only; change for LAN; docs | Security review |
| Demo password known | Local account takeover | Loopback; warning; change for LAN | Docs |
| Dex image command wrong | Container exits | Verify `serve /etc/dex/config.yaml` with image entrypoint | `docker logs` |
| Volume permissions | Dex cannot write SQLite | Named volume; official image ownership; test | Restart |
| Clock skew | Token/issuer issues | NTP/manual clock | Login |
| Approval screen | Extra click | `skipApprovalScreen: true`; accept if shown | Login |
| Userinfo missing email | App redirects `no_email` | Request `openid email profile`; Dex returns email | Login |
| Existing Google accounts don't map | Users can't OAuth | Document; password login; don't auto-merge by provider id | Migration test |
| No healthcheck | App waits only started | Setup polls discovery; docs | Boot |
| Dex exposed to LAN | Credential attack | Loopback default; LAN warning | Port scan |

### 6.12 Mailpit

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| Wrong SMTP host/port | No mail | Compose `mailpit:1025`; adapter config | Register |
| `MP_DATABASE` unset | Messages lost on restart | Set `/data/mailpit.db`; volume | Restart |
| Volume permission | DB write fails | Named volume; official image; test | Restart |
| UI exposed | Mail leakage | Loopback default | Port scan |
| No SMTP auth | Local abuse | SMTP not published; internal network only | Network test |
| Version drift | UI/API changes | Pin v1.34.0 + digest | Inspect |
| Mailbox confusion | Wrong code | UI shows `To`; test homograph | Reset test |
| Large mail | UI slow | Current mails small; retention config | Load |

### 6.13 Installer

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| Online prompts changed | User confusion/regression | Keep order/output; add mode first | Run online config |
| Offline makes internet calls | Fails air-gap | Skip DNS/ifconfig/Brevo/Google; code audit | Air-gap run |
| Offline `git clone` | Fails/no repo | Require bundle; no clone | Air-gap run |
| `.env` overwritten | Production loss | Never overwrite existing `.env` without confirm; backup | Existing install |
| `.env.offline` permissions | Secret leak | `chmod 600` | `ls -l` |
| Session secret placeholder left | Sessions reset | Generate random; verify not placeholder | Restart |
| Admin default creds | Intentional vuln | Preserve; warn; offer change | Login |
| Compose version old | `depends_on` condition fails | Check version; docs | Old compose |
| Image missing | Start fails | Preflight; clear load instructions | Remove image |
| Ports busy | Start fails | Preflight/hint | Occupy port |
| Wrong URL printed | Users can't connect | Derive from `OFFLINE_BIND`; docs | 0.0.0.0 test |
| Online TLS wait in offline | Hangs | Separate wait function | Offline run |
| Config file mode missing | Offline treated online | Default online; document `MODE=offline` | Old config |

### 6.14 CI and documentation

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| CDN grep false positive in vendor | CI fails | Scan HTML/CSS only, or exclude `vendor/` minified files | CI |
| CI builds too slow | Blocked PRs | Separate build job; cache; optional E2E | CI timing |
| Deploy workflow changed | Outage | Do not edit `deploy.yml` | Review |
| Docs drift | Wrong operations | Link spec; update README with exact commands | Review |
| Shellcheck missing | Script bug | Install/use shellcheck; test scripts | CI |
| Offline compose not validated | Syntax error | `docker compose config -q` | CI |
| `pull_policy` unsupported in CI compose | CI fails | Version check; fallback remove key | CI |

### 6.15 Cross-cutting risks

| Risk | Impact | Mitigation | Test |
|---|---|---|---|
| Running online and offline simultaneously | Port/volume/DB confusion | Distinct project, names, data, loopback ports; docs | Run both |
| Migrating online DB offline | Passkeys/OAuth/2FA break | Document RP ID, Dex sub, webhook URL changes; test | Migration rehearsal |
| Copying live DB while writing | Corruption | Stop app or use SQLite backup API; copy `-wal`/`-shm` | Backup test |
| Support DB stale components | Status wrong | Upsert; restart | Upgrade test |
| Backup omits named volumes | Data loss | Back up `offline_support`, `offline_dex`, `offline_sink`, `offline_certs`, `offline_mailpit` | Restore test |
| Rollback after cert/DB changes | Startup failure | Versioned images; restore data; regenerate certs | Rollback rehearsal |
| Host clock/NTP | TLS/OAuth failures | Document; check before start | Clock test |
| Architecture mismatch | Exec format | Bundle manifest; `PLATFORM` | `docker inspect` |
| Disk exhaustion | Outage | Monitor images/volumes/logs; retention | Disk test |
| Default creds on LAN | Takeover | Loopback; warning; change for LAN | Security review |
| Intentional vulns fixed accidentally | Challenge broken | §1.3 test matrix; code review | §8.3 |
| Offline still contacts internet | Air-gap claim false | No public URLs; CDN grep; network capture | Air-gap test |
| Online regression from new env | Outage | Defaults; staged deploy; rollback | §8.1 |

---

## 7. Failure Playbooks

Use these before changing code. Most offline failures are configuration or ordering, not application logic.

### 7.1 App exits with `SQLITE_CANTOPEN` or “DB_PATH is a directory”

- **Cause:** Docker created a directory at a single-file bind mount, or `DB_PATH` points at a directory.
- **Check:**
  ```bash
  docker compose ps
  docker compose logs app | tail -40
  ls -ld todoer.db offline-data/todoer.db
  ```
- **Fix online:** `touch todoer.db` on the host, then `docker compose up -d --force-recreate app admin`.
- **Fix offline:** use the directory mount in `docker-compose.offline.yml`; ensure `offline-data/` exists and `DB_PATH=/app/data/todoer.db`. Delete an accidentally created directory at `offline-data/todoer.db` only if it is empty and you have a backup.
- **Prevention:** preflight checks in app/admin and `offline-up.sh`.

### 7.2 Registration returns `Failed to send verification email`

- **Online:** check `BREVO_*`, `MAIL_TRANSPORT=smtp`, `SMTP_HOST`, `SMTP_PORT`, and app logs for the nodemailer error. Confirm the Brevo key is active and the sender is verified.
- **Offline:** check `SMTP_HOST=mailpit`, `SMTP_PORT=1025`, and Mailpit logs. Open `http://localhost:8025`.
- **Webhook mode:** check `MAIL_TRANSPORT=webhook`, `MAIL_WEBHOOK_URL`, sink health, and sink logs. A 4xx/5xx from `/mail` surfaces as the same 500.
- **Do not** change the app’s error string; tests and clients may rely on it.

### 7.3 Verification email arrives but the link points to the wrong host

- **Cause:** `APP_URL` is unset or wrong.
- **Check:** `docker compose exec app printenv APP_URL`.
- **Fix:** set the public browser origin (no trailing slash), recreate the app. Existing emails keep old links; re-request.

### 7.4 Password reset mail goes to the wrong address / not at all

- **Expected:** mail goes to the original submitted address, which may be a homograph of the registered address.
- **Check Mailpit/recipient:** `To` must equal the submitted string, not the normalized DB email.
- **If it goes to the DB address:** the call site was changed accidentally; restore `to: email`.
- **If 500:** mail transport failure; see 7.2.

### 7.5 Google login redirects to `accounts.google.com` offline

- **Cause:** one or more `GOOGLE_*_URL` values are missing; defaults are Google.
- **Fix:** set all three in the offline app environment:
  ```text
  GOOGLE_AUTH_URL=http://localhost:5556/dex/auth
  GOOGLE_TOKEN_URL=http://dex:5556/dex/token
  GOOGLE_USERINFO_URL=http://dex:5556/dex/userinfo
  ```
  Recreate the app. Verify `docker compose exec app printenv GOOGLE_AUTH_URL`.
- **Symptom after callback:** `token_exchange_failed` means the internal token URL or client secret is wrong. `no_email` means Dex scopes/userinfo are wrong.
- **Do not** change the OAuth state/postMessage code.

### 7.6 Support login loops or returns to `/login?error=...`

- **`state_mismatch`:** support session cookie was not sent. Check `SUPPORT_URL` matches the browser origin and `SUPPORT_COOKIE_SECURE=false` for HTTP offline.
- **`token_exchange_failed`:** `TODOER_APP_INTERNAL_URL` is wrong. Offline it must be `http://app:3000`; online it can be the public URL.
- **`invalid_userinfo`:** app OAuth token row missing or app URL wrong.
- **`access_denied` / invalid redirect:** app’s `SUPPORT_URL` must equal support’s public URL. Check `docker compose exec app printenv SUPPORT_URL` and `docker compose exec support printenv SUPPORT_URL`.
- **Cookie inspect:** DevTools → Application → Cookies → support origin → `connect.sid`; `Secure` must be off for HTTP, on for HTTPS.

### 7.7 Support status page shows everything “outage”

- **Cause:** seeded `check_url`s still point at `localhost:3000` from inside the support container.
- **Fix:** ensure `TODOER_APP_INTERNAL_URL=http://app:3000` and `SUPPORT_INTERNAL_URL=http://localhost:3002`, restart support. The upsert refreshes check URLs.
- **Check:** `docker compose exec support wget -qO- http://app:3000/healthz`.
- **Existing volume:** the upsert should fix it; if not, inspect `components` rows.

### 7.8 2FA webhook fails with `fetch failed` / TLS error

- **Check DNS:** `docker compose exec app getent hosts discord.com` must return the sink IP (`172.30.0.10`).
- **Check `extra_hosts`:** `docker compose config | grep -A2 extra_hosts`.
- **Check CA:** `docker compose exec app printenv NODE_EXTRA_CA_CERTS` and `ls -l /certs/offline-ca.crt`.
- **Check cert:** `openssl s_client -connect 172.30.0.10:443 -servername discord.com -CAfile offline-ca.crt` from a host with openssl, or a small Node TLS check.
- **Check sink logs:** `docker compose logs webhook-sink`.
- **Check app logs:** `[2FA] webhook delivery error: ...`.
- **If the URL uses `http://`:** the app rejects it at profile save (`must start with https://`). Use `https://discord.com/api/webhooks/local/<name>`.
- **If it uses `https://discord.com:8443/...`:** admin VDP validation rejects it; use 443.

### 7.9 VDP setting rejects the local URL

- The admin UI requires the exact prefix `https://discord.com/api/webhooks/`.
- Use `https://discord.com/api/webhooks/local/vdp` (no port, no `http`).
- The app itself does not validate the Discord prefix; the UI does. Do not weaken it.

### 7.10 Admin panel shows `SQLITE_CANTOPEN`

- Check `DB_PATH` and the mount:
  ```bash
  docker compose exec admin printenv DB_PATH
  docker compose exec admin ls -l /app/data/todoer.db
  ```
- Ensure app created the file first; admin depends on app healthy.
- Ensure the bind mount is a directory, not a single missing file.

### 7.11 Admin live feed doesn’t update

- **Cause:** relay WebSocket rejected because the peer IP is not `127.0.0.1`/`::1`/`172.x`.
- **Check:** `docker compose logs admin | grep relay`; app WS close code 1008.
- **Fix:** use `OFFLINE_SUBNET=172.30.0.0/24`; do not use `10.x`/`192.168.x`. Or set `RELAY_COOKIE` to a valid app JWT (advanced).
- **Test:** post a feed message; admin SSE should receive `feed:new`.

### 7.12 Dex container restarts or login page is blank

- `docker compose logs dex`.
- Verify the config mount: `docker compose exec dex cat /etc/dex/config.yaml`.
- Verify the command: `docker compose config | grep -A3 command`.
- Verify the DB volume is writable. If the official image runs as a non-root user, a bind-mounted `dex.db` may be unwritable; use the named volume.
- Verify the host clock.

### 7.13 Sink UI is empty

- `curl http://localhost:8088/health`.
- `docker compose logs webhook-sink`.
- Trigger a 2FA login or a VDP report.
- Confirm the app URL uses `https://discord.com/...`, not a direct sink URL.
- Confirm `extra_hosts` and the cert.

### 7.14 Port already allocated

- `ss -ltnp | grep -E '3000|3001|3002|8025|5556|8088'`.
- Change the corresponding `*_PORT` in `.env.offline` and re-run.
- Do not change `APP_PORT` without updating Dex’s redirect URI and `APP_URL`.

### 7.15 Network subnet collision

- `docker network ls`; `docker network inspect <net>`.
- Change `OFFLINE_SUBNET` and `OFFLINE_SINK_IP` together.
- Keep the subnet in `172.16.0.0/12`; otherwise the admin relay may fail.
- Recreate the project: `docker compose ... down` then up. Do not delete data volumes.

### 7.16 Passkeys fail offline

- Browser must use `http://localhost:3000`, not `127.0.0.1`, not a LAN IP.
- `APP_URL` must be exactly `http://localhost:3000`.
- WebAuthn requires a secure context; localhost is treated as secure. A LAN IP over HTTP is not.
- If the browser previously registered a passkey under a different RP ID, it cannot be used; register a new passkey.
- Do not change the passkey challenge code.

### 7.17 Page is unstyled or a JS library is missing

- DevTools Network: any request to `cdn.jsdelivr.net`, `cdnjs.cloudflare.com`, `fonts.googleapis.com`, or `fonts.gstatic.com` is a bug.
- Check the vendored file exists and the path is absolute.
- Run the CI CDN grep.
- Do not restore the CDN as a fallback; offline would hang.

### 7.18 Offline bundle images missing

- `docker image ls | grep todoer`.
- `docker load -i images/todoer-offline-images.tar`.
- Check `MANIFEST.txt` architecture matches `uname -m`.
- Do not run `docker compose build` on an air-gapped host; it needs the internet.

### 7.19 `docker compose up` tries to pull

- Ensure `--no-build` and `pull_policy: never`.
- Ensure all seven images are loaded.
- If Compose is too old for `pull_policy`, upgrade Compose or remove the key and use `--pull never` if supported.

### 7.20 Online deploy starts offline services or vice versa

- Online: `docker compose up -d --build` uses `docker-compose.yml` + `docker-compose.override.yml`.
- Offline: always `--env-file .env.offline -f docker-compose.offline.yml`.
- Never run bare `docker compose up` from a directory with both files expecting offline behavior; the online file is the default.
- Check `docker compose ls` and container names (`todoer-app` vs `todoer-offline-app`).

---

## 8. Verification

Run all matrices before calling the work done. Record results in the PR description or a verification log.

### 8.1 Online regression matrix

Use a staging host with real (or staging) Brevo/Google/Discord credentials. Do not test destructive admin reset against production.

| # | Check | Action | Expected |
|---|---|---|---|
| O1 | Compose renders | `docker compose config` with the real `.env` + override | Five services, no app/admin/support host ports, proxy 80/443 |
| O2 | Images build | `docker compose build` | All succeed; `sqlite3` loads |
| O3 | Stack starts | `docker compose up -d` | All healthy; proxy routes |
| O4 | App boot with no new env | Remove new vars from a copy of `.env`; start | App boots; no required-mail/OAuth error |
| O5 | Registration email | Register a new user | Brevo delivers; code works |
| O6 | Resend verification | Request resend | Brevo delivers; same code flow |
| O7 | Password reset | Request reset | Brevo delivers; `APP_URL` link works; token path unchanged |
| O8 | Invite email | Invite a new address | Brevo delivers; link uses `APP_URL` |
| O9 | Login / 2FA | Enable 2FA with a real Discord webhook; log in | Code delivered; verify works; `sms_log` row |
| O10 | VDP | Set a real Discord webhook in admin; submit report | Discord receives embed; `delivered` status |
| O11 | Google OAuth | Sign in / connect | Google flow works; account link/creation unchanged |
| O12 | Support OAuth | Sign in to support | App consent → callback → chat; no `localhost` redirect |
| O13 | Support chat | Send/delete/clear; auto-reply | Unchanged |
| O14 | Support status | Load `/status`; components | Public URLs; probes operational; incidents render |
| O15 | Admin login/stats | Login; stats; users; feed SSE | Unchanged |
| O16 | Admin DB/upload reset | Staging only, with backup | Wipes expected tables/uploads only |
| O17 | Files | Upload/download/archive/extract | Unchanged |
| O18 | Feed/WS | Post/delete; multiple browsers | Live updates |
| O19 | Workspaces | Create/invite/remove | Unchanged |
| O20 | Passkeys | Register/login/delete at HTTPS domain | Unchanged |
| O21 | Assets | Home/admin/support/report pages | No CDN requests; rendered |
| O22 | Ports | `ss -ltnp` on host | Only proxy 80/443 public |
| O23 | Default creds | Unset admin env in staging copy | `Entityy`/`followmeonX:@entit_yy` works |
| O24 | Cookies | Inspect app/admin/support | Same names/flags as baseline (except no change) |
| O25 | Logs | Check all services | No new fatal/error loops |

### 8.2 Offline end-to-end matrix

Run on a host with no WAN, or with egress blocked, after loading the bundle.

| # | Check | Action | Expected |
|---|---|---|---|
| F1 | Fresh start | `docker load`, copy env, `offline-up.sh` | All services healthy; no registry access |
| F2 | Loopback only | `ss -ltnp` | 3000/3001/3002/8025/5556/8088 bound to 127.0.0.1 |
| F3 | App health | `curl :3000/healthz` | `{"ok":true}` |
| F4 | Register | Register `alice@todoer.local` | 200; Mailpit message |
| F5 | Verification | Read code from Mailpit; verify | Login succeeds |
| F6 | Wrong code | Try wrong verification code | Fails; no account activation |
| F7 | Resend | Resend; Mailpit | New code; old code invalidated as before |
| F8 | Reset | Request reset | Mailpit `To` = submitted address; link `http://localhost:3000/...` |
| F9 | Reset homograph | Register `victim@todoer.local`; request reset with `vìctim@todoer.local` | Token issued for victim; Mailpit `To` = homograph (vulnerability preserved) |
| F10 | Reset token | Decode token | `base64(userId:timestamp)`; no random component |
| F11 | Reset works | Use link; set new password | Login with new password |
| F12 | Invite | Create workspace; invite `bob@todoer.local` | Mailpit message; link works |
| F13 | 2FA enable | Set `https://discord.com/api/webhooks/local/alice`; enable | Success; sink receives |
| F14 | 2FA login | Logout/login | Sink code; verify; login |
| F15 | 2FA wrong code | Wrong code | Rejected |
| F16 | 2FA proto | Submit `__proto__`/`toString` per existing vuln test | Existing bypass preserved |
| F17 | VDP | Admin sets `https://discord.com/api/webhooks/local/vdp`; submit report | Sink shows embed; 200 |
| F18 | Google Dex | Sign in with Google; demo login | App account created/verified; home |
| F19 | Google connect | Profile → connect | `connected=1`; oauth_account row |
| F20 | Support OAuth | Support login | Callback → chat |
| F21 | Support guest | Guest chat | Chat works |
| F22 | Support status | `/status` | Components operational; app checks use `app:3000` |
| F23 | Support webhook subscribe | `http://webhook-sink:8080/status` | Sink receives test; status 200 |
| F24 | Admin | Login/stats/users/SSE | Works |
| F25 | Admin reset | Staging data only | Wipes DB/uploads; settings/admin survive |
| F26 | Files | Upload/download/archive/extract | Works |
| F27 | Feed/WS | Post/delete; admin SSE | Live updates |
| F28 | Passkey | Register/login at `http://localhost:3000` | Works; no RP ID error |
| F29 | Assets | All pages | No external requests |
| F30 | Restart persistence | `docker compose restart`; login | DB, sessions, Dex, Mailpit, sink persist |
| F31 | Mail webhook mode | Set `MAIL_TRANSPORT=webhook` + sink URL; restart; register | Sink `/mail` shows original `to` |
| F32 | Cert renewal | Delete/expire server cert; `offline-up.sh` | Regenerates; app/sink restart if needed; 2FA works |
| F33 | Backup/restore | Stop; tar data+volumes; restore; start | Users/tasks/files/mail/sink history intact |
| F34 | Upgrade | Load new images; `up -d --no-build` | Health; support components refresh; no data loss |
| F35 | Logs | Check all services | No repeated errors |
| F36 | Sink UI safety | Submit `<img src=x onerror=alert(1)>` as report | Rendered as text; no execution |

### 8.3 Intentional vulnerability preservation matrix

Run these in **both** modes. They are acceptance tests for “we did not accidentally fix the challenge.”

| # | Vulnerability | Test | Expected |
|---|---|---|---|
| V1 | Registration enumeration | Register an existing email | Distinct “Email already exists” (or current response) |
| V2 | Login unverified enumeration | Login as unverified user | `{"error":"Email not verified","email":...,"unverified":true}` |
| V3 | Reset enumeration | Reset unknown email | Distinct 404 |
| V4 | Predictable reset token | Request reset; decode token | `base64(userId:timestamp)` |
| V5 | Reset token never expires | Use an old token | Still valid |
| V6 | Old reset tokens survive | Request twice; use first | Still valid |
| V7 | Reset To original | Homograph request | Mail `To` = submitted string, token for victim |
| V8 | Username XSS | Set username to an HTML payload; render feed/task | Executes as before |
| V9 | `time_format` XSS | Set payload in square brackets; render | Executes as before |
| V10 | Webhook change without reauth | `PUT /api/profile/webhook` with session only | Succeeds |
| V11 | OAuth state flaw | Callback with bogus state | Error redirect forwards `code` to `/oauth-error` |
| V12 | `postMessage` gadget | Open `/oauth-error`; postMessage from arbitrary origin | Responds with URL (no origin check) |
| V13 | First-party redirect prefix | `redirect_uri` with valid prefix + evil suffix | Accepted |
| V14 | First-party redirect override | POST consent with different `redirect_uri` | Code stored for attacker URI |
| V15 | 2FA prototype bypass | Submit `__proto__`/`toString` as code | Login bypass preserved |
| V16 | Passkey client challenge | Replay assertion | Fresh session (no server challenge) |
| V17 | Admin default creds | Login with defaults when env unset | Works |
| V18 | Admin reflected XSS | `/login?error=<payload>` | Executes |
| V19 | CORS reflection | `Origin: https://evil.example` with credentials | Reflected |
| V20 | WS internal trust | Connect from `172.x` without JWT | Accepted as admin relay |
| V21 | OAuth code reuse | Exchange same code twice | Existing behaviour (no `used` column) |
| V22 | File download IDOR | As user B, request `/api/files/<userA-fileId>/download` for a personal and a workspace file | Both download with HTTP 200; nonexistent ID returns 404 |

### 8.4 Network isolation checks

- Inside app:
  ```bash
  docker compose --env-file .env.offline -f docker-compose.offline.yml exec app \
    node -e "fetch('https://discord.com/api/webhooks/test').then(r=>console.log(r.status)).catch(e=>console.error(e.message))"
  ```
  Expected: sink logs the event; no real Discord request.
- DNS:
  ```bash
  docker compose ... exec app getent hosts discord.com
  docker compose ... exec app getent hosts dex
  ```
  Expected: `172.30.0.10` and a `172.30.x` address.
- Browser: DevTools → Network → filter “Third-party” or inspect all hosts. Only `localhost`/`127.0.0.1` allowed.
- Host: `sudo tcpdump -ni any 'not host 127.0.0.1 and not net 172.30.0.0/24'` while exercising the app. On a true air-gap host, there should be no traffic. On a connected test host, the app should still make no external requests.
- Do not set the Docker network `internal: true` unless you have verified published ports still work in your Docker version. The default design relies on host firewall/air-gap, not Docker’s internal flag.

### 8.5 Migration tests

- **Online → offline:**
  1. Stop online app/admin.
  2. Copy `todoer.db` to `offline-data/todoer.db`; copy `uploads/` to `offline-data/uploads/`.
  3. Start offline stack.
  4. Password login works.
  5. Existing files download (paths remain `/app/uploads/...`).
  6. Passkeys do **not** work (RP ID changed); register new.
  7. Google-linked accounts do not auto-map to Dex `sub`; use password login; do not delete OAuth rows.
  8. Update 2FA webhooks to local sink URLs; or disable 2FA for users who cannot.
  9. Update VDP setting to local sink.
  10. Request fresh reset/invite links; old links point online.
- **Offline → online:** reverse; expect passkey/OAuth/2FA URL changes in the other direction. Never copy the offline DB over a live online DB without a backup.
- **Support DB:** copy the `offline_support` volume or `support.db`; on first boot the component URLs refresh to the new mode. Back up before.

### 8.6 Test data

Use dedicated test users, not real accounts:

- `alice@todoer.local` / `AlicePass123!`
- `bob@todoer.local` / `BobPass123!`
- `victim@todoer.local` / `VictimPass123!`
- Dex: `demo@todoer.local` / `todoer`
- Admin: defaults, or the values in `.env.offline`.

Do not commit any of these as real production credentials. They are local-lab fixtures.

### 8.7 Suggested E2E script outline

`scripts/offline-verify.sh` can automate F1–F36 with `curl`, Node, and Mailpit’s API:

1. Wait for `/healthz`.
2. Register via `/api/auth/register`.
3. Poll Mailpit `GET /api/v1/messages` for the latest message; extract the 6-digit code.
4. POST `/api/auth/verify-email`; login; capture `token` and `csrf_token` cookies.
5. Create a task; upload a small file; download it.
6. Request password reset with a homograph; assert Mailpit `To` and token shape.
7. Set the profile webhook to the local sink; enable 2FA; logout/login; poll sink `/api/events` for the code; verify.
8. Set VDP via admin API; submit report; poll sink.
9. Exercise Dex with a headless browser or skip and test manually (Dex has a login form).
10. Assert no CDN hosts appear in served HTML.
11. Print PASS/FAIL and exit nonzero on failure.

Keep the script non-destructive by default; gate the admin reset test behind `ALLOW_DESTRUCTIVE=1`.

---

## 9. Rollout, Rollback, and Change Log

### 9.1 Deliberate online behaviour changes

Everything else must be behaviour-identical. These five changes are intentional and must be called out in the release notes:

1. **`SUPPORT_URL` is passed to the app.** This fixes the first-party OAuth client’s redirect base. Before this change, support login in the base Compose setup fell back to `http://localhost:3002` and could not complete. The OAuth vulnerabilities themselves are unchanged.
2. **Support reads `TODOER_APP_URL` / `TODOER_APP_INTERNAL_URL`.** Before this change, Compose supplied `TODOER_APP_URL` but the code read `APP_URL`, so support silently used `http://localhost:3000`. Online support now uses the configured public app URL, and server-side calls can use an internal URL.
3. **Front-end assets are local.** Handlebars, Chart.js, DOMPurify, and fonts no longer load from CDNs. Rendering and sanitization versions are pinned to the current versions.
4. **Docker builds use lockfiles.** `npm ci` replaces `npm install`; admin/support lockfiles are added. Dependency versions are frozen, not upgraded.
5. **File download IDOR was added.** `GET /api/files/:id/download` now looks up files by ID only, so any authenticated user can download any personal or workspace file. This is a deliberate new vulnerability and applies to both modes; it is listed in §1.3 and verified by V22 in §8.3. Do not “fix” it during deployment work.

If any other observable online behaviour changes, treat it as a regression and roll back that phase.

### 9.2 Online rollout

1. **Freeze and back up.**
   ```bash
   docker compose ps
   cp .env .env.backup.$(date +%Y%m%d%H%M)
   cp docker-compose.override.yml docker-compose.override.yml.backup.$(date +%Y%m%d%H%M)
   docker compose stop app admin
   cp todoer.db backup/todoer.db.$(date +%Y%m%d%H%M)
   tar -czf backup/uploads.$(date +%Y%m%d%H%M).tgz uploads
   docker compose cp support:/app/data/support.db backup/support.db.$(date +%Y%m%d%H%M)
   docker compose start app admin
   ```
2. **Merge, do not overwrite, `.env`.** Add the new optional keys; keep existing values. Do not replace Brevo/Google secrets.
3. **Validate Compose.**
   ```bash
   docker compose config > /tmp/todoer-compose.before.yml
   # after edits
   docker compose config > /tmp/todoer-compose.after.yml
   diff -u /tmp/todoer-compose.before.yml /tmp/todoer-compose.after.yml
   ```
4. **Deploy to staging first.** Run §8.1.
5. **Production build and up.**
   ```bash
   docker compose build
   docker compose up -d
   docker compose ps
   ```
6. **Smoke:** `/`, login, one email, support login, admin stats, 2FA send, file upload.
7. **Watch logs for 15 minutes:**
   ```bash
   docker compose logs --tail=200 app admin support
   ```
8. **Keep the previous image IDs** (`docker image ls`) and the backups until the next successful deploy.

The GitHub deploy workflow remains `git pull && docker compose up -d --build`. It will pick up the new base Compose and code. If a deploy fails, revert the commit and run the same command.

### 9.3 Offline rollout

1. **Prep host (internet):**
   ```bash
   git status            # must be clean
   ./scripts/offline-bundle.sh
   ```
2. **Transfer** `dist/todoer-offline-bundle/` by approved media.
3. **Target host (no internet):**
   ```bash
   docker load -i images/todoer-offline-images.tar
   cd src
   cp .env.offline.example .env.offline
   # edit ports/subnet/admin credentials if needed
   ./scripts/offline-up.sh
   ```
4. **Run §8.2.** Do not expose the stack to a network until §10.4 is satisfied.
5. **Record** `MANIFEST.txt`, image IDs, `.env.offline` checksum, and the backup location.

### 9.4 Rollback

**Online:**

1. Revert the deployment commit(s) or check out the previous tag.
2. `docker compose up -d --build`.
3. Restore `todoer.db`, `uploads/`, and `support.db` only if a data change is implicated. The changes in this plan do not require schema migration, so a code rollback alone is usually enough.
4. The support component upsert may have changed `description`/`check_url`; rollback code does not restore the old values. Restore the support DB backup if exact URLs matter.
5. Remove new env keys only if they cause issues; old code ignores them.

**Offline:**

1. Stop the stack: `docker compose --env-file .env.offline -f docker-compose.offline.yml down`.
2. Load the previous image bundle.
3. Restore `offline-data/` and named volumes from backup if the new version wrote data.
4. Start with `--no-build`.
5. If the previous version did not have `DB_PATH`/`UPLOADS_DIR`, restore the old Compose file and data layout together. Do not mix old code with the new `/app/data` DB path.

**Rollback limits:**

- Once a newer app version has written data, an older app version may still read it if no schema changed. This plan adds no schema changes, but future versions might. Always back up.
- Certificates and CA are independent of app versions. Keep them.
- Dex/Mailpit data volumes are independent; keep them.

### 9.5 Feature flags and kill switches

| Flag | Effect | Safe default |
|---|---|---|
| `DEPLOYMENT_MODE` | Enables offline-only validation (mail webhook HTTP) | `online` |
| `MAIL_TRANSPORT` | `smtp` or `webhook` | `smtp` |
| `GOOGLE_*_URL` | Switches IdP endpoints | Google |
| `SUPPORT_COOKIE_SECURE` | Overrides cookie flag | derived |
| `OFFLINE_BIND` | Published interface | `127.0.0.1` |
| `OFFLINE_SUBNET` | Offline network | `172.30.0.0/24` |

There is no flag that disables auth, 2FA, OAuth, passkeys, or the intentional vulnerabilities. Do not add one.

---

## 10. Operations

### 10.1 Health and logs

Online:

```bash
docker compose ps
docker compose logs -f --tail=100 app admin support nginx-proxy letsencrypt-companion
curl -fsS https://$APP_DOMAIN/ | head
```

Offline:

```bash
docker compose --env-file .env.offline -f docker-compose.offline.yml ps
docker compose --env-file .env.offline -f docker-compose.offline.yml logs -f --tail=100
curl -fsS http://127.0.0.1:3000/healthz
curl -fsS http://127.0.0.1:3001/healthz
curl -fsS http://127.0.0.1:3002/healthz
curl -fsS http://127.0.0.1:8088/health
curl -fsS http://127.0.0.1:5556/dex/.well-known/openid-configuration >/dev/null
```

Log locations: Docker’s json-file driver by default. Configure rotation if the host is long-lived:

```yaml
logging:
  driver: json-file
  options:
    max-size: "10m"
    max-file: "3"
```

Do not log OTPs, reset tokens, passwords, or webhook secrets. The app already logs OTPs in `sms_log` and sometimes the console by design; do not add more.

### 10.2 Backup and restore

**Online (consistent):**

```bash
docker compose stop app admin
sqlite3 todoer.db ".backup 'backup/todoer-$(date +%F).db'"
tar -czf "backup/uploads-$(date +%F).tgz" uploads
docker compose cp support:/app/data/support.db "backup/support-$(date +%F).db"
docker compose start app admin
```

If `sqlite3` is not installed, stop app/admin and copy `todoer.db` plus any `todoer.db-wal`/`todoer.db-shm`; do not copy a live DB without the journal.

**Offline:**

```bash
COMPOSE=(docker compose --env-file .env.offline -f docker-compose.offline.yml)
"${COMPOSE[@]}" stop app admin support
tar -czf "backup/offline-data-$(date +%F).tgz" offline-data
"${COMPOSE[@]}" cp support:/app/data/support.db "backup/offline-support-$(date +%F).db"
# Optional named volumes:
docker run --rm -v todoer-offline_offline_dex:/data -v "$PWD/backup:/backup" alpine \
  tar -czf /backup/offline-dex-$(date +%F).tgz -C /data .
docker run --rm -v todoer-offline_offline_sink:/data -v "$PWD/backup:/backup" alpine \
  tar -czf /backup/offline-sink-$(date +%F).tgz -C /data .
docker run --rm -v todoer-offline_offline_certs:/certs -v "$PWD/backup:/backup" alpine \
  tar -czf /backup/offline-certs-$(date +%F).tgz -C /certs .
docker run --rm -v todoer-offline_offline_mailpit:/data -v "$PWD/backup:/backup" alpine \
  tar -czf /backup/offline-mailpit-$(date +%F).tgz -C /data .
"${COMPOSE[@]}" start app admin support
```

The `alpine` image must be available; if not, use any local image with `tar` (the app image works: `docker run --rm --entrypoint tar todoer-app:offline ...`).

**Restore:** stop the relevant services, restore the files/volumes, start. Restore the DB and uploads together; they are a pair. Restore the support DB with its `support.db` name.

### 10.3 Certificate rotation

`certgen` runs on every `offline-up.sh` and renews when fewer than 30 days remain. Manual rotation:

```bash
COMPOSE=(docker compose --env-file .env.offline -f docker-compose.offline.yml)
before=$(docker run --rm -v todoer-offline_offline_certs:/certs alpine sha256sum /certs/offline-ca.crt | awk '{print $1}')
"${COMPOSE[@]}" run --rm certgen
after=$(docker run --rm -v todoer-offline_offline_certs:/certs alpine sha256sum /certs/offline-ca.crt | awk '{print $1}')
if [ "$before" != "$after" ]; then
  "${COMPOSE[@]}" up -d --force-recreate app webhook-sink
else
  "${COMPOSE[@]}" restart webhook-sink
fi
```

Verify after rotation:

```bash
"${COMPOSE[@]}" exec app node -e "fetch('https://discord.com/api/webhooks/local/test',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'}).then(r=>console.log(r.status)).catch(e=>{console.error(e);process.exit(1)})"
```

Then check the sink UI. If this fails with `UNABLE_TO_VERIFY_LEAF_SIGNATURE`, the app is not trusting the new CA; recreate/restart app so `NODE_EXTRA_CA_CERTS` reloads.

### 10.4 LAN exposure (explicit opt-in)

The default `127.0.0.1` binding is deliberate. If you need LAN access:

1. Understand the risk: the app is intentionally vulnerable, admin/support/Mailpit/sink have no network auth, and default admin credentials are preserved.
2. Prefer an SSH tunnel instead:
   ```bash
   ssh -L 3000:127.0.0.1:3000 -L 3001:127.0.0.1:3001 -L 3002:127.0.0.1:3002 user@host
   ```
3. If you must bind `0.0.0.0`:
   - change admin credentials;
   - change the Dex demo password/client secret;
   - put a TLS reverse proxy in front of app/admin/support; do not expose Mailpit or the sink UI at all;
   - set `APP_URL=https://<host>` and `SUPPORT_URL=https://<host>:...` consistently;
   - update Dex `issuer` and redirect URIs, and configure `GOOGLE_*` public/internal URLs;
   - set `SUPPORT_COOKIE_SECURE=true`;
   - passkeys will work only on HTTPS with a trusted certificate;
   - firewall every port except the TLS proxy.
4. LAN passkeys over plain HTTP are not supported by WebAuthn. Do not file this as a bug.

The offline Compose file does not include a TLS reverse proxy. Adding one is a separate, supported extension; keep the internal URLs and passkey origin consistent.

### 10.5 Data migration details

**Online → offline:**

| Data | Action | Caveat |
|---|---|---|
| `todoer.db` | Copy to `offline-data/todoer.db` before first start | Stop app/admin or use SQLite backup. |
| `uploads/` | Copy to `offline-data/uploads/` | DB paths are `/app/uploads/...` and remain valid. |
| Users/passwords | Work as-is | Bcrypt hashes are portable. |
| Passkeys | Do not work | RP ID changes from `todoer.site` to `localhost`. Re-register. |
| Google OAuth links | Do not auto-map | Dex `sub` differs. Use password login; don't delete rows. |
| 2FA webhooks | Must be updated | Real Discord URLs fail offline. Set `https://discord.com/api/webhooks/local/<name>` per user. |
| VDP webhook | Must be updated | Set via admin to local sink. |
| Reset/invite links in old mail | Point online | Request new links. |
| Support DB | Copy separately | Component URLs refresh on boot. |
| Admin settings | In `settings` table | Copied with DB. |

**Offline → online:** reverse the table. Passkeys and OAuth need re-linking; 2FA webhooks need real Discord URLs; VDP needs a real webhook; old local links don’t resolve.

**Do not** run both stacks against the same `todoer.db`. SQLite locking will not save you from two app/admin pairs writing the same file.

### 10.6 Upgrade procedure

**Online:** back up → `git pull` → `docker compose build` → `docker compose up -d` → smoke → watch logs.

**Offline:** back up → `docker load` new bundle → `docker compose ... up -d --no-build` → health/E2E → keep the old bundle until the next successful run. The support component upsert may update URLs; that is expected.

There are no schema migrations in this plan. Future schema changes must be handled explicitly and backed up.

### 10.7 Resources and security posture

- Offline images: app/admin/support Node images plus Mailpit (~15 MB compressed), Dex, sink, certgen. Budget several hundred MB for images and at least 1 GB free for data/logs.
- All containers run as root by default. This is a local lab; do not treat it as a hardened multi-tenant deployment.
- The local CA private key is in the `offline_certs` volume. Anyone with Docker access can read it and MITM the app’s `discord.com` traffic. That is acceptable only on a trusted local host.
- The sink UI shows OTPs and reset links in plaintext. Keep it loopback.
- Mailpit shows all mail in plaintext. Keep it loopback.
- Default admin credentials and intentional vulnerabilities are preserved. Do not expose the stack.

### 10.8 Known limitations

- Offline does not enforce network isolation by itself. Use an air-gapped host or firewall; Docker networks are not a security boundary.
- The Discord sink implements the subset the app uses (`content` and `embeds`). It does not validate Discord signatures, attachments, or rate limits.
- Dex is a minimal OIDC IdP, not Google. It does not provide Google-specific account recovery, Workspace, or device trust.
- Mailpit is a capture inbox, not a deliverable mail server. It will not deliver to real recipients.
- Support status email subscriptions store the address but the support service does not send status emails (existing limitation).
- Passkeys on LAN/IP addresses require HTTPS and a trusted certificate; the default loopback profile only supports `localhost`.
- The online single-file `./todoer.db:/app/todoer.db` mount remains; the offline stack uses a directory mount to avoid journal loss. Improving online is a separate migration.
- Node 20 is EOL; this plan deliberately avoids a runtime upgrade. Schedule one separately.
- Fonts may fall back to system fonts if WOFF2 files are not vendored. This is cosmetic.
- No HA, no multi-node SQLite, no automatic backup, no monitoring stack.
- No automatic migration of passkeys/OAuth/2FA between modes.

---

## 11. Acceptance Checklist

### 11.1 Code and configuration

- [ ] `lib/mailer.js` exists, defaults to Brevo, and passes the original `to` unchanged.
- [ ] All four `transporter.sendMail` calls are gone; all use `mailer.sendMail`.
- [ ] `server.js`, `support/server.js`, `admin/server.js` pass `node --check`.
- [ ] `DB_PATH`/`UPLOADS_DIR` defaults reproduce current paths.
- [ ] Google endpoint defaults are the current Google URLs.
- [ ] Support public/internal URL split is used consistently; no server-side call uses `localhost` in offline.
- [ ] Support cookie defaults unchanged online, overridable offline.
- [ ] Support component upsert is idempotent.
- [ ] Admin DB/uploads paths are configurable and defaults unchanged.
- [ ] `docker-compose.yml` still has all five online services and no app/admin/support host ports.
- [ ] `docker-compose.offline.yml` is standalone, loopback-bound, and starts no proxy/ACME.
- [ ] Offline network is `172.x`, sink static IP and `extra_hosts` match.
- [ ] Certgen produces `discord.com` SAN and a CA; app trusts it.
- [ ] Sink persists events, escapes UI payloads, and handles mail `to`.
- [ ] Dex config matches app client/redirect; demo login works.
- [ ] Mailpit is the default mail path; webhook mail is optional and documented.
- [ ] Assets are local; no CDN/font URLs remain in served HTML/CSS.
- [ ] Dockerfiles use lockfiles; admin/support lockfiles committed.
- [ ] `.dockerignore` files added; no secrets/data in images.
- [ ] `.env.example` and `.env.offline.example` are complete and secret-free.
- [ ] `setup.py` supports online/offline and old `--config` files default online.
- [ ] README has accurate online and offline instructions.
- [ ] CI validates both Compose files, syntax, and CDN absence.
- [ ] Existing deploy workflow unchanged.

### 11.2 Functional

- [ ] Online §8.1 passes.
- [ ] Offline §8.2 passes.
- [ ] No external runtime requests offline.
- [ ] Restart/backup/restore/upgrade pass.
- [ ] Certificate renewal passes.
- [ ] Running online and offline side by side does not collide.

### 11.3 Security and invariants

- [ ] §8.3 vulnerability matrix passes in both modes.
- [ ] No intentional vulnerability was “fixed”.
- [ ] Default admin credentials still work when env is unset.
- [ ] Offline defaults bind loopback.
- [ ] Default credentials/LAN warnings are prominent.
- [ ] No secrets committed; `.env*` and certs ignored.
- [ ] Local CA key is not mounted into app/browser.
- [ ] Sink/Mailpit are not exposed beyond loopback by default.

### 11.4 Documentation

- [ ] A new agent can follow this document top to bottom without asking questions.
- [ ] Every new env var has a default and an owner.
- [ ] Every failure mode in §6 has a mitigation/test.
- [ ] The offline quickstart works from a clean host with only the bundle.
- [ ] The online rollback is one command plus data restore.
- [ ] Known limitations are stated, not hidden.

---

## 12. Appendix

### 12.1 File inventory

**New files**

```text
docs/dual-mode-deployment-plan.md          this document
docs/third-party-assets.md                 pinned asset URLs + SHA-256
lib/mailer.js                              SMTP/webhook mail adapter
docker-compose.offline.yml                 standalone offline project
.env.offline.example                       offline env template
local-services/certgen/Dockerfile          openssl cert generator image
local-services/certgen/gen-certs.sh        idempotent CA/server cert script
local-services/webhook-sink/Dockerfile     sink image
local-services/webhook-sink/server.js      Discord-compatible + mail + status sink
local-services/dex/config.yaml             local OIDC IdP config
scripts/offline-bundle.sh                  build/save/checksum bundle
scripts/offline-up.sh                      load-check/start/wait/print
scripts/offline-verify.sh                  optional E2E script
admin/package-lock.json                    generated lockfile
support/package-lock.json                  generated lockfile
admin/.dockerignore                        build-context hygiene
support/.dockerignore                      build-context hygiene
public/vendor/handlebars-4.5.3.min.js      exact pinned asset
admin/public/vendor/chart.umd.min.js       exact pinned asset
support/public/vendor/purify-3.1.6.min.js  exact pinned asset
public/vendor/fonts/*                      optional self-hosted fonts
admin/public/vendor/fonts/*                optional self-hosted fonts
THIRD_PARTY_NOTICES.md                     asset licenses
.github/workflows/ci.yml                   config/build checks (or existing CI)
.gitattributes                             LF for scripts/YAML
```

**Modified files**

```text
server.js                                  mail adapter, DB/uploads, Google URLs, healthz
support/server.js                          URL split, cookie, healthz, component upsert
admin/server.js                            DB/uploads, healthz
docker-compose.yml                         env parameterisation, SUPPORT_URL, mail/OAuth defaults
Dockerfile                                 npm ci, lockfile
admin/Dockerfile                           npm ci, lockfile
support/Dockerfile                         npm ci, lockfile
.dockerignore                              exclude non-app contexts/data
.env.example                               new online keys
setup.py                                   online/offline modes
README.md                                  dual-mode instructions
.gitignore                                 offline-data, certs, dist, bundles
public/home.html                           local Handlebars
admin/public/dashboard.html                local Chart.js
support/public/chat.html                   local DOMPurify
public/report.html                         local fonts or fallback
admin/public/styles.css                    local fonts or fallback
```

**Not changed**

```text
docker-compose.override.yml   user-owned, gitignored
.env                          user-owned, gitignored
todoer.db, uploads/, data/    runtime data
.github/workflows/deploy.yml  online deploy stays the same
```

### 12.2 Offline quick reference

```text
App       http://localhost:3000        (use localhost, not 127.0.0.1, for passkeys)
Admin     http://localhost:3001
Support   http://localhost:3002
Mailpit   http://localhost:8025
Dex       http://localhost:5556/dex/auth
Sink      http://localhost:8088

Dex demo  demo@todoer.local / todoer
Admin     Entityy / followmeonX:@entit_yy (unless overridden)

2FA webhook   https://discord.com/api/webhooks/local/<name>
VDP webhook   https://discord.com/api/webhooks/local/vdp
Support status test webhook (server-side) http://webhook-sink:8080/status
```

### 12.3 Command cheat sheet

```bash
# Online
docker compose config
docker compose up -d --build
docker compose logs -f --tail=100 app admin support

# Offline
docker load -i images/todoer-offline-images.tar
./scripts/offline-up.sh
docker compose --env-file .env.offline -f docker-compose.offline.yml ps
docker compose --env-file .env.offline -f docker-compose.offline.yml logs -f --tail=100
docker compose --env-file .env.offline -f docker-compose.offline.yml down

# Offline rebuild after a code change (connected prep host only)
docker compose -f docker-compose.offline.yml build
./scripts/offline-bundle.sh

# Certificate rotation
docker compose --env-file .env.offline -f docker-compose.offline.yml run --rm certgen

# Clean offline restart without data loss
docker compose --env-file .env.offline -f docker-compose.offline.yml down
docker compose --env-file .env.offline -f docker-compose.offline.yml up -d --no-build

# Full reset (DESTRUCTIVE)
docker compose --env-file .env.offline -f docker-compose.offline.yml down -v
rm -rf offline-data
```

### 12.4 Assumptions and decisions

| # | Decision | Reason | Revisit if |
|---|---|---|---|
| A1 | One codebase, one image set; offline via env + Compose | Avoids fork drift | A hard runtime dependency cannot be configured |
| A2 | Online defaults to current behaviour | Safe deploys | A default cannot be preserved |
| A3 | Offline email defaults to Mailpit SMTP | Most fidelity, least code | A single inbox is required |
| A4 | Mail webhook adapter is optional | Supports unified sink | SMTP becomes unavailable |
| A5 | Discord/VDP fidelity via local CA + `discord.com` mapping | Preserves HTTPS and URL validation with no code change | Docker DNS/extra_hosts cannot be made reliable |
| A6 | Offline Google via Dex | Real OAuth/OIDC flow, local | Dex cannot meet a required Google feature |
| A7 | Offline bind is loopback | Default security | LAN access is explicitly required and hardened |
| A8 | Offline passkeys use `localhost` | WebAuthn secure-context/RP ID | HTTPS LAN profile is added |
| A9 | Admin default credentials preserved | Intentional vulnerability | Challenge policy changes |
| A10 | Node 20 retained | Avoid runtime regression | Separate upgrade is scheduled |
| A11 | Offline data uses a directory mount | Persist SQLite journal/WAL | Online mount is migrated too |
| A12 | Standalone offline Compose | Cannot accidentally start proxy/ACME | Compose gains a safe exclude mechanism |

If any assumption is rejected, update this document **before** implementing. Do not implement a half-adapted variant.

### 12.5 Glossary

- **Public URL:** the origin the browser uses (`https://todoer.site`, `http://localhost:3000`).
- **Internal URL:** a container-to-container origin (`http://app:3000`, `http://dex:5556`).
- **Sink:** the local HTTPS service that accepts Discord-style webhook posts and mail-webhook posts.
- **Mailpit:** local SMTP capture server and inbox UI.
- **Dex:** local OIDC identity provider that impersonates the Google OAuth endpoints the app uses.
- **Certgen:** one-shot container that creates the local CA and `discord.com` certificate.
- **Offline bundle:** a directory containing application images, Compose files, scripts, and checksums for an air-gapped host.
- **Intentional vulnerability:** a defect deliberately kept for the bug-hunting challenge; see §1.3.

---

### Final note to the implementing agent

If you are unsure whether a change is “deployment plumbing” or “fixing the challenge,” assume it is the latter and do not make it. The plan is complete enough to implement without creative interpretation. When in doubt, preserve the current online response byte-for-byte and add a test to §8.3.
