# Security Policy

## Supported versions

Security fixes are applied to the `main` branch only.

## Reporting a vulnerability

Do not open a public GitHub issue for a security problem.

1. Use GitHub private vulnerability reporting: **Security** tab -> **Report a vulnerability**.
2. Or email hemuh877@gmail.com with steps to reproduce and expected impact.

I aim to reply within 5 business days and will credit reporters unless asked not to.

## Scope

In scope: the API routes in `src/server/`, the URL and hash scanners, the local JSON store, the React front end, and the Supabase schema.

Out of scope by design: demo accounts and demo data used for local evaluation, and third-party data or rules in `sublime-rules/`.

## Security model

- **SSRF defense:** the URL scanner resolves hostnames first and rejects private, loopback, link-local, and cloud metadata addresses, including alternate IP encodings.
- **Local data at rest:** `db.json` is encrypted with AES-256-CBC. Production deployments should set `DB_ENCRYPTION_SECRET`; the default key is for local development only.
- **Cloud mode:** Supabase tables use row-level security (`supabase_schema.sql`). Keep `SUPABASE_SERVICE_ROLE_KEY` server-side only.
- **Payments:** Razorpay signatures are verified on the server. Never trust a client-side payment result.
- **API keys:** keep provider keys in environment variables (`.env`). The app runs in demo mode without them.
- **Local files:** `db.json`, `nvdcve-2.0-modified.json`, and `eng.traineddata` are development data files. Do not commit real user data.

## Known limits

- Demo credentials in `src/server/db.ts` are for local evaluation only. Change or remove them before any shared deployment.
- Do not scan URLs, hashes, or emails that you are not authorised to investigate.
