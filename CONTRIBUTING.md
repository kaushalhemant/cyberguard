# Contributing

## Setup

```bash
npm install
cp .env.example .env      # optional: the app runs in demo mode without keys
npm run dev
```

## Checks before a pull request

```bash
npm run lint    # TypeScript type check
npm test        # API integration suite (30 cases)
npm run build   # production build (front end + serverless API)
```

All three run in CI (`.github/workflows/ci.yml`).

## Guidelines

- Keep changes small and focused. One feature or fix per pull request.
- Add or update a test in `tests/api_integration_suite.ts` when you change an API route.
- Never weaken input validation, SSRF checks, or signature checks to make a test pass.
- Do not add secrets, real user data, or API keys. Use `.env.example` for new variables.
- UI text should stay plain and short, matching the in-app Quick Guide style.
- Third-party content must keep its license (see `sublime-rules/LICENSE`).

## Security issues

Report privately as described in `SECURITY.md`.
