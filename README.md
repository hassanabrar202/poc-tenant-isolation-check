# Tenant isolation check for a Supabase / Postgres SaaS

For an app where several companies share one database and each one must see only its own data.

- `checks.sql`: three read-only queries. They list tenant tables with row-level security off or open to everyone, `security definer` functions that users can call, and foreign keys that let one company link to another company's record.
- `test.mjs`: a demo schema with one example of each leak planted, plus safe cases. It runs the checks, then signs in as company A and confirms every leak.
- `AI-RULES.md`: five rules for AI coding agents, so new code does not bring the leaks back.

Run it: `npm i @electric-sql/pglite && node test.mjs` (Postgres in WASM, no database needed).

What it does not cover: storage bucket policies, views, API routes that use the service role key, and rate limits. The demo data is made up. A clean result is a good start, not a full audit.

Built by Hassan Abrar, [hassanabrar.com](https://hassanabrar.com)
