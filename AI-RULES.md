# Rules for AI coding agents: tenant data

Short on purpose. Keep it in the repo root (CLAUDE.md, AGENTS.md or .cursor/rules) and fail CI when `checks.sql` returns a row.

1. Every new table with customer data has `company_id not null`, row-level security on, and a policy for each action it allows, in the same migration.
2. A foreign key between two tenant tables includes `company_id`: `foreign key (company_id, customer_id) references customers (company_id, id)`.
3. No `security definer` function in `public` unless it checks the caller's company in its body. Otherwise revoke execute from `public`, `anon` and `authenticated`.
4. The service role key is used only in server code. A route that uses it takes the company from the verified session, never from the request body.
5. Every new table gets one test: sign in as company A, try to read, change and link company B's row, expect nothing or an error.
