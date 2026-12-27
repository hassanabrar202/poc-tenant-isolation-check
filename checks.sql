-- Tenant isolation: three read-only catalog checks for a Supabase / Postgres app.
-- Change 'company_id' to your own tenant column. Run in the SQL editor. Every row returned is something to look at.

-- 1. Tables that hold a tenant column but have row-level security off,
--    or have a permissive policy that lets everyone in.
select c.relname as table_name,
       case when not c.relrowsecurity then 'RLS is off' else 'policy open to everyone: ' || p.polname end as problem
from pg_class c
join pg_namespace n on n.oid = c.relnamespace and n.nspname = 'public'
join pg_attribute a on a.attrelid = c.oid and a.attname = 'company_id' and not a.attisdropped
left join pg_policy p on p.polrelid = c.oid and p.polpermissive
     and (pg_get_expr(p.polqual, p.polrelid) = 'true' or pg_get_expr(p.polwithcheck, p.polrelid) = 'true')
where c.relkind in ('r', 'p') and (not c.relrowsecurity or p.oid is not null);

-- 2. SECURITY DEFINER functions that a signed-in user (or anyone) can call.
--    They run with the owner's rights, so RLS usually does not apply inside them.
--    Each one needs its own company check in the body.
select p.oid::regprocedure::text as function_name,
       has_function_privilege('anon', p.oid, 'execute') as anon_can_call,
       has_function_privilege('authenticated', p.oid, 'execute') as signed_in_can_call
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace and n.nspname = 'public'
where p.prosecdef and p.prorettype <> 'trigger'::regtype
  and (has_function_privilege('anon', p.oid, 'execute') or has_function_privilege('authenticated', p.oid, 'execute'));

-- 3. Foreign keys between two tenant tables that do not include the tenant column.
--    Foreign key checks skip RLS, so company A can save a row that points at company B's record.
select con.conrelid::regclass::text as from_table, con.confrelid::regclass::text as to_table, con.conname as foreign_key
from pg_constraint con
join pg_attribute a on a.attrelid = con.conrelid and a.attname = 'company_id' and not a.attisdropped
join pg_attribute b on b.attrelid = con.confrelid and b.attname = 'company_id' and not b.attisdropped
where con.contype = 'f' and con.connamespace = 'public'::regnamespace
  and not (a.attnum = any (con.conkey) and b.attnum = any (con.confkey));
