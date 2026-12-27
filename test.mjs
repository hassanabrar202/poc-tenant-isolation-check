// Runs checks.sql against a small demo schema with planted leaks, then proves each leak as a signed-in user of company A.
import { PGlite } from '@electric-sql/pglite'
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'

const db = new PGlite()
await db.exec(`
create role anon; create role authenticated;
create schema auth; grant usage on schema auth to anon, authenticated;
create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;

create table members (user_id uuid primary key, company_id int not null);
create table customers (id int primary key, company_id int not null, name text, unique (company_id, id));
create table jobs (id int primary key, company_id int not null, customer_id int references customers (id), title text);
create table invoices (id int primary key, company_id int not null, customer_id int, total int,
  foreign key (company_id, customer_id) references customers (company_id, id));
create table photos (id int primary key, company_id int not null, path text);
create table notes (id int primary key, company_id int not null, body text);

alter table members enable row level security;
alter table customers enable row level security;
alter table jobs enable row level security;
alter table invoices enable row level security;
alter table notes enable row level security;
-- planted: photos has RLS off

create policy own on members for select using (user_id = auth.uid());
create policy own on customers using (company_id in (select company_id from members));
create policy own on jobs using (company_id in (select company_id from members));
create policy own on invoices using (company_id in (select company_id from members));
create policy open_read on notes for select using (true); -- planted

-- planted: no company check inside
create function company_revenue(c int) returns bigint language sql security definer set search_path = public as
  $$ select sum(total) from invoices where company_id = c $$;
-- safe: not callable from the API roles
create function nightly_rollup() returns bigint language sql security definer set search_path = public as $$ select count(*) from jobs $$;
revoke execute on function nightly_rollup() from public;

grant usage on schema public to anon, authenticated;
grant select, insert, update, delete on all tables in schema public to authenticated;

insert into members values ('00000000-0000-0000-0000-00000000000a', 1), ('00000000-0000-0000-0000-00000000000b', 2);
insert into customers values (1, 1, 'A customer'), (2, 2, 'B customer');
insert into invoices values (1, 1, 1, 100), (2, 2, 2, 9000);
insert into photos values (1, 1, 'a.jpg'), (2, 2, 'b.jpg');
insert into notes values (1, 1, 'a'), (2, 2, 'b');
`)

const [tables, functions, keys] = (await db.exec(readFileSync(new URL('./checks.sql', import.meta.url), 'utf8'))).map(r => r.rows)
console.log('1. open tables'); console.table(tables)
console.log('2. callable definer functions'); console.table(functions)
console.log('3. foreign keys without the tenant column'); console.table(keys)
assert.deepEqual(tables.map(r => r.table_name).sort(), ['notes', 'photos'])
assert.deepEqual(functions.map(r => r.function_name), ['company_revenue(integer)'])
assert.deepEqual(keys.map(r => r.foreign_key), ['jobs_customer_id_fkey'])

// Now act as a signed-in user of company 1.
await db.exec(`set request.jwt.claim.sub = '00000000-0000-0000-0000-00000000000a'; set role authenticated;`)
const q = async s => (await db.query(s)).rows
assert.equal((await q('select * from customers')).length, 1)                       // RLS works here
assert.equal((await q('select * from photos where company_id = 2')).length, 1)      // leak 1
assert.equal(Number((await q('select company_revenue(2) as r'))[0].r), 9000)        // leak 2
await q("insert into jobs values (10, 1, 2, 'points at company B')")                // leak 3: accepted
await assert.rejects(q('insert into invoices values (10, 1, 2, 5)'), /foreign key/) // composite key stops it
await assert.rejects(q("insert into jobs values (11, 2, 2, 'x')"), /row-level security/)
console.log('All planted leaks were found by the checks and confirmed as a company A user. The safe cases were not flagged.')
