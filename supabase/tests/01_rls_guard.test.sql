-- R1: no table may exist without row-level security.
-- begin/rollback: everything this file creates is undone at the end.
begin;
create extension if not exists pgtap with schema extensions;
select plan(4);  -- this file runs exactly 4 checks

-- 1. The guard is installed and switched on
select ok(
  exists (select 1 from pg_event_trigger
           where evtname = 'app_rls_auto_enable' and evtenabled = 'O'),
  'R1: the RLS guard is installed and on');

-- 2. No app table lacks row-level security
select is_empty(
  $$ select * from app_private.tables_without_rls() $$,
  'R1: every app table has row-level security');

-- 3. A brand-new table gets row-level security by itself
create schema test_rls;
create table test_rls.probe (id int);
select ok(
  (select relrowsecurity from pg_class where oid = 'test_rls.probe'::regclass),
  'R1: a new table gets row-level security automatically');

-- 4. If someone switches it off, the check catches it
alter table test_rls.probe disable row level security;
select results_eq(
  $$ select table_schema, table_name from app_private.tables_without_rls() $$,
  $$ values ('test_rls'::text, 'probe'::text) $$,
  'R1: a table without row-level security is caught');

select * from finish();
rollback;
