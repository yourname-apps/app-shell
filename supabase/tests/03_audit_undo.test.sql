-- Every change is logged, and api.undo reverses it.
begin;
create extension if not exists pgtap with schema extensions;
select plan(10);

-- A throwaway table with auditing switched on
create schema test_audit;
create table test_audit.items (
  id   bigint generated always as identity primary key,
  name text not null
);
select lives_ok($$ select audit.enable('test_audit.items') $$,
  'auditing can be switched on for a table');

-- Make an insert and an update
insert into test_audit.items (name) values ('first');
update test_audit.items set name = 'changed' where name = 'first';

select is((select count(*)::int from audit.log where table_schema = 'test_audit'), 2,
  'every change is written to the audit log');
select is((select old_row ->> 'name' from audit.log where table_schema = 'test_audit' and op = 'UPDATE'), 'first',
  'the log keeps the row as it was before the change');

-- Undo the update
select lives_ok($$ select api.undo((select id from audit.log
                                     where table_schema = 'test_audit' and op = 'UPDATE')) $$,
  'undo of an update runs');
select is((select name from test_audit.items), 'first',
  'undo puts an updated row back');

-- Delete the row, then undo the delete
delete from test_audit.items;
select lives_ok($$ select api.undo((select id from audit.log
                                     where table_schema = 'test_audit' and op = 'DELETE')) $$,
  'undo of a delete runs');
select is((select name from test_audit.items), 'first',
  'undo brings a deleted row back');

-- The same entry can't be undone twice
select throws_ok($$ select api.undo((select id from audit.log
                                      where table_schema = 'test_audit' and op = 'DELETE')) $$,
  'P0001', null,
  'an entry cannot be undone twice');

-- Undo the very first insert: the row disappears
select lives_ok($$ select api.undo((select min(id) from audit.log
                                     where table_schema = 'test_audit' and op = 'INSERT')) $$,
  'undo of an insert runs');
select is((select count(*)::int from test_audit.items), 0,
  'undo removes an inserted row');

select * from finish();
rollback;
