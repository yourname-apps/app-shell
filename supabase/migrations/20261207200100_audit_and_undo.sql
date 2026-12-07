-- =====================================================================
-- 2. AUDIT LOG AND UNDO
-- Every write to an audited table lands in audit.log with who, what and
-- before/after. api.undo(id) reverses one entry. Apps switch auditing on
-- per table with:  select audit.enable('my_schema.my_table');
-- =====================================================================

create schema if not exists audit;
revoke all on schema audit from public;   -- not shown by the Data API, not usable by apps

create table if not exists audit.log (
  id           bigint generated always as identity primary key,
  at           timestamptz not null default now(),
  db_role      text not null,            -- which role made the change (for example app_write)
  user_id      uuid,                     -- which signed-in user or service account, if any
  table_schema text not null,
  table_name   text not null,
  op           text not null check (op in ('INSERT', 'UPDATE', 'DELETE')),
  row_id       text,                     -- the changed row's "id" column
  old_row      jsonb,                    -- the row before the change (UPDATE, DELETE)
  new_row      jsonb,                    -- the row after the change (INSERT, UPDATE)
  undone_at    timestamptz               -- set when api.undo reverses this entry
);

-- Row-level security on, with no policies: no app role can read or change the log.
alter table audit.log enable row level security;
revoke all on audit.log from public, anon, authenticated, app_read, app_write, app_public;

-- The trigger function that writes one log row per changed row.
-- "security definer" lets it write to the log even though the caller can't.
-- "set search_path = ''" stops anyone from tricking it with look-alike objects.
create or replace function audit.capture()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into audit.log (db_role, user_id, table_schema, table_name, op, row_id, old_row, new_row)
  values (
    coalesce(nullif(current_setting('role', true), 'none'), session_user),
    auth.uid(),
    tg_table_schema,
    tg_table_name,
    tg_op,
    coalesce(to_jsonb(new) ->> 'id', to_jsonb(old) ->> 'id'),
    case when tg_op in ('UPDATE', 'DELETE') then to_jsonb(old) end,
    case when tg_op in ('INSERT', 'UPDATE') then to_jsonb(new) end
  );
  return null;  -- runs after the change, so its return value is ignored
end;
$$;
revoke execute on function audit.capture() from public;

-- Helper for migrations: switch auditing on for one table.
-- Usage: select audit.enable('my_schema.my_table');
create or replace function audit.enable(target regclass)
returns void
language plpgsql
set search_path = ''
as $$
begin
  execute format('drop trigger if exists audit_capture on %s', target);
  execute format(
    'create trigger audit_capture after insert or update or delete on %s '
    'for each row execute function audit.capture()', target);
end;
$$;
revoke execute on function audit.enable(regclass) from public;

-- Undo one audit entry: deletes an inserted row, restores a deleted row,
-- or puts an updated row back the way it was. Only app_write may call it.
-- The undo is itself logged, so nothing disappears without a trace.
create or replace function api.undo(log_id bigint)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  e    audit.log;
  cols text;
  vals text;
begin
  select * into e from audit.log where id = log_id for update;
  if not found then
    raise exception 'audit entry % not found', log_id;
  end if;
  if e.undone_at is not null then
    raise exception 'audit entry % was already undone', log_id;
  end if;
  if e.row_id is null then
    raise exception 'audit entry % has no row id, so it cannot be undone', log_id;
  end if;

  if e.op = 'INSERT' then
    execute format('delete from %I.%I where id::text = $1', e.table_schema, e.table_name)
      using e.row_id;
  elsif e.op = 'DELETE' then
    execute format(
      'insert into %I.%I overriding system value '
      'select * from jsonb_populate_record(null::%I.%I, $1)',
      e.table_schema, e.table_name, e.table_schema, e.table_name)
      using e.old_row;
  else  -- UPDATE: put every column except id back to its old value
    select string_agg(quote_ident(j.k), ', '), string_agg('r.' || quote_ident(j.k), ', ')
      into cols, vals
      from jsonb_object_keys(e.old_row) as j(k)
     where j.k <> 'id';
    execute format(
      'update %I.%I as t set (%s) = (select %s from jsonb_populate_record(null::%I.%I, $1) as r) '
      'where t.id::text = $2',
      e.table_schema, e.table_name, cols, vals, e.table_schema, e.table_name)
      using e.old_row, e.row_id;
  end if;

  update audit.log set undone_at = now() where id = log_id;
end;
$$;
revoke execute on function api.undo(bigint) from public, anon, authenticated;
grant  execute on function api.undo(bigint) to app_write;
