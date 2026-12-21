-- =====================================================================
-- AI TOOLS (Phase 4, checklist row C3)
-- Claude never gets an owner-level token. The AI tools server offers
-- exactly six tools, and each one is a function here:
--   read  (app_read token):  api.ai_describe, api.ai_query
--   write (app_write token): api.ai_add, api.ai_edit, api.ai_delete, api.ai_undo
-- The database decides what the tools may touch: only tables listed in
-- app_private.ai_tables, only the columns listed there, reads only through
-- the listed view. Anything else is refused here, even if the server code
-- had a bug. No tool can run SQL, create or drop anything, or see keys.
-- Every call is written to audit.ai_calls by the server (api.ai_log).
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. The list of tables the AI may use. Filled per app, in migrations.
-- ---------------------------------------------------------------------
create table if not exists app_private.ai_tables (
  name             text primary key check (name ~ '^[a-z][a-z0-9_]{0,62}$'),  -- the name Claude uses
  table_name       regclass not null unique,   -- the real table (needs an "id" column)
  read_view        regclass not null,          -- what reads see: pick or mask columns here
  writable_columns text[]  not null default '{}',  -- columns add/edit may set ("id" never)
  allow_delete     boolean not null default false,
  description      text    not null,           -- shown to Claude by ai_describe
  check (not ('id' = any (writable_columns)))
);
alter table app_private.ai_tables enable row level security;   -- no policies: no app role reads it
revoke all on app_private.ai_tables from public, anon, authenticated, app_read, app_write, app_public;

-- ---------------------------------------------------------------------
-- 2. The call log. The server writes one row per tool call (also refusals).
--    Nobody can read it through the Data API; you read it in the dashboard.
-- ---------------------------------------------------------------------
create table if not exists audit.ai_calls (
  id      bigint generated always as identity primary key,
  at      timestamptz not null default now(),
  actor   text    not null check (char_length(actor) <= 100),   -- GitHub user id of the person signed in
  tool    text    not null check (tool in ('describe', 'query', 'add', 'edit', 'delete', 'undo', 'refused')),
  input   jsonb,
  result  jsonb,
  ok      boolean not null
);
alter table audit.ai_calls enable row level security;
revoke all on audit.ai_calls from public, anon, authenticated, app_read, app_write, app_public;

-- ---------------------------------------------------------------------
-- 3. Internal helpers (not callable by any app role)
-- ---------------------------------------------------------------------
-- Look up one listed table, or stop with a clear error.
create or replace function app_private.ai_table(p_name text)
returns app_private.ai_tables
language plpgsql
stable
set search_path = ''
as $$
declare
  r app_private.ai_tables;
begin
  select * into r from app_private.ai_tables where name = p_name;
  if not found then
    raise exception 'unknown table "%": use describe to see the tables you may use', p_name
      using errcode = '42501';
  end if;
  return r;
end;
$$;

-- The column names a view or table shows, in order.
create or replace function app_private.ai_columns(p_rel regclass)
returns text[]
language sql
stable
set search_path = ''
as $$
  select coalesce(array_agg(a.attname::text order by a.attnum), '{}')
    from pg_catalog.pg_attribute a
   where a.attrelid = p_rel and a.attnum > 0 and not a.attisdropped;
$$;

-- Refuse values for columns that aren't writable.
create or replace function app_private.ai_check_values(r app_private.ai_tables, p_values jsonb)
returns text[]
language plpgsql
stable
set search_path = ''
as $$
declare
  keys text[];
  bad  text[];
begin
  if p_values is null or jsonb_typeof(p_values) <> 'object' or p_values = '{}'::jsonb then
    raise exception 'values must be an object with at least one column' using errcode = '22023';
  end if;
  select array_agg(k order by k) into keys from jsonb_object_keys(p_values) as k;
  select array_agg(k order by k) into bad from unnest(keys) as k where not (k = any (r.writable_columns));
  if bad is not null then
    raise exception 'column(s) % may not be written in "%"', bad, r.name using errcode = '42501';
  end if;
  return keys;
end;
$$;

-- The audit entry a write just created (for undo).
create or replace function app_private.ai_last_log(r app_private.ai_tables, p_row_id text, p_op text)
returns bigint
language sql
stable
set search_path = ''
as $$
  select l.id
    from audit.log l
    join pg_catalog.pg_class c on c.oid = r.table_name
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
   where l.table_schema = n.nspname and l.table_name = c.relname
     and l.row_id = p_row_id and l.op = p_op
   order by l.id desc
   limit 1;
$$;

revoke execute on function app_private.ai_table(text), app_private.ai_columns(regclass),
  app_private.ai_check_values(app_private.ai_tables, jsonb),
  app_private.ai_last_log(app_private.ai_tables, text, text)
  from public, anon, authenticated, app_read, app_write, app_public;
-- ---------------------------------------------------------------------
-- 4. The six tools
-- All are "security definer" with an empty search path (like the sample form):
-- they run with the owner's rights, so the app roles need no table rights,
-- and every name inside is fully qualified.
-- ---------------------------------------------------------------------

-- describe: the tables Claude may use, their columns and what may be written.
create or replace function api.ai_describe()
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'table', t.name,
           'description', t.description,
           'columns', app_private.ai_columns(t.read_view),
           'writable_columns', to_jsonb(t.writable_columns),
           'can_delete', t.allow_delete) order by t.name), '[]'::jsonb)
    from app_private.ai_tables t;
$$;

-- query: rows from one listed table, read through its view.
-- filters: {"column": value, ...} (equal to; null means "is empty"), max 100 rows.
-- order_by: a column name, or "-column" for newest/largest first.
create or replace function api.ai_query(
  p_table    text,
  p_filters  jsonb   default '{}'::jsonb,
  p_order_by text    default null,
  p_limit    integer default 50)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  r     app_private.ai_tables := app_private.ai_table(p_table);
  cols  text[] := app_private.ai_columns(r.read_view);
  conds text[] := '{}';
  k     text;
  ord   text := '';
  col   text;
  lim   integer := least(greatest(coalesce(p_limit, 50), 1), 100);
  res   jsonb;
begin
  if p_filters is not null and jsonb_typeof(p_filters) <> 'object' then
    raise exception 'filters must be an object' using errcode = '22023';
  end if;
  for k in select jsonb_object_keys(coalesce(p_filters, '{}'::jsonb)) loop
    if not (k = any (cols)) then
      raise exception 'unknown column "%" in "%"', k, r.name using errcode = '42501';
    end if;
    if jsonb_typeof(p_filters -> k) = 'null' then
      conds := conds || format('%I is null', k);
    else
      conds := conds || format('%I::text = ($1 ->> %L)', k, k);
    end if;
  end loop;
  if p_order_by is not null then
    col := ltrim(p_order_by, '-');
    if not (col = any (cols)) then
      raise exception 'unknown column "%" in "%"', col, r.name using errcode = '42501';
    end if;
    ord := format(' order by %I %s', col, case when p_order_by like '-%' then 'desc' else 'asc' end);
  end if;
  execute format(
    'select coalesce(jsonb_agg(to_jsonb(t)), ''[]''::jsonb) from (select * from %s%s%s limit %s) t',
    r.read_view,
    case when cardinality(conds) > 0 then ' where ' || array_to_string(conds, ' and ') else '' end,
    ord, lim)
    into res using p_filters;
  return res;
end;
$$;

-- add: one new row. Returns its id and the audit entry (for undo).
create or replace function api.ai_add(p_table text, p_values jsonb)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  r      app_private.ai_tables := app_private.ai_table(p_table);
  keys   text[] := app_private.ai_check_values(r, p_values);
  new_id text;
begin
  execute format(
    'insert into %s (%s) select %s from jsonb_populate_record(null::%s, $1) returning id::text',
    r.table_name,
    (select string_agg(quote_ident(k), ', ') from unnest(keys) k),
    (select string_agg(quote_ident(k), ', ') from unnest(keys) k),
    r.table_name)
    into new_id using p_values;
  return jsonb_build_object('table', r.name, 'id', new_id,
                            'undo_id', app_private.ai_last_log(r, new_id, 'INSERT'));
end;
$$;

-- edit: change some columns of one row (by id).
create or replace function api.ai_edit(p_table text, p_id text, p_values jsonb)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  r    app_private.ai_tables := app_private.ai_table(p_table);
  keys text[] := app_private.ai_check_values(r, p_values);
  hit  text;
begin
  execute format(
    'update %s as t set (%s) = (select %s from jsonb_populate_record(null::%s, $1) as v) '
    'where t.id::text = $2 returning t.id::text',
    r.table_name,
    (select string_agg(quote_ident(k), ', ') from unnest(keys) k),
    (select string_agg('v.' || quote_ident(k), ', ') from unnest(keys) k),
    r.table_name)
    into hit using p_values, p_id;
  if hit is null then
    raise exception 'no row with id % in "%"', p_id, r.name using errcode = 'P0002';
  end if;
  return jsonb_build_object('table', r.name, 'id', hit,
                            'undo_id', app_private.ai_last_log(r, hit, 'UPDATE'));
end;
$$;

-- delete: remove one row (by id), only where the list allows it. Undo brings it back.
create or replace function api.ai_delete(p_table text, p_id text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  r   app_private.ai_tables := app_private.ai_table(p_table);
  hit text;
begin
  if not r.allow_delete then
    raise exception 'deleting from "%" is not allowed', r.name using errcode = '42501';
  end if;
  execute format('delete from %s where id::text = $1 returning id::text', r.table_name)
    into hit using p_id;
  if hit is null then
    raise exception 'no row with id % in "%"', p_id, r.name using errcode = 'P0002';
  end if;
  return jsonb_build_object('table', r.name, 'id', hit,
                            'undo_id', app_private.ai_last_log(r, hit, 'DELETE'));
end;
$$;

-- undo: reverse one earlier add, edit or delete, only on listed tables.
create or replace function api.ai_undo(p_undo_id bigint)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  e audit.log;
  r app_private.ai_tables;
begin
  select * into e from audit.log where id = p_undo_id;
  if not found then
    raise exception 'undo id % not found', p_undo_id using errcode = 'P0002';
  end if;
  select t.* into r
    from app_private.ai_tables t
    join pg_catalog.pg_class c on c.oid = t.table_name
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
   where n.nspname = e.table_schema and c.relname = e.table_name;
  if not found then
    raise exception 'undo id % is not on a table the AI may use', p_undo_id using errcode = '42501';
  end if;
  perform api.undo(p_undo_id);   -- the shell's audited undo (itself logged)
  return jsonb_build_object('table', r.name, 'undone', p_undo_id);
end;
$$;

-- The server's call log entry. Append-only: nothing can read or change it.
create or replace function api.ai_log(p_actor text, p_tool text, p_input jsonb, p_result jsonb, p_ok boolean)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into audit.ai_calls (actor, tool, input, result, ok)
  values (p_actor, p_tool,
          case when pg_catalog.pg_column_size(p_input)  > 20000 then jsonb_build_object('truncated', true) else p_input  end,
          case when pg_catalog.pg_column_size(p_result) > 20000 then jsonb_build_object('truncated', true) else p_result end,
          p_ok);
end;
$$;

-- ---------------------------------------------------------------------
-- 5. Who may call what. Read tools: app_read only. Write tools: app_write only.
-- The log: both (the read-only server logs its calls too).
-- ---------------------------------------------------------------------
revoke execute on function api.ai_describe(), api.ai_query(text, jsonb, text, integer),
  api.ai_add(text, jsonb), api.ai_edit(text, text, jsonb), api.ai_delete(text, text),
  api.ai_undo(bigint), api.ai_log(text, text, jsonb, jsonb, boolean)
  from public, anon, authenticated, app_read, app_write, app_public;
grant execute on function api.ai_describe(), api.ai_query(text, jsonb, text, integer) to app_read;
grant execute on function api.ai_add(text, jsonb), api.ai_edit(text, text, jsonb),
  api.ai_delete(text, text), api.ai_undo(bigint) to app_write;
grant execute on function api.ai_log(text, text, jsonb, jsonb, boolean) to app_read, app_write;

-- ---------------------------------------------------------------------
-- 6. The test table (Phase 4). Apps delete it and list their own tables.
-- ---------------------------------------------------------------------
create table if not exists app_private.sample_items (
  id         bigint generated always as identity primary key,
  title      text not null check (char_length(title) between 1 and 200),
  notes      text check (char_length(notes) <= 2000),
  done       boolean not null default false,
  created_at timestamptz not null default now()
);
alter table app_private.sample_items enable row level security;
revoke all on app_private.sample_items from public, anon, authenticated, app_read, app_write, app_public;
select audit.enable('app_private.sample_items');

-- What reads see (here: everything; an app would leave out or mask private columns).
create or replace view app_private.ai_sample_items as
  select id, title, notes, done, created_at from app_private.sample_items;
revoke all on app_private.ai_sample_items from public, anon, authenticated, app_read, app_write, app_public;

insert into app_private.ai_tables (name, table_name, read_view, writable_columns, allow_delete, description)
values ('sample_items', 'app_private.sample_items', 'app_private.ai_sample_items',
        '{title,notes,done}', true,
        'Test table for the AI tools (Phase 4): a title, optional notes, and a done flag.')
on conflict (name) do nothing;