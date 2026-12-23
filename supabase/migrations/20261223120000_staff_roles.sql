-- =====================================================================
-- STAFF AND ROLES (Phase 7 step 2, checklist rows S1, S2, S3)
-- Staff reach data only through roles kept here, and the database checks
-- them on every AI tool call:
--   app_private.roles          owner and admin (built in) + roles an app adds
--   app_private.staff          one row per person (email from the sign-in)
--   app_private.staff_roles    who has which role
--   app_private.role_ai_grants per role and AI table: read / add / edit / delete
-- Rules (enforced HERE, not only in server code):
--   - a new staff member has no role, so sees nothing (nothing by default)
--   - owner sees every listed table; every other role only what it is granted
--   - nobody changes their own roles; only an owner adds or removes owners/admins
--   - an admin can't change the grants of a role they hold (no back door)
--   - a deactivated staff member is refused on their very next call
--   - every change is in audit.log with WHO did it (audit.log.actor)
-- The AI tools now take the signed-in staff member's email as p_staff.
-- The admin kit (Phase 7 step 4) calls the api.admin_* functions with a
-- new narrow role, app_admin, that can do nothing else.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. A fourth narrow role for the admin kit (same rules as the other three)
-- ---------------------------------------------------------------------
do $$
begin
  if not exists (select from pg_roles where rolname = 'app_admin') then
    create role app_admin nologin noinherit;   -- nobody signs in as it directly
  end if;
end
$$;
grant app_admin to authenticator;              -- the Data API may switch to it
grant usage on schema api to app_admin;        -- it may look inside api, nothing more
alter role app_admin set statement_timeout = '5s';

-- A service account may now be given app_admin (the admin kit's own account, step 4).
alter table app_private.service_accounts drop constraint if exists service_accounts_db_role_check;
alter table app_private.service_accounts add constraint service_accounts_db_role_check
  check (db_role in ('app_read', 'app_write', 'app_public', 'app_admin'));

-- ---------------------------------------------------------------------
-- 2. The audit log learns WHO (the staff member), not only which role
--    Functions below set app.actor for the current transaction only;
--    audit.capture copies it into every log row it writes.
-- ---------------------------------------------------------------------
alter table audit.log add column if not exists actor text;   -- staff id, or null (forms, migrations)

create or replace function audit.capture()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into audit.log (db_role, user_id, actor, table_schema, table_name, op, row_id, old_row, new_row)
  values (
    coalesce(nullif(current_setting('role', true), 'none'), session_user),
    auth.uid(),
    nullif(current_setting('app.actor', true), ''),   -- set by the staff functions below
    tg_table_schema,
    tg_table_name,
    tg_op,
    coalesce(to_jsonb(new) ->> 'id', to_jsonb(old) ->> 'id'),
    case when tg_op in ('UPDATE', 'DELETE') then to_jsonb(old) end,
    case when tg_op in ('INSERT', 'UPDATE') then to_jsonb(new) end
  );
  return null;
end;
$$;
revoke execute on function audit.capture() from public;

-- ---------------------------------------------------------------------
-- 3. The four tables (all in app_private: the Data API never shows them)
-- ---------------------------------------------------------------------
create table if not exists app_private.roles (
  id         text primary key check (id ~ '^[a-z][a-z0-9_]{1,39}$'),  -- e.g. coach, front_desk
  label_en   text not null check (char_length(label_en) between 1 and 60),
  label_es   text not null check (char_length(label_es) between 1 and 60),
  built_in   boolean not null default false,                      -- owner and admin can't be changed
  created_at timestamptz not null default now()
);

create table if not exists app_private.staff (
  id         uuid primary key default gen_random_uuid(),
  email      text not null unique
             check (email = lower(btrim(email)) and char_length(email) <= 254
                    and email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
  name       text not null check (char_length(name) between 1 and 100),
  active     boolean not null default true,                       -- false = locked out at once
  created_at timestamptz not null default now()
);

create table if not exists app_private.staff_roles (
  staff_id uuid not null references app_private.staff (id) on delete cascade,
  role_id  text not null references app_private.roles (id) on delete cascade,
  primary key (staff_id, role_id)
);

create table if not exists app_private.role_ai_grants (
  role_id    text not null references app_private.roles (id) on delete cascade,
  ai_table   text not null references app_private.ai_tables (name) on delete cascade on update cascade,
  can_read   boolean not null default false,
  can_add    boolean not null default false,
  can_edit   boolean not null default false,
  can_delete boolean not null default false,
  primary key (role_id, ai_table),
  check (role_id <> 'owner'),                                      -- owner needs no grants
  check (can_read or not (can_add or can_edit or can_delete))      -- writing needs reading
);

-- Locked: row-level security on (the guard does it too), no policies, no grants.
alter table app_private.roles          enable row level security;
alter table app_private.staff          enable row level security;
alter table app_private.staff_roles    enable row level security;
alter table app_private.role_ai_grants enable row level security;
revoke all on app_private.roles, app_private.staff, app_private.staff_roles, app_private.role_ai_grants
  from public, anon, authenticated, app_read, app_write, app_public, app_admin;

-- Every change to them is logged (who, what, before/after).
select audit.enable('app_private.roles');
select audit.enable('app_private.staff');
select audit.enable('app_private.staff_roles');
select audit.enable('app_private.role_ai_grants');

-- The two built-in roles. Apps add their own (coach, front_desk...) through the admin kit.
insert into app_private.roles (id, label_en, label_es, built_in) values
  ('owner', 'Owner', 'Propietario', true),
  ('admin', 'Admin', 'Administrador', true)
on conflict (id) do nothing;

-- ---------------------------------------------------------------------
-- 4. Internal helpers (no app role may call them)
-- ---------------------------------------------------------------------
-- The active staff member with this email, or stop. Every tool call starts here,
-- so a deactivated or unknown person is refused on their very next call (S2).
create or replace function app_private.staff_lookup(p_email text)
returns app_private.staff
language plpgsql
stable
set search_path = ''
as $$
declare
  s app_private.staff;
begin
  select * into s from app_private.staff
   where email = lower(btrim(p_email)) and active;
  if not found then
    raise exception 'not an active staff member' using errcode = '42501';
  end if;
  return s;
end;
$$;

-- Does this staff member have this role?
create or replace function app_private.staff_has_role(p_staff uuid, p_role text)
returns boolean
language sql
stable
set search_path = ''
as $$
  select exists (select 1 from app_private.staff_roles
                  where staff_id = p_staff and role_id = p_role);
$$;

-- May this staff member do this action (read, add, edit, delete) on this AI table?
-- Owner: yes on every listed table. Everyone else: only what one of their roles grants.
create or replace function app_private.staff_can(p_staff uuid, p_table text, p_action text)
returns boolean
language sql
stable
set search_path = ''
as $$
  select app_private.staff_has_role(p_staff, 'owner')
      or exists (
           select 1
             from app_private.staff_roles sr
             join app_private.role_ai_grants g on g.role_id = sr.role_id
            where sr.staff_id = p_staff
              and g.ai_table = p_table
              and case p_action
                    when 'read'   then g.can_read
                    when 'add'    then g.can_add
                    when 'edit'   then g.can_edit
                    when 'delete' then g.can_delete
                    else false
                  end);
$$;

-- Stop unless allowed. The message never says what the role COULD do.
create or replace function app_private.staff_require(p_staff uuid, p_table text, p_action text)
returns void
language plpgsql
stable
set search_path = ''
as $$
begin
  if not app_private.staff_can(p_staff, p_table, p_action) then
    raise exception 'your role does not allow % on "%"', p_action, p_table using errcode = '42501';
  end if;
end;
$$;

-- Remember who is acting, for the rest of this transaction only (read by audit.capture).
create or replace function app_private.set_actor(p_staff uuid)
returns void
language sql
set search_path = ''
as $$
  select pg_catalog.set_config('app.actor', p_staff::text, true);
$$;

revoke execute on function app_private.staff_lookup(text), app_private.staff_has_role(uuid, text),
  app_private.staff_can(uuid, text, text), app_private.staff_require(uuid, text, text),
  app_private.set_actor(uuid)
  from public, anon, authenticated, app_read, app_write, app_public, app_admin;

-- ---------------------------------------------------------------------
-- 5. The AI tools now check the staff member's role
--    The Phase 4 bodies move to app_private as *_core (unchanged, still
--    closed to every app role). New api wrappers take p_staff (the email the
--    sign-in verified), check the role, then call the core.
-- ---------------------------------------------------------------------
alter function api.ai_query(text, jsonb, text, integer)  set schema app_private;
alter function app_private.ai_query(text, jsonb, text, integer) rename to ai_query_core;
alter function api.ai_add(text, jsonb)                    set schema app_private;
alter function app_private.ai_add(text, jsonb)            rename to ai_add_core;
alter function api.ai_edit(text, text, jsonb)             set schema app_private;
alter function app_private.ai_edit(text, text, jsonb)     rename to ai_edit_core;
alter function api.ai_delete(text, text)                  set schema app_private;
alter function app_private.ai_delete(text, text)          rename to ai_delete_core;
alter function api.ai_undo(bigint)                        set schema app_private;
alter function app_private.ai_undo(bigint)                rename to ai_undo_core;
drop function if exists api.ai_describe();

-- describe: only the tables this person may read, and what they may do there.
create or replace function api.ai_describe(p_staff text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  s app_private.staff := app_private.staff_lookup(p_staff);
begin
  return (
    select coalesce(jsonb_agg(jsonb_build_object(
             'table', t.name,
             'description', t.description,
             'columns', app_private.ai_columns(t.read_view),
             'writable_columns',
               case when app_private.staff_can(s.id, t.name, 'add') or app_private.staff_can(s.id, t.name, 'edit')
                    then to_jsonb(t.writable_columns) else '[]'::jsonb end,
             'can_add',    app_private.staff_can(s.id, t.name, 'add'),
             'can_edit',   app_private.staff_can(s.id, t.name, 'edit'),
             'can_delete', t.allow_delete and app_private.staff_can(s.id, t.name, 'delete'))
             order by t.name), '[]'::jsonb)
      from app_private.ai_tables t
     where app_private.staff_can(s.id, t.name, 'read'));
end;
$$;

create or replace function api.ai_query(
  p_staff    text,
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
  s app_private.staff := app_private.staff_lookup(p_staff);
begin
  perform app_private.staff_require(s.id, p_table, 'read');
  return app_private.ai_query_core(p_table, p_filters, p_order_by, p_limit);
end;
$$;

create or replace function api.ai_add(p_staff text, p_table text, p_values jsonb)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  s app_private.staff := app_private.staff_lookup(p_staff);
begin
  perform app_private.staff_require(s.id, p_table, 'add');
  perform app_private.set_actor(s.id);          -- the audit log records who
  return app_private.ai_add_core(p_table, p_values);
end;
$$;

create or replace function api.ai_edit(p_staff text, p_table text, p_id text, p_values jsonb)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  s app_private.staff := app_private.staff_lookup(p_staff);
begin
  perform app_private.staff_require(s.id, p_table, 'edit');
  perform app_private.set_actor(s.id);
  return app_private.ai_edit_core(p_table, p_id, p_values);
end;
$$;

create or replace function api.ai_delete(p_staff text, p_table text, p_id text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  s app_private.staff := app_private.staff_lookup(p_staff);
begin
  perform app_private.staff_require(s.id, p_table, 'delete');
  perform app_private.set_actor(s.id);
  return app_private.ai_delete_core(p_table, p_id);
end;
$$;

-- undo: only your own changes (an owner may undo anyone's), and only if your role
-- still allows the same kind of change on that table.
create or replace function api.ai_undo(p_staff text, p_undo_id bigint)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  s     app_private.staff := app_private.staff_lookup(p_staff);
  e     audit.log;
  tname text;
begin
  select * into e from audit.log where id = p_undo_id;
  if not found then
    raise exception 'undo id % not found', p_undo_id using errcode = 'P0002';
  end if;
  select t.name into tname
    from app_private.ai_tables t
    join pg_catalog.pg_class c on c.oid = t.table_name
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
   where n.nspname = e.table_schema and c.relname = e.table_name;
  if tname is null then
    raise exception 'undo id % is not on a table the AI may use', p_undo_id using errcode = '42501';
  end if;
  if e.actor is distinct from s.id::text and not app_private.staff_has_role(s.id, 'owner') then
    raise exception 'you can only undo your own changes' using errcode = '42501';
  end if;
  perform app_private.staff_require(s.id, tname,
    case e.op when 'INSERT' then 'add' when 'UPDATE' then 'edit' else 'delete' end);
  perform app_private.set_actor(s.id);
  return app_private.ai_undo_core(p_undo_id);
end;
$$;

-- Who may call what: read tools app_read only, write tools app_write only.
revoke execute on function api.ai_describe(text), api.ai_query(text, text, jsonb, text, integer),
  api.ai_add(text, text, jsonb), api.ai_edit(text, text, text, jsonb),
  api.ai_delete(text, text, text), api.ai_undo(text, bigint)
  from public, anon, authenticated, app_read, app_write, app_public, app_admin;
grant execute on function api.ai_describe(text), api.ai_query(text, text, jsonb, text, integer) to app_read;
grant execute on function api.ai_add(text, text, jsonb), api.ai_edit(text, text, text, jsonb),
  api.ai_delete(text, text, text), api.ai_undo(text, bigint) to app_write;

-- ---------------------------------------------------------------------
-- 6. The admin functions (for the admin kit; role app_admin only)
--    p_actor = the email Cloudflare Access verified for the person using the kit.
-- ---------------------------------------------------------------------
-- The acting admin, or stop. Also records who is acting, for the audit log.
create or replace function app_private.admin_actor(p_actor text)
returns app_private.staff
language plpgsql
set search_path = ''
as $$
declare
  s app_private.staff := app_private.staff_lookup(p_actor);
begin
  if not (app_private.staff_has_role(s.id, 'owner') or app_private.staff_has_role(s.id, 'admin')) then
    raise exception 'only an owner or admin may do this' using errcode = '42501';
  end if;
  perform app_private.set_actor(s.id);
  return s;
end;
$$;

-- Is the target someone only an owner may change (an owner or an admin)?
create or replace function app_private.is_protected(p_staff uuid)
returns boolean
language sql
stable
set search_path = ''
as $$
  select app_private.staff_has_role(p_staff, 'owner') or app_private.staff_has_role(p_staff, 'admin');
$$;
revoke execute on function app_private.admin_actor(text), app_private.is_protected(uuid)
  from public, anon, authenticated, app_read, app_write, app_public, app_admin;

-- Everything the admin kit shows: staff and their roles, roles and their grants, AI tables.
create or replace function api.admin_overview(p_actor text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform app_private.admin_actor(p_actor);
  return jsonb_build_object(
    'staff', (select coalesce(jsonb_agg(jsonb_build_object(
                'id', s.id, 'email', s.email, 'name', s.name, 'active', s.active,
                'roles', (select coalesce(jsonb_agg(sr.role_id order by sr.role_id), '[]'::jsonb)
                            from app_private.staff_roles sr where sr.staff_id = s.id))
                order by s.name), '[]'::jsonb) from app_private.staff s),
    'roles', (select coalesce(jsonb_agg(jsonb_build_object(
                'id', r.id, 'label_en', r.label_en, 'label_es', r.label_es, 'built_in', r.built_in,
                'grants', (select coalesce(jsonb_agg(jsonb_build_object(
                             'table', g.ai_table, 'read', g.can_read, 'add', g.can_add,
                             'edit', g.can_edit, 'delete', g.can_delete) order by g.ai_table), '[]'::jsonb)
                             from app_private.role_ai_grants g where g.role_id = r.id))
                order by r.built_in desc, r.id), '[]'::jsonb) from app_private.roles r),
    'ai_tables', (select coalesce(jsonb_agg(jsonb_build_object(
                'table', t.name, 'description', t.description, 'can_delete', t.allow_delete)
                order by t.name), '[]'::jsonb) from app_private.ai_tables t));
end;
$$;

-- Add a staff member. They start with no role, so they can see nothing yet.
create or replace function api.admin_staff_add(p_actor text, p_email text, p_name text)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  new_id uuid;
begin
  perform app_private.admin_actor(p_actor);
  insert into app_private.staff (email, name) values (lower(btrim(p_email)), btrim(p_name))
  returning id into new_id;
  return new_id;
end;
$$;

-- Rename, deactivate (locks them out at once) or reactivate a staff member.
create or replace function api.admin_staff_update(p_actor text, p_staff uuid, p_name text default null, p_active boolean default null)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  a app_private.staff := app_private.admin_actor(p_actor);
begin
  if p_staff = a.id and p_active is not null then
    raise exception 'you cannot deactivate or reactivate yourself' using errcode = '42501';
  end if;
  if app_private.is_protected(p_staff) and not app_private.staff_has_role(a.id, 'owner') then
    raise exception 'only an owner may change an owner or admin' using errcode = '42501';
  end if;
  if p_active = false and app_private.staff_has_role(p_staff, 'owner')
     and (select count(*) from app_private.staff_roles sr join app_private.staff s on s.id = sr.staff_id
           where sr.role_id = 'owner' and s.active) <= 1 then
    raise exception 'the last active owner cannot be deactivated' using errcode = '42501';
  end if;
  update app_private.staff
     set name = coalesce(btrim(p_name), name), active = coalesce(p_active, active)
   where id = p_staff;
  if not found then
    raise exception 'no staff member %', p_staff using errcode = 'P0002';
  end if;
end;
$$;

-- Create a role, or change its labels. Built-in roles can't be changed.
create or replace function api.admin_role_save(p_actor text, p_role text, p_label_en text, p_label_es text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform app_private.admin_actor(p_actor);
  if exists (select 1 from app_private.roles where id = p_role and built_in) then
    raise exception 'built-in roles cannot be changed' using errcode = '42501';
  end if;
  insert into app_private.roles (id, label_en, label_es) values (p_role, btrim(p_label_en), btrim(p_label_es))
  on conflict (id) do update set label_en = excluded.label_en, label_es = excluded.label_es;
end;
$$;

-- Delete a role (its grants and assignments go with it). Built-in roles can't be deleted.
create or replace function api.admin_role_delete(p_actor text, p_role text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform app_private.admin_actor(p_actor);
  if exists (select 1 from app_private.roles where id = p_role and built_in) then
    raise exception 'built-in roles cannot be deleted' using errcode = '42501';
  end if;
  delete from app_private.roles where id = p_role;
  if not found then
    raise exception 'no role "%"', p_role using errcode = 'P0002';
  end if;
end;
$$;

-- Give (p_on = true) or take away (false) one role from one staff member.
create or replace function api.admin_staff_role(p_actor text, p_staff uuid, p_role text, p_on boolean)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  a        app_private.staff := app_private.admin_actor(p_actor);
  is_owner boolean := app_private.staff_has_role(a.id, 'owner');
begin
  if p_staff = a.id then
    raise exception 'you cannot change your own roles' using errcode = '42501';
  end if;
  if p_role in ('owner', 'admin') and not is_owner then
    raise exception 'only an owner may give or take the % role', p_role using errcode = '42501';
  end if;
  if app_private.is_protected(p_staff) and not is_owner then
    raise exception 'only an owner may change an owner or admin' using errcode = '42501';
  end if;
  if p_on then
    insert into app_private.staff_roles (staff_id, role_id) values (p_staff, p_role)
    on conflict do nothing;
  else
    if p_role = 'owner'
       and (select count(*) from app_private.staff_roles sr join app_private.staff s on s.id = sr.staff_id
             where sr.role_id = 'owner' and s.active and sr.staff_id <> p_staff) = 0 then
      raise exception 'the last active owner cannot be removed' using errcode = '42501';
    end if;
    delete from app_private.staff_roles where staff_id = p_staff and role_id = p_role;
  end if;
end;
$$;

-- Set what one role may do on one AI table. All four false = remove the grant.
create or replace function api.admin_grant(
  p_actor text, p_role text, p_table text,
  p_read boolean, p_add boolean, p_edit boolean, p_delete boolean)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  a        app_private.staff := app_private.admin_actor(p_actor);
  is_owner boolean := app_private.staff_has_role(a.id, 'owner');
begin
  if p_role = 'owner' then
    raise exception 'the owner role already sees every AI table' using errcode = '22023';
  end if;
  if p_role = 'admin' and not is_owner then
    raise exception 'only an owner may change what admins can do' using errcode = '42501';
  end if;
  if app_private.staff_has_role(a.id, p_role) and not is_owner then
    raise exception 'you cannot change a role you hold' using errcode = '42501';
  end if;
  if p_delete and not (select allow_delete from app_private.ai_tables where name = p_table) then
    raise exception 'rows in "%" can never be deleted by the AI', p_table using errcode = '42501';
  end if;
  if not (p_read or p_add or p_edit or p_delete) then
    delete from app_private.role_ai_grants where role_id = p_role and ai_table = p_table;
  else
    insert into app_private.role_ai_grants (role_id, ai_table, can_read, can_add, can_edit, can_delete)
    values (p_role, p_table, p_read, p_add, p_edit, p_delete)
    on conflict (role_id, ai_table) do update
      set can_read = excluded.can_read, can_add = excluded.can_add,
          can_edit = excluded.can_edit, can_delete = excluded.can_delete;
  end if;
end;
$$;

revoke execute on function api.admin_overview(text), api.admin_staff_add(text, text, text),
  api.admin_staff_update(text, uuid, text, boolean), api.admin_role_save(text, text, text, text),
  api.admin_role_delete(text, text), api.admin_staff_role(text, uuid, text, boolean),
  api.admin_grant(text, text, text, boolean, boolean, boolean, boolean)
  from public, anon, authenticated, app_read, app_write, app_public, app_admin;
grant execute on function api.admin_overview(text), api.admin_staff_add(text, text, text),
  api.admin_staff_update(text, uuid, text, boolean), api.admin_role_save(text, text, text, text),
  api.admin_role_delete(text, text), api.admin_staff_role(text, uuid, text, boolean),
  api.admin_grant(text, text, text, boolean, boolean, boolean, boolean)
  to app_admin;

-- ---------------------------------------------------------------------
-- 7. The first owner (run ONCE per project, by hand, in the SQL editor)
--    No app role may call it, and it refuses once an owner exists.
--    Usage: select app_private.bootstrap_owner('you@example.com', 'Your Name');
-- ---------------------------------------------------------------------
create or replace function app_private.bootstrap_owner(p_email text, p_name text)
returns uuid
language plpgsql
set search_path = ''
as $$
declare
  new_id uuid;
begin
  if exists (select 1 from app_private.staff_roles where role_id = 'owner') then
    raise exception 'an owner already exists; add people through the admin kit' using errcode = '42501';
  end if;
  insert into app_private.staff (email, name) values (lower(btrim(p_email)), btrim(p_name))
  on conflict (email) do update set active = true
  returning id into new_id;
  insert into app_private.staff_roles (staff_id, role_id) values (new_id, 'owner');
  return new_id;
end;
$$;
revoke execute on function app_private.bootstrap_owner(text, text)
  from public, anon, authenticated, app_read, app_write, app_public, app_admin;
