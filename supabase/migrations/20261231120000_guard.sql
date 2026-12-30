-- =====================================================================
-- THE GUARD (Phase 10 step 2, checklist rows D1, D2, D6, D7)
-- The database watches itself every minute and acts without waiting for a
-- person. Nothing here needs a key, a Worker or the internet to act.
--
--   gate.check()              runs before EVERY Data API request. Refuses it when the
--                             database is locked, or when the caller doesn't show the
--                             "door key" that only our Workers hold.
--   app_private.guard_run()   runs every minute (pg_cron): looks for signs of an attack,
--                             writes an event, and takes the action listed below.
--   app_private.guard_events  what was seen and done. The jobs Worker reads the new ones
--                             (api.watch_poll, role app_watch) and sends the alarms.
--
-- What it does by itself:
--   signal                                            level   action
--   a decoy account signs in                          red     LOCK
--   owner/admin/service account added outside the kit red     LOCK
--   security rules changed without a migration        red     LOCK
--   a service account signs in from outside our Workers red   sign it out (the door key refuses it anyway)
--   too many calls without the door key               orange  tell (they were all refused)
--   one person's AI calls refused again and again     orange  pause that person's AI for 1 hour
--   one person reaches the daily AI cap               orange  that person's AI stops until midnight UTC
--   many failed customer sign-ins                     orange  tell (the Workers already slow them down)
--   owner or admin added in the admin kit             orange  tell
--   a new migration was applied                       yellow  accept the new rules as normal
-- Only signs that a stranger on the internet CANNOT cause may lock the app. Otherwise an
-- attacker could use the lock itself to take the app offline.
--
-- Modes:  observe (default) watch and tell, never lock or sign out
--         act               everything above
--         off               do nothing (the gate still works)
-- By hand, in the SQL editor (owner only):
--   select app_private.guard_lock('why');      lock everything now
--   select app_private.guard_unlock();         open again, accepting today's security rules
--   select app_private.guard_ai(false);        AI tools off (true = on)
--   select app_private.guard_pause(30);        30 minutes of hand work without automatic locks
--   select app_private.guard_mode('act');      let it act by itself
-- What the gate does NOT cover: Supabase Auth and Storage have their own addresses. While locked,
-- a sign-in can still succeed, but the token it gives opens nothing in the Data API.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. A fifth narrow role: the watch (jobs Worker). It can read alarm codes, nothing else.
-- ---------------------------------------------------------------------
do $$
begin
  if not exists (select from pg_roles where rolname = 'app_watch') then
    create role app_watch nologin noinherit;
  end if;
end
$$;
grant app_watch to authenticator;
grant usage on schema api to app_watch;
alter role app_watch set statement_timeout = '5s';

alter table app_private.service_accounts drop constraint if exists service_accounts_db_role_check;
alter table app_private.service_accounts add constraint service_accounts_db_role_check
  check (db_role in ('app_read', 'app_write', 'app_public', 'app_admin', 'app_watch'));

-- ---------------------------------------------------------------------
-- 2. Tables. RLS on, no grants: no API role can see or change them.
-- ---------------------------------------------------------------------
create table if not exists app_private.guard_state (
  id              boolean primary key default true check (id),      -- exactly one row
  mode            text not null default 'observe' check (mode in ('off', 'observe', 'act')),
  paused_until    timestamptz,                                      -- hand work: no automatic locks until then
  locked_at       timestamptz,                                      -- not null = the Data API refuses everyone
  ai_on           boolean not null default true,
  door_hashes     text[] not null default '{}',                     -- sha256 of the door key(s); empty = not asked for yet
  worker_tags     text[] not null default '{}',                     -- the sign-in label our Workers send (derived from the key)
  sign_out_all    boolean not null default false,                   -- asked for by a lock, done by the next run
  rules_ok        text,                                             -- fingerprint of the security rules we accept
  rules_migration text,                                             -- newest migration when it was accepted
  rules_seen      text,                                             -- a different fingerprint, seen once
  door_seen       bigint not null default 0,                        -- refusals counted up to the last run
  last_run_at     timestamptz,
  -- limits (tune per app; never written in the public repo's docs)
  cap_rows_day    integer not null default 5000 check (cap_rows_day > 0),
  cap_writes_day  integer not null default 200  check (cap_writes_day > 0),
  max_refused_ai  integer not null default 10   check (max_refused_ai > 0),   -- per person, per 10 minutes
  max_failed_signins integer not null default 30 check (max_failed_signins > 0),
  max_door        integer not null default 5    check (max_door > 0)          -- per minute
);
insert into app_private.guard_state (id) values (true) on conflict do nothing;

create table if not exists app_private.guard_events (
  id       bigint generated always as identity primary key,
  at       timestamptz not null default now(),
  level    text not null check (level in ('yellow', 'orange', 'red')),
  code     text not null check (code ~ '^[a-z_]{3,40}$'),   -- what the alarm says; never a name or an email
  ref      text not null,                                   -- which row, for you to look up; never sent out
  action   text not null,                                   -- what the guard did
  sent_at  timestamptz,                                     -- when the alarm went out
  unique (code, ref)                                        -- the same thing is reported once
);

create table if not exists app_private.ai_usage (
  staff_id  uuid not null references app_private.staff (id) on delete cascade,
  day       date not null,
  rows_read integer not null default 0,
  primary key (staff_id, day)
);

create table if not exists app_private.ai_pauses (
  staff_id uuid primary key references app_private.staff (id) on delete cascade,
  until    timestamptz not null
);

-- Accounts that nobody may ever use. Someone who finds the password and tries it gives themselves away.
create table if not exists app_private.decoys (
  user_id uuid primary key references auth.users (id) on delete cascade
);

alter table app_private.guard_state  enable row level security;
alter table app_private.guard_events enable row level security;
alter table app_private.ai_usage     enable row level security;
alter table app_private.ai_pauses    enable row level security;
alter table app_private.decoys       enable row level security;
revoke all on app_private.guard_state, app_private.guard_events, app_private.ai_usage,
  app_private.ai_pauses, app_private.decoys
  from public, anon, authenticated, app_read, app_write, app_public, app_admin, app_watch;

-- Service accounts are now audited too, so a new one can't appear quietly. (Its row has no "id",
-- so the log keeps the whole row but can't undo it.)
select audit.enable('app_private.service_accounts');
create index if not exists log_actor_at on audit.log (actor, at desc);
create index if not exists ai_calls_at on audit.ai_calls (at desc);
create index if not exists customer_auth_at on audit.customer_auth (at desc);

-- Calls refused at the door. A counter (sequence) keeps its value when a request is refused and
-- rolled back; a table row would vanish with it.
create sequence if not exists app_private.door_refusals;
revoke all on sequence app_private.door_refusals
  from public, anon, authenticated, app_read, app_write, app_public, app_admin, app_watch;

-- ---------------------------------------------------------------------
-- 3. The gate: before every Data API request (PostgREST's pre-request function)
--    Its own schema, holding only this function, and not shown by the Data API.
-- ---------------------------------------------------------------------
create schema if not exists gate;
revoke all on schema gate from public;
alter default privileges in schema gate revoke execute on functions from public;

create or replace function gate.check()
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  g    app_private.guard_state;
  who  text := current_setting('role', true);
  shown text := nullif(current_setting('request.headers', true), '')::jsonb ->> 'x-door-key';
begin
  select * into strict g from app_private.guard_state;
  if cardinality(g.door_hashes) > 0
     and (shown is null
          or not (pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(shown, 'UTF8')), 'hex') = any (g.door_hashes))) then
    -- Counting is a write, and some requests are read-only: those are refused without being counted.
    if current_setting('transaction_read_only') = 'off' then
      perform pg_catalog.nextval('app_private.door_refusals'::pg_catalog.regclass);
    end if;
    raise exception 'not allowed' using errcode = 'PT403';      -- PostgREST turns PTxxx into HTTP xxx
  end if;
  -- Locked: only the watch may still ask, so the alarms keep working.
  if g.locked_at is not null and who is distinct from 'app_watch' then
    raise exception 'closed for safety' using errcode = 'PT503';
  end if;
end;
$$;
revoke execute on function gate.check() from public;
grant usage on schema gate to anon, authenticated, app_read, app_write, app_public, app_admin, app_watch;
grant execute on function gate.check() to anon, authenticated, app_read, app_write, app_public, app_admin, app_watch;
do $$
begin
  if exists (select from pg_roles where rolname = 'service_role') then
    grant usage on schema gate to service_role;
    grant execute on function gate.check() to service_role;
  end if;
end
$$;
alter role authenticator set pgrst.db_pre_request = 'gate.check';
notify pgrst, 'reload config';

-- ---------------------------------------------------------------------
-- 4. Writing an event, and locking
-- ---------------------------------------------------------------------
-- May the guard take strong actions right now?
create or replace function app_private.guard_may_act()
returns boolean
language sql
stable
set search_path = ''
as $$
  select g.mode = 'act' and (g.paused_until is null or g.paused_until < now()) from app_private.guard_state g;
$$;

-- Record something once. p_lock: also lock the database (only in act mode, not during hand work).
-- Returns true when it is new.
create or replace function app_private.guard_event(p_level text, p_code text, p_ref text, p_action text, p_lock boolean default false)
returns boolean
language plpgsql
set search_path = ''
as $$
declare
  act boolean := p_lock and app_private.guard_may_act();
begin
  insert into app_private.guard_events (level, code, ref, action)
  values (p_level, p_code, p_ref, case when act then 'locked' when p_lock then 'would lock' else p_action end)
  on conflict (code, ref) do nothing;
  if not found then
    return false;
  end if;
  if act then
    update app_private.guard_state set locked_at = coalesce(locked_at, now()), sign_out_all = true;
  end if;
  return true;
end;
$$;

-- ---------------------------------------------------------------------
-- 5. A fingerprint of everything that decides who may do what.
--    If it changes without a migration, someone changed the rules by hand.
-- ---------------------------------------------------------------------
create or replace function app_private.guard_fingerprint()
returns text
language sql
stable
set search_path = ''
as $$
  with ns as (
    select n.oid, n.nspname, n.nspacl from pg_catalog.pg_namespace n
     where not app_private.is_managed_schema(n.nspname)
  ), parts as (
    -- schemas and who may look inside
    select 'schema ' || nspname || ' ' || coalesce((select string_agg(a::text, ',' order by a::text) from unnest(nspacl) a), '') as line from ns
    union all  -- tables, views, sequences: row-level security and rights
    select 'rel ' || ns.nspname || '.' || c.relname || ' ' || c.relkind::text || c.relrowsecurity || c.relforcerowsecurity || ' '
           || coalesce((select string_agg(a::text, ',' order by a::text) from unnest(c.relacl) a), '')
      from pg_catalog.pg_class c join ns on ns.oid = c.relnamespace where c.relkind in ('r', 'p', 'v', 'm', 'S')
    union all  -- what the views show
    select 'view ' || ns.nspname || '.' || c.relname || ' ' || pg_catalog.md5(pg_catalog.pg_get_viewdef(c.oid))
      from pg_catalog.pg_class c join ns on ns.oid = c.relnamespace where c.relkind in ('v', 'm')
    union all  -- row-level security policies
    select 'policy ' || p.schemaname || '.' || p.tablename || ' ' || p.policyname || ' ' || p.permissive || ' ' || p.cmd || ' '
           || p.roles::text || ' ' || coalesce(p.qual, '') || ' ' || coalesce(p.with_check, '')
      from pg_catalog.pg_policies p join ns on ns.nspname = p.schemaname
    union all  -- functions: code, rights, and whether they run as their owner
    select 'func ' || p.oid::pg_catalog.regprocedure::text || ' ' || p.prosecdef || ' ' || p.proowner::pg_catalog.regrole::text || ' '
           || pg_catalog.md5(p.prosrc) || ' ' || coalesce(p.proconfig::text, '') || ' '
           || coalesce((select string_agg(a::text, ',' order by a::text) from unnest(p.proacl) a), '')
      from pg_catalog.pg_proc p join ns on ns.oid = p.pronamespace
    union all  -- triggers (the audit log hangs on them), ours on Supabase's tables included
    select 'trigger ' || t.tgrelid::pg_catalog.regclass::text || ' ' || t.tgname || ' ' || t.tgenabled::text || ' ' || t.tgfoid::pg_catalog.regprocedure::text
      from pg_catalog.pg_trigger t join pg_catalog.pg_proc p on p.oid = t.tgfoid join ns on ns.oid = p.pronamespace
     where not t.tgisinternal
    union all  -- event triggers (they switch row-level security on for new tables)
    select 'evt ' || e.evtname || ' ' || e.evtenabled::text || ' ' || e.evtfoid::pg_catalog.regprocedure::text from pg_catalog.pg_event_trigger e
     where e.evtname = 'app_rls_auto_enable'
    union all  -- our roles: what they are, their settings, who belongs to them
    select 'role ' || r.rolname || ' ' || r.rolsuper || r.rolinherit || r.rolcreaterole || r.rolcreatedb || r.rolcanlogin || r.rolbypassrls
           || ' ' || coalesce((select string_agg(s, ',' order by s) from pg_catalog.pg_db_role_setting d, unnest(d.setconfig) s where d.setrole = r.oid), '')
      from pg_catalog.pg_roles r
     where r.rolname in ('anon', 'authenticated', 'app_read', 'app_write', 'app_public', 'app_admin', 'app_watch', 'backup_reader')
    union all
    select 'pre_request ' || s from pg_catalog.pg_db_role_setting d join pg_catalog.pg_roles r on r.oid = d.setrole, unnest(d.setconfig) s
     where r.rolname = 'authenticator' and s like 'pgrst.db_pre_request=%'
    union all
    select 'member ' || m.member::pg_catalog.regrole::text || ' of ' || m.roleid::pg_catalog.regrole::text
      from pg_catalog.pg_auth_members m join pg_catalog.pg_roles r on r.oid = m.member
     where r.rolname in ('anon', 'authenticated', 'authenticator', 'app_read', 'app_write', 'app_public', 'app_admin', 'app_watch', 'backup_reader')
    union all  -- what the AI may reach
    select 'ai ' || t.name || ' ' || t.table_name::text || ' ' || t.read_view::text || ' ' || t.writable_columns::text || ' ' || t.allow_delete
      from app_private.ai_tables t
  )
  select pg_catalog.md5(string_agg(line, E'\n' order by line collate "C")) from parts;
$$;

-- The newest migration, or '' where the list doesn't exist.
create or replace function app_private.guard_migration()
returns text
language plpgsql
stable
set search_path = ''
as $$
declare
  v text;
begin
  if pg_catalog.to_regclass('supabase_migrations.schema_migrations') is null then
    return '';
  end if;
  execute 'select max(version) from supabase_migrations.schema_migrations' into v;
  return coalesce(v, '');
end;
$$;

-- ---------------------------------------------------------------------
-- 6. Sign-ins: noticed at the moment they happen (a session can be deleted a second later).
--    Our Workers label their sign-ins with a tag derived from the door key. A service account
--    signing in without that label is someone else holding its password.
--    This must never break a sign-in: any problem here is swallowed.
-- ---------------------------------------------------------------------
create or replace function app_private.guard_on_session()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  tags text[];
begin
  if exists (select 1 from app_private.decoys d where d.user_id = new.user_id) then
    perform app_private.guard_event('red', 'decoy_used', new.id::text, 'told', true);
  elsif exists (select 1 from app_private.service_accounts s where s.user_id = new.user_id) then
    select worker_tags into tags from app_private.guard_state;
    if cardinality(tags) > 0 and not (coalesce(new.user_agent, '') = any (tags)) then
      perform app_private.guard_event('red', 'service_password_used', new.id::text,
        case when app_private.guard_may_act() then 'signed out' else 'told' end);
    end if;
  end if;
  return null;
exception when others then
  return null;
end;
$$;
revoke execute on function app_private.guard_on_session() from public;
drop trigger if exists guard_on_session on auth.sessions;
create trigger guard_on_session after insert on auth.sessions
  for each row execute function app_private.guard_on_session();

-- ---------------------------------------------------------------------
-- 7. The run, every minute
-- ---------------------------------------------------------------------
create or replace function app_private.guard_run()
returns void
language plpgsql
set search_path = ''
as $$
declare
  g    app_private.guard_state;
  act  boolean;
  fp   text;
  mig  text;
  door bigint;
  r    record;
begin
  if not pg_catalog.pg_try_advisory_xact_lock(710010) then
    return;                                        -- the previous run is still going
  end if;
  select * into strict g from app_private.guard_state for update;
  if g.mode = 'off' then
    update app_private.guard_state set last_run_at = now();
    return;
  end if;
  act := app_private.guard_may_act();

  -- a) New owners, admins and service accounts. In the admin kit: tell. Any other way: lock.
  for r in
    select l.id, l.db_role from audit.log l
     where l.at > now() - interval '15 minutes'
       and l.table_schema = 'app_private' and l.op in ('INSERT', 'UPDATE')
       and (l.table_name = 'service_accounts'
            or (l.table_name = 'staff_roles' and l.new_row ->> 'role_id' in ('owner', 'admin')))
  loop
    if r.db_role = 'app_admin' then
      perform app_private.guard_event('orange', 'admin_added', r.id::text, 'told');
    else
      perform app_private.guard_event('red', 'admin_added_outside', r.id::text, 'told', true);
    end if;
  end loop;

  -- b) The security rules. Seen twice in a row before acting, so a deploy in progress isn't an attack.
  fp := app_private.guard_fingerprint();
  mig := app_private.guard_migration();
  if g.rules_ok is null then
    update app_private.guard_state set rules_ok = fp, rules_migration = mig, rules_seen = null;
  elsif fp = g.rules_ok then
    update app_private.guard_state set rules_migration = mig, rules_seen = null;
  elsif mig is distinct from g.rules_migration then
    perform app_private.guard_event('yellow', 'migration_applied', mig, 'accepted');
    update app_private.guard_state set rules_ok = fp, rules_migration = mig, rules_seen = null;
  elsif g.rules_seen is distinct from fp then
    update app_private.guard_state set rules_seen = fp;
  else
    perform app_private.guard_event('red', 'rules_changed', fp, 'told', true);
  end if;

  -- c) Calls refused at the door since the last run.
  select case when is_called then last_value else 0 end into door from app_private.door_refusals;
  if door - g.door_seen >= g.max_door then
    perform app_private.guard_event('orange', 'door_refusals', to_char(now(), 'YYYY-MM-DD HH24'), 'refused');  -- once an hour
  end if;

  -- d) One person's AI calls refused again and again: pause them for an hour.
  for r in
    select s.id, count(*) as n, max(c.id) as last_id
      from audit.ai_calls c join app_private.staff s on s.id::text = c.actor
     where c.at > now() - interval '10 minutes' and not c.ok
     group by s.id having count(*) >= g.max_refused_ai
  loop
    if not exists (select 1 from app_private.ai_pauses p where p.staff_id = r.id and p.until > now())
       and app_private.guard_event('orange', 'ai_refusals', r.last_id::text, case when act then 'paused 1 hour' else 'told' end)
       and act then
      insert into app_private.ai_pauses (staff_id, until) values (r.id, now() + interval '1 hour')
      on conflict (staff_id) do update set until = excluded.until;
    end if;
  end loop;

  -- e) Someone reached the daily AI cap (staff_require already refuses them until midnight UTC).
  for r in select u.staff_id, u.day from app_private.ai_usage u
            where u.day = (now() at time zone 'utc')::date and u.rows_read >= g.cap_rows_day loop
    perform app_private.guard_event('orange', 'ai_read_cap', r.staff_id || ' ' || r.day, 'stopped until midnight UTC');
  end loop;
  for r in select l.actor, count(*) from audit.log l
            where l.at >= date_trunc('day', now() at time zone 'utc') at time zone 'utc'
              and l.actor is not null and l.db_role = 'app_write'
            group by l.actor having count(*) >= g.cap_writes_day loop
    perform app_private.guard_event('orange', 'ai_write_cap', r.actor || ' ' || (now() at time zone 'utc')::date, 'stopped until midnight UTC');
  end loop;

  -- f) Many failed customer sign-ins: once an hour.
  if (select count(*) from audit.customer_auth a
       where a.at > now() - interval '10 minutes' and a.event in ('signin', 'mfa') and not a.ok) >= g.max_failed_signins then
    perform app_private.guard_event('orange', 'signin_attack', to_char(now(), 'YYYY-MM-DD HH24'), 'slowed down');
  end if;

  -- g) Sign out what must be signed out (not done inside the sign-in itself, which would break it).
  if act then
    delete from auth.sessions s using app_private.guard_events e
     where e.code in ('service_password_used', 'decoy_used') and e.ref = s.id::text;
  end if;
  if (select sign_out_all from app_private.guard_state) then
    delete from auth.sessions;
  end if;

  -- Tidy: sent events for 2 years, usage for 90 days.
  delete from app_private.guard_events where sent_at < now() - interval '2 years';
  delete from app_private.ai_usage where day < current_date - 90;

  update app_private.guard_state set last_run_at = now(), door_seen = door, sign_out_all = false;
end;
$$;

-- ---------------------------------------------------------------------
-- 8. AI: the off switch, pauses and daily caps are checked on every tool call
-- ---------------------------------------------------------------------
create or replace function app_private.staff_require(p_staff uuid, p_table text, p_action text)
returns void
language plpgsql
stable
set search_path = ''
as $$
declare
  g app_private.guard_state;
  today timestamptz := date_trunc('day', now() at time zone 'utc') at time zone 'utc';
begin
  if not app_private.staff_can(p_staff, p_table, p_action) then
    raise exception 'your role does not allow % on "%"', p_action, p_table using errcode = '42501';
  end if;
  select * into strict g from app_private.guard_state;
  if not g.ai_on then
    raise exception 'the AI tools are switched off' using errcode = '42501';
  end if;
  if exists (select 1 from app_private.ai_pauses p where p.staff_id = p_staff and p.until > now()) then
    raise exception 'your AI access is paused for safety; try again later' using errcode = '42501';
  end if;
  if p_action = 'read' then
    if coalesce((select u.rows_read from app_private.ai_usage u
                  where u.staff_id = p_staff and u.day = (now() at time zone 'utc')::date), 0) >= g.cap_rows_day then
      raise exception 'daily limit of rows read reached; it resets at midnight UTC' using errcode = '42501';
    end if;
  elsif (select count(*) from audit.log l
          where l.actor = p_staff::text and l.at >= today and l.db_role = 'app_write') >= g.cap_writes_day then
    raise exception 'daily limit of changes reached; it resets at midnight UTC' using errcode = '42501';
  end if;
end;
$$;

-- query: as before, and the DATABASE counts the rows given to each person (so it is no longer "stable").
create or replace function api.ai_query(
  p_staff    text,
  p_table    text,
  p_filters  jsonb   default '{}'::jsonb,
  p_order_by text    default null,
  p_limit    integer default 50)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  s   app_private.staff := app_private.staff_lookup(p_staff);
  res jsonb;
begin
  perform app_private.staff_require(s.id, p_table, 'read');
  res := app_private.ai_query_core(p_table, p_filters, p_order_by, p_limit);
  insert into app_private.ai_usage as u (staff_id, day, rows_read)
  values (s.id, (now() at time zone 'utc')::date, jsonb_array_length(res))
  on conflict (staff_id, day) do update set rows_read = u.rows_read + excluded.rows_read;
  return res;
end;
$$;

-- ---------------------------------------------------------------------
-- 9. The watch: what the jobs Worker may ask (role app_watch). Codes only: no names, no data.
-- ---------------------------------------------------------------------
create or replace function api.watch_poll()
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select jsonb_build_object(
    'mode', g.mode,
    'locked', g.locked_at is not null,
    'run_age', coalesce(extract(epoch from now() - g.last_run_at)::integer, -1),   -- seconds; -1 = never ran
    'events', (select coalesce(jsonb_agg(jsonb_build_object('id', e.id, 'at', e.at, 'level', e.level,
                                                           'code', e.code, 'action', e.action) order by e.id), '[]'::jsonb)
                 from (select * from app_private.guard_events where sent_at is null order by id limit 20) e))
    from app_private.guard_state g;
$$;

create or replace function api.watch_sent(p_ids bigint[])
returns void
language sql
security definer
set search_path = ''
as $$
  update app_private.guard_events set sent_at = now() where id = any (p_ids) and sent_at is null;
$$;
revoke execute on function api.watch_poll(), api.watch_sent(bigint[])
  from public, anon, authenticated, app_read, app_write, app_public, app_admin;
grant execute on function api.watch_poll(), api.watch_sent(bigint[]) to app_watch;

-- ---------------------------------------------------------------------
-- 10. Switches for you (SQL editor only)
-- ---------------------------------------------------------------------
create or replace function app_private.guard_lock(p_why text default 'by hand')
returns text
language plpgsql
set search_path = ''
as $$
begin
  update app_private.guard_state set locked_at = coalesce(locked_at, now()), sign_out_all = true;
  insert into app_private.guard_events (level, code, ref, action)
  values ('red', 'locked_by_hand', to_char(clock_timestamp(), 'YYYY-MM-DD HH24:MI:SS.US') || ' ' || left(p_why, 200), 'locked')
  on conflict do nothing;
  return 'LOCKED. Every Data API request is refused. Open again with: select app_private.guard_unlock();';
end;
$$;

create or replace function app_private.guard_unlock()
returns text
language plpgsql
set search_path = ''
as $$
begin
  update app_private.guard_state
     set locked_at = null, sign_out_all = false, rules_seen = null,
         rules_ok = app_private.guard_fingerprint(), rules_migration = app_private.guard_migration();
  insert into app_private.guard_events (level, code, ref, action)
  values ('yellow', 'unlocked', to_char(clock_timestamp(), 'YYYY-MM-DD HH24:MI:SS.US'), 'open again') on conflict do nothing;
  return 'Open again. Today''s security rules are now the accepted ones.';
end;
$$;

create or replace function app_private.guard_mode(p_mode text)
returns text
language sql
set search_path = ''
as $$
  update app_private.guard_state set mode = p_mode returning 'Guard mode: ' || mode;
$$;

create or replace function app_private.guard_pause(p_minutes integer)
returns text
language sql
set search_path = ''
as $$
  update app_private.guard_state set paused_until = now() + make_interval(mins => least(greatest(p_minutes, 0), 480))
  returning 'No automatic locks until ' || to_char(paused_until, 'YYYY-MM-DD HH24:MI TZ');
$$;

create or replace function app_private.guard_ai(p_on boolean)
returns text
language sql
set search_path = ''
as $$
  update app_private.guard_state set ai_on = p_on returning case when ai_on then 'AI tools ON' else 'AI tools OFF' end;
$$;

-- The door key itself never enters the database: only its sha256 and the sign-in label made from it.
-- A list, so a new key can be accepted beside the old one while the Workers change over. '{}' = stop asking.
create or replace function app_private.guard_door(p_hashes text[], p_tags text[])
returns text
language plpgsql
set search_path = ''
as $$
begin
  if exists (select 1 from unnest(p_hashes) h where h !~ '^[0-9a-f]{64}$')
     or exists (select 1 from unnest(p_tags) t where t !~ '^app-shell/[0-9a-f]{32}$')
     or cardinality(p_hashes) <> cardinality(p_tags) then
    raise exception 'use the line printed by the door-key script' using errcode = '22023';
  end if;
  update app_private.guard_state set door_hashes = p_hashes, worker_tags = p_tags;
  return case when cardinality(p_hashes) = 0 then 'Door key OFF' else 'Door key ON (' || cardinality(p_hashes) || ')' end;
end;
$$;

revoke execute on function app_private.guard_may_act(), app_private.guard_event(text, text, text, text, boolean),
  app_private.guard_fingerprint(), app_private.guard_migration(), app_private.guard_run(),
  app_private.guard_lock(text), app_private.guard_unlock(), app_private.guard_mode(text),
  app_private.guard_pause(integer), app_private.guard_ai(boolean), app_private.guard_door(text[], text[])
  from public, anon, authenticated, app_read, app_write, app_public, app_admin, app_watch;

-- ---------------------------------------------------------------------
-- 11. The clock: every minute, inside the database (Supabase Cron = pg_cron)
-- ---------------------------------------------------------------------
do $$
begin
  if not exists (select from pg_available_extensions where name = 'pg_cron') then
    raise warning 'pg_cron is not available here: the guard will not run by itself';
    return;
  end if;
  create extension if not exists pg_cron with schema pg_catalog;
  perform cron.schedule('guard-run', '* * * * *', 'select app_private.guard_run()');
  -- pg_cron keeps a line per run and never tidies up: keep 7 days.
  perform cron.schedule('guard-tidy', '27 4 * * *', $c$delete from cron.job_run_details where end_time < now() - interval '7 days'$c$);
end
$$;
