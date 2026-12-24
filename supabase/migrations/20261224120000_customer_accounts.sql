-- =====================================================================
-- CUSTOMER ACCOUNTS (Phase 7 step 6, checklist rows S7, S9, S11)
-- Customers are Supabase Auth users who signed up through the API Worker
-- (their sign-up carries user_metadata.kind = 'customer'). Staff and service
-- accounts are Auth users too, but never get a customer profile.
--   app_private.customer_profiles : name and language, one row per customer
--   audit.customer_auth            : sign-in history (sign-ups, sign-ins, resets,
--                                    2-step changes). Never passwords or tokens.
-- Customers reach their own data only with their own token (role authenticated),
-- through two functions; row-level security limits every read and write to
-- their own row (S7). The API Worker's service account (app_public) may only
-- ADD history lines.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. Profiles
-- ---------------------------------------------------------------------
create table if not exists app_private.customer_profiles (
  user_id      uuid primary key references auth.users (id) on delete cascade,
  display_name text not null check (char_length(btrim(display_name)) between 1 and 100),
  lang         text not null default 'en' check (lang in ('en', 'es')),
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);
alter table app_private.customer_profiles enable row level security;
revoke all on app_private.customer_profiles from public, anon, authenticated, app_read, app_write, app_public, app_admin;
select audit.enable('app_private.customer_profiles');

-- A customer sees and changes only their own row. No insert or delete for them:
-- the row is made at sign-up (below) and goes when the account is deleted.
grant usage on schema app_private to authenticated;
grant select (user_id, display_name, lang, created_at, updated_at) on app_private.customer_profiles to authenticated;
grant update (display_name, lang, updated_at) on app_private.customer_profiles to authenticated;
drop policy if exists "customer reads own profile" on app_private.customer_profiles;
create policy "customer reads own profile" on app_private.customer_profiles
  for select to authenticated using (user_id = (select auth.uid()));
drop policy if exists "customer changes own profile" on app_private.customer_profiles;
create policy "customer changes own profile" on app_private.customer_profiles
  for update to authenticated using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

-- Make the profile when Supabase Auth creates a customer (only for kind = customer).
create or replace function app_private.customer_on_signup()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  meta jsonb := coalesce(new.raw_user_meta_data, '{}'::jsonb);
  nm   text  := left(btrim(coalesce(meta ->> 'name', '')), 100);
begin
  if meta ->> 'kind' is distinct from 'customer' then
    return new;                                      -- staff and service accounts: nothing
  end if;
  insert into app_private.customer_profiles (user_id, display_name, lang)
  values (new.id,
          case when nm = '' then 'Customer' else nm end,
          case when meta ->> 'lang' = 'es' then 'es' else 'en' end)
  on conflict (user_id) do nothing;
  return new;
end;
$$;
revoke execute on function app_private.customer_on_signup() from public, anon, authenticated;
drop trigger if exists customer_on_signup on auth.users;
create trigger customer_on_signup after insert on auth.users
  for each row execute function app_private.customer_on_signup();

-- ---------------------------------------------------------------------
-- 2. Sign-in history
-- ---------------------------------------------------------------------
create table if not exists audit.customer_auth (
  id      bigint generated always as identity primary key,
  at      timestamptz not null default now(),
  user_id uuid references auth.users (id) on delete cascade,   -- null when no account matched
  event   text not null check (event in ('signup', 'confirm', 'signin', 'mfa', 'signout',
                                         'reset_request', 'password_reset', 'password_change',
                                         'mfa_on', 'mfa_off', 'profile_change')),
  ok      boolean not null,
  country text check (country ~ '^[A-Z]{2}$')                  -- from Cloudflare; never an IP address
);
alter table audit.customer_auth enable row level security;
revoke all on audit.customer_auth from public, anon, authenticated, app_read, app_write, app_public, app_admin;
create index if not exists customer_auth_user_at on audit.customer_auth (user_id, at desc);

-- The API Worker (app_public) records an event. It can't read, change or delete any.
create or replace function api.customer_event(p_user uuid, p_event text, p_ok boolean, p_country text default null)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into audit.customer_auth (user_id, event, ok, country)
  values (case when p_user is not null and exists (select 1 from auth.users u where u.id = p_user) then p_user end,
          p_event, coalesce(p_ok, false),
          case when p_country ~ '^[A-Z]{2}$' then p_country end);
end;
$$;

-- ---------------------------------------------------------------------
-- 3. What a signed-in customer can call (with their own token)
-- ---------------------------------------------------------------------
-- My profile and my last 20 history lines. Reads go through row-level security (invoker).
create or replace function api.me()
returns jsonb
language plpgsql
stable
security invoker
set search_path = ''
as $$
declare
  me uuid := auth.uid();
  p  jsonb;
begin
  if me is null then
    raise exception 'not signed in' using errcode = '42501';
  end if;
  select jsonb_build_object('id', c.user_id, 'name', c.display_name, 'lang', c.lang, 'since', c.created_at)
    into p from app_private.customer_profiles c;          -- RLS: only my own row is visible
  if p is null then
    raise exception 'no customer profile' using errcode = 'P0002';
  end if;
  return p || jsonb_build_object('history', app_private.my_history(me));
end;
$$;

-- History lines are read through a narrow definer function that only ever takes auth.uid().
create or replace function app_private.my_history(p_me uuid)
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(jsonb_agg(jsonb_build_object('at', h.at, 'event', h.event, 'ok', h.ok, 'country', h.country)
                            order by h.at desc), '[]'::jsonb)
    from (select * from audit.customer_auth a
           where a.user_id = p_me and p_me = auth.uid()        -- never anyone else's
           order by a.at desc limit 20) h;
$$;

-- Change my name and language. RLS decides which row; no row = not signed in or no profile.
create or replace function api.me_update(p_name text default null, p_lang text default null)
returns jsonb
language plpgsql
security invoker
set search_path = ''
as $$
declare
  n int;
begin
  if auth.uid() is null then
    raise exception 'not signed in' using errcode = '42501';
  end if;
  if p_name is not null and char_length(btrim(p_name)) not between 1 and 100 then
    raise exception 'name must be 1 to 100 characters' using errcode = '22023';
  end if;
  if p_lang is not null and p_lang not in ('en', 'es') then
    raise exception 'language must be en or es' using errcode = '22023';
  end if;
  update app_private.customer_profiles
     set display_name = coalesce(btrim(p_name), display_name),
         lang = coalesce(p_lang, lang),
         updated_at = now();                                  -- RLS: only my own row
  get diagnostics n = row_count;
  if n = 0 then
    raise exception 'no customer profile' using errcode = 'P0002';
  end if;
  return api.me();
end;
$$;

-- ---------------------------------------------------------------------
-- 4. Who may call what
-- ---------------------------------------------------------------------
revoke execute on function api.customer_event(uuid, text, boolean, text), api.me(), api.me_update(text, text),
  app_private.my_history(uuid) from public, anon, authenticated, app_read, app_write, app_public, app_admin;
grant execute on function api.customer_event(uuid, text, boolean, text) to app_public;
grant usage on schema api to authenticated;
grant execute on function api.me(), api.me_update(text, text) to authenticated;
grant execute on function app_private.my_history(uuid) to authenticated;
