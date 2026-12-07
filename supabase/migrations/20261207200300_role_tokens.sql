-- =====================================================================
-- 4. ONE-ROLE TOKENS (fix 5 from the design review)
-- Back-end code never holds the secret key or a signing key. Instead, each
-- back-end part signs in as its own Supabase Auth "service account", and this
-- hook puts exactly one role (app_read, app_write or app_public) into that
-- account's token. Tokens expire after an hour. Ordinary app users are untouched.
-- =====================================================================

-- Which service account gets which role. Filled per app, never in the shell.
create table if not exists app_private.service_accounts (
  user_id    uuid primary key references auth.users (id) on delete cascade,
  db_role    text not null check (db_role in ('app_read', 'app_write', 'app_public')),
  purpose    text not null,                  -- for example 'API Worker, public forms'
  created_at timestamptz not null default now()
);

-- Locked down: only Supabase Auth may read it, and only to issue tokens.
alter table app_private.service_accounts enable row level security;
revoke all on app_private.service_accounts from public, anon, authenticated, app_read, app_write, app_public;
grant usage  on schema app_private to supabase_auth_admin;
grant select on app_private.service_accounts to supabase_auth_admin;
drop policy if exists "auth server reads service accounts" on app_private.service_accounts;
create policy "auth server reads service accounts"
  on app_private.service_accounts
  for select
  to supabase_auth_admin
  using (true);

-- The hook Supabase Auth calls every time it issues a token.
-- A service account's token gets its one role; everyone else's token is unchanged.
create or replace function app_private.custom_access_token_hook(event jsonb)
returns jsonb
language plpgsql
stable
set search_path = ''
as $$
declare
  assigned text;
begin
  select sa.db_role into assigned
    from app_private.service_accounts sa
   where sa.user_id = (event ->> 'user_id')::uuid;

  if assigned is null then
    return event;
  end if;

  return jsonb_set(event, '{claims,role}', to_jsonb(assigned));
end;
$$;
revoke execute on function app_private.custom_access_token_hook(jsonb) from public, anon, authenticated;
grant  execute on function app_private.custom_access_token_hook(jsonb) to supabase_auth_admin;
