-- =====================================================================
-- LINKED ACCOUNTS AND MY DATA (Phase 7 step 7, checklist rows S8, S10)
-- Builds on customer accounts (step 6).
--   app_private.members           : people with no login of their own (for example a child):
--                                   a name, an optional email (never a login) and a birth year
--   app_private.links             : who may act for whom
--                                   kind 'member' = a customer (holder) and a member
--                                   kind 'adult'  = an adult (holder) and another adult (target),
--                                                   who must accept before it is active
--                                   each link says what it allows: view, manage, pay
--   app_private.delete_requests   : "delete my account" waits for an admin
--   app_private.deleted_customers : name + email of deleted customers, admin only, 2 years
-- Customers never read these tables directly. They call narrow functions that
-- only ever act for auth.uid() and refuse a locked account (S8). Anything that
-- must not tell the caller whether an email has an account (invites, the
-- "someone tried to sign up" notice) runs as the API Worker's service account
-- (app_public), so the answer reaches the Worker but never the page.
-- Deleting a customer removes their sign-in, profile, members, links, history
-- and their rows in the audit log; only the archive keeps name + email (S10,
-- accepted risk, cleared after 2 years).
-- Apps: any table of your own that points at auth.users must say
-- "on delete set null" (records the business keeps, without the person) or
-- "on delete cascade" (records that go with the person).
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. Profile additions: account status and the last sign-up notice
-- ---------------------------------------------------------------------
alter table app_private.customer_profiles
  add column if not exists status    text not null default 'active' check (status in ('active', 'locked')),
  add column if not exists notice_at timestamptz;                 -- last "someone tried to sign up" email
grant select (status) on app_private.customer_profiles to authenticated;   -- read only; never changed by the customer

-- api.me now also says whether the account is active (the Worker signs a locked account out).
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
  select jsonb_build_object('id', c.user_id, 'name', c.display_name, 'lang', c.lang,
                            'since', c.created_at, 'status', c.status)
    into p from app_private.customer_profiles c;          -- RLS: only my own row is visible
  if p is null then
    raise exception 'no customer profile' using errcode = 'P0002';
  end if;
  return p || jsonb_build_object('history', app_private.my_history(me));
end;
$$;

-- An active customer, or stop. Used by every function below.
create or replace function app_private.active_customer(p_user uuid)
returns boolean
language sql
stable
set search_path = ''
as $$
  select exists (select 1 from app_private.customer_profiles c where c.user_id = p_user and c.status = 'active');
$$;

create or replace function app_private.me_active()
returns uuid
language plpgsql
stable
set search_path = ''
as $$
declare
  me uuid := auth.uid();
begin
  if me is null or not app_private.active_customer(me) then
    raise exception 'not an active customer' using errcode = '42501';
  end if;
  return me;
end;
$$;

-- ---------------------------------------------------------------------
-- 2. Members and links
-- ---------------------------------------------------------------------
create table if not exists app_private.members (
  id         uuid primary key default gen_random_uuid(),
  name       text not null check (char_length(btrim(name)) between 1 and 100),
  email      text check (email is null or (char_length(email) <= 254 and email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$')),
  birth_year integer check (birth_year is null or birth_year between 1900 and 2100),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table app_private.members enable row level security;
revoke all on app_private.members from public, anon, authenticated, app_read, app_write, app_public, app_admin;
select audit.enable('app_private.members');

create table if not exists app_private.links (
  id          uuid primary key default gen_random_uuid(),
  kind        text not null check (kind in ('member', 'adult')),
  holder      uuid not null references auth.users (id) on delete cascade,   -- the one who gets the rights
  target_user uuid references auth.users (id) on delete cascade,            -- adult links (null until we know the account)
  member_id   uuid references app_private.members (id) on delete cascade,   -- member links
  can_view    boolean not null default true,
  can_manage  boolean not null default false,
  can_pay     boolean not null default false,
  status      text not null check (status in ('pending', 'active', 'ended')),
  created_at  timestamptz not null default now(),
  expires_at  timestamptz,                                                  -- pending adult invites: 7 days
  accepted_at timestamptz,
  ended_at    timestamptz,
  check ((kind = 'member' and member_id is not null and target_user is null)
      or (kind = 'adult'  and member_id is null)),
  check (target_user is null or target_user <> holder),
  check (kind = 'member' or status <> 'active' or target_user is not null)  -- an active adult link has both sides
);
alter table app_private.links enable row level security;
revoke all on app_private.links from public, anon, authenticated, app_read, app_write, app_public, app_admin;
select audit.enable('app_private.links');
create unique index if not exists links_one_member_link on app_private.links (holder, member_id)
  where kind = 'member' and status = 'active';
create unique index if not exists links_one_adult_link on app_private.links (holder, target_user)
  where kind = 'adult' and status in ('pending', 'active') and target_user is not null;
create index if not exists links_target on app_private.links (target_user) where target_user is not null;
create index if not exists links_member on app_private.links (member_id) where member_id is not null;

-- May this customer do <right> for this member? Only through an active link held by an active customer.
create or replace function app_private.member_right(p_user uuid, p_member uuid, p_right text)
returns boolean
language sql
stable
set search_path = ''
as $$
  select app_private.active_customer(p_user) and exists (
    select 1 from app_private.links l
     where l.kind = 'member' and l.status = 'active' and l.holder = p_user and l.member_id = p_member
       and case p_right when 'view' then l.can_view when 'manage' then l.can_manage when 'pay' then l.can_pay else false end);
$$;

-- May this customer do <right> for another adult? Only through an accepted link, both sides active.
-- (Apps use this for their own data; the shell itself only shows the other adult's name.)
create or replace function app_private.adult_right(p_user uuid, p_other uuid, p_right text)
returns boolean
language sql
stable
set search_path = ''
as $$
  select app_private.active_customer(p_user) and app_private.active_customer(p_other) and exists (
    select 1 from app_private.links l
     where l.kind = 'adult' and l.status = 'active' and l.holder = p_user and l.target_user = p_other
       and case p_right when 'view' then l.can_view when 'manage' then l.can_manage when 'pay' then l.can_pay else false end);
$$;

-- Clean input for a member's fields.
create or replace function app_private.check_member_input(p_name text, p_email text, p_birth_year integer)
returns void
language plpgsql
immutable
set search_path = ''
as $$
begin
  if p_name is null or char_length(btrim(p_name)) not between 1 and 100 then
    raise exception 'name must be 1 to 100 characters' using errcode = '22023';
  end if;
  if p_email is not null and btrim(p_email) <> ''
     and (char_length(btrim(p_email)) > 254 or btrim(p_email) !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$') then
    raise exception 'email is not valid' using errcode = '22023';
  end if;
  if p_birth_year is not null and p_birth_year not between 1900 and 2100 then
    raise exception 'birth year is not valid' using errcode = '22023';
  end if;
end;
$$;

-- My members (only those I may view), with what my link allows.
create or replace function api.my_members()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  me uuid := app_private.me_active();                   -- a locked account is refused, not shown an empty list
begin
  return (select coalesce(jsonb_agg(jsonb_build_object(
           'id', m.id, 'name', m.name, 'email', m.email, 'birth_year', m.birth_year,
           'can_manage', l.can_manage, 'can_pay', l.can_pay) order by m.name), '[]'::jsonb)
    from app_private.links l
    join app_private.members m on m.id = l.member_id
   where l.kind = 'member' and l.status = 'active' and l.can_view and l.holder = me);
end;
$$;

-- Add a member I look after (I get view, manage and pay). At most 20 per customer.
create or replace function api.member_add(p_name text, p_email text default null, p_birth_year integer default null)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  me uuid := app_private.me_active();
  m  app_private.members;
begin
  perform app_private.check_member_input(p_name, p_email, p_birth_year);
  if (select count(*) from app_private.links l where l.holder = me and l.kind = 'member' and l.status = 'active') >= 20 then
    raise exception 'too many members' using errcode = '54000';
  end if;
  insert into app_private.members (name, email, birth_year)
  values (btrim(p_name), nullif(lower(btrim(p_email)), ''), p_birth_year)
  returning * into m;
  insert into app_private.links (kind, holder, member_id, can_view, can_manage, can_pay, status, accepted_at)
  values ('member', me, m.id, true, true, true, 'active', now());
  return jsonb_build_object('id', m.id, 'name', m.name, 'email', m.email, 'birth_year', m.birth_year);
end;
$$;

-- Change a member: needs "manage".
create or replace function api.member_update(p_id uuid, p_name text, p_email text default null, p_birth_year integer default null)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  me uuid := app_private.me_active();
  m  app_private.members;
begin
  if not app_private.member_right(me, p_id, 'manage') then
    raise exception 'not allowed' using errcode = '42501';           -- same answer for "no such member"
  end if;
  perform app_private.check_member_input(p_name, p_email, p_birth_year);
  update app_private.members
     set name = btrim(p_name), email = nullif(lower(btrim(p_email)), ''), birth_year = p_birth_year, updated_at = now()
   where id = p_id
  returning * into m;
  return jsonb_build_object('id', m.id, 'name', m.name, 'email', m.email, 'birth_year', m.birth_year);
end;
$$;

-- Stop looking after a member: needs "manage". My link ends at once; when nobody else
-- has an active link, the member and their data are deleted.
create or replace function api.member_remove(p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  me uuid := app_private.me_active();
begin
  if not app_private.member_right(me, p_id, 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;
  update app_private.links set status = 'ended', ended_at = now()
   where kind = 'member' and member_id = p_id and holder = me and status = 'active';
  if not exists (select 1 from app_private.links l where l.member_id = p_id and l.status = 'active') then
    perform app_private.forget_member(p_id);
    return jsonb_build_object('deleted', true);
  end if;
  return jsonb_build_object('deleted', false);
end;
$$;

-- Delete a member and every audit line that holds their details.
create or replace function app_private.forget_member(p_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  delete from audit.log a
   where a.table_schema = 'app_private'
     and ((a.table_name = 'members' and a.row_id = p_id::text)
       or (a.table_name = 'links' and (a.old_row ->> 'member_id' = p_id::text or a.new_row ->> 'member_id' = p_id::text)));
  delete from app_private.members where id = p_id;              -- its links go with it
  delete from audit.log a                                       -- the lines that delete just wrote
   where a.table_schema = 'app_private'
     and ((a.table_name = 'members' and a.row_id = p_id::text)
       or (a.table_name = 'links' and a.old_row ->> 'member_id' = p_id::text));
end;
$$;

-- My adult links and invites. The other adult's name shows only once they agreed
-- (an incoming invite shows who invited me; an invite I sent shows no name, so it
-- never tells me whether that address has an account).
create or replace function api.my_links()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  me uuid := app_private.me_active();
begin
  return (select coalesce(jsonb_agg(x.j order by x.created_at desc), '[]'::jsonb) from (
    select l.created_at, jsonb_build_object(
             'id', l.id,
             'direction', case when l.holder = me then 'out' else 'in' end,
             'status', l.status,
             'can_view', l.can_view, 'can_manage', l.can_manage, 'can_pay', l.can_pay,
             'expires_at', case when l.status = 'pending' then l.expires_at end,
             'name', case
                       when l.status = 'active' and l.holder = me
                         then (select c.display_name from app_private.customer_profiles c where c.user_id = l.target_user)
                       when l.target_user = me
                         then (select c.display_name from app_private.customer_profiles c where c.user_id = l.holder)
                     end) as j
      from app_private.links l
     where l.kind = 'adult'
       and l.status in ('pending', 'active')
       and (l.holder = me or (l.target_user = me and (l.status = 'active' or l.expires_at > now())))
  ) x);
end;
$$;

-- Accept or decline an invite sent to me (before it expires).
create or replace function api.link_respond(p_id uuid, p_accept boolean)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  me uuid := app_private.me_active();
  n  int;
begin
  update app_private.links
     set status = case when p_accept then 'active' else 'ended' end,
         accepted_at = case when p_accept then now() end,
         ended_at = case when p_accept then null else now() end
   where id = p_id and kind = 'adult' and target_user = me and status = 'pending' and expires_at > now()
     and app_private.active_customer(holder);
  get diagnostics n = row_count;
  if n = 0 then
    raise exception 'no such invite' using errcode = 'P0002';
  end if;
  return jsonb_build_object('ok', true, 'status', case when p_accept then 'active' else 'ended' end);
end;
$$;

-- End a link (or cancel an invite). Either side can; access stops at once.
create or replace function api.link_end(p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  me uuid := app_private.me_active();
  n  int;
begin
  update app_private.links set status = 'ended', ended_at = now()
   where id = p_id and kind = 'adult' and status in ('pending', 'active') and (holder = me or target_user = me);
  get diagnostics n = row_count;
  if n = 0 then
    raise exception 'no such link' using errcode = 'P0002';
  end if;
  return jsonb_build_object('ok', true);
end;
$$;

-- The API Worker (app_public) sends an invite for a signed-in customer (p_user comes from
-- their verified session). There is always an "invite sent" line for the inviter, so the
-- page looks the same whether or not the address has an account. "notify" (for the
-- Worker only) says whom to email. At most 10 open invites per customer.
create or replace function api.link_invite(p_user uuid, p_email text, p_view boolean, p_manage boolean, p_pay boolean)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  target uuid;
  t_lang text;
  t_name text;
  inviter text;
begin
  if not app_private.active_customer(p_user) then
    raise exception 'not an active customer' using errcode = '42501';
  end if;
  if p_email is null or char_length(btrim(p_email)) > 254 or btrim(p_email) !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then
    raise exception 'email is not valid' using errcode = '22023';
  end if;
  if not (coalesce(p_view, false) or coalesce(p_manage, false) or coalesce(p_pay, false)) then
    raise exception 'choose at least one right' using errcode = '22023';
  end if;
  if (select count(*) from app_private.links l
       where l.holder = p_user and l.kind = 'adult' and l.status = 'pending' and l.expires_at > now()) >= 10 then
    raise exception 'too many open invites' using errcode = '54000';
  end if;
  select u.id, c.lang, c.display_name into target, t_lang, t_name
    from auth.users u join app_private.customer_profiles c on c.user_id = u.id
   where lower(u.email) = lower(btrim(p_email)) and c.status = 'active' and u.id <> p_user
   limit 1;
  if target is not null and exists (select 1 from app_private.links l
       where l.kind = 'adult' and l.holder = p_user and l.target_user = target and l.status in ('pending', 'active')) then
    return jsonb_build_object('ok', true, 'notify', null);          -- already invited or linked: nothing new
  end if;
  insert into app_private.links (kind, holder, target_user, can_view, can_manage, can_pay, status, expires_at)
  values ('adult', p_user, target, coalesce(p_view, false), coalesce(p_manage, false), coalesce(p_pay, false),
          'pending', now() + interval '7 days');
  if target is null then
    return jsonb_build_object('ok', true, 'notify', null);
  end if;
  select c.display_name into inviter from app_private.customer_profiles c where c.user_id = p_user;
  return jsonb_build_object('ok', true, 'notify',
           jsonb_build_object('email', lower(btrim(p_email)), 'lang', t_lang, 'name', t_name, 'inviter', inviter));
end;
$$;

-- ---------------------------------------------------------------------
-- 3. "Someone tried to sign up with your address" (at most one email an hour)
-- ---------------------------------------------------------------------
create or replace function api.signup_attempt(p_email text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  u uuid;
  l text;
begin
  update app_private.customer_profiles c
     set notice_at = now()
    from auth.users au
   where au.id = c.user_id and lower(au.email) = lower(btrim(p_email)) and c.status = 'active'
     and (c.notice_at is null or c.notice_at < now() - interval '1 hour')
  returning c.user_id, c.lang into u, l;
  if u is null then
    return jsonb_build_object('notify', null);
  end if;
  return jsonb_build_object('notify', jsonb_build_object('lang', l));
end;
$$;

-- ---------------------------------------------------------------------
-- 4. Download my data: only my own, and the members I look after
-- ---------------------------------------------------------------------
create or replace function api.my_export()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  me uuid := app_private.me_active();
begin
  return jsonb_build_object(
    'exported_at', now(),
    'account', (select jsonb_build_object('id', c.user_id, 'email', u.email, 'name', c.display_name,
                                          'lang', c.lang, 'since', c.created_at)
                  from app_private.customer_profiles c join auth.users u on u.id = c.user_id
                 where c.user_id = me),
    'members', (select coalesce(jsonb_agg(jsonb_build_object('id', m.id, 'name', m.name, 'email', m.email,
                                  'birth_year', m.birth_year, 'can_manage', l.can_manage, 'can_pay', l.can_pay)
                                  order by m.name), '[]'::jsonb)
                  from app_private.links l join app_private.members m on m.id = l.member_id
                 where l.kind = 'member' and l.status = 'active' and l.can_view and l.holder = me),
    -- links: what each allows and when; never the other adult's name or email (that is their data)
    'links', (select coalesce(jsonb_agg(jsonb_build_object('id', l.id,
                                  'direction', case when l.holder = me then 'out' else 'in' end,
                                  'status', l.status, 'can_view', l.can_view, 'can_manage', l.can_manage,
                                  'can_pay', l.can_pay, 'created_at', l.created_at, 'accepted_at', l.accepted_at,
                                  'ended_at', l.ended_at) order by l.created_at), '[]'::jsonb)
                from app_private.links l
               where l.kind = 'adult' and (l.holder = me or l.target_user = me)),
    'history', (select coalesce(jsonb_agg(jsonb_build_object('at', h.at, 'event', h.event, 'ok', h.ok,
                                  'country', h.country) order by h.at desc), '[]'::jsonb)
                  from audit.customer_auth h where h.user_id = me));
end;
$$;

-- ---------------------------------------------------------------------
-- 5. Delete my account: locked at once, then an admin decides
-- ---------------------------------------------------------------------
create table if not exists app_private.delete_requests (
  id           bigint generated always as identity primary key,
  user_id      uuid unique references auth.users (id) on delete set null,   -- null once deleted
  status       text not null check (status in ('requested', 'restored', 'deleted')),
  requested_at timestamptz not null default now(),
  decided_at   timestamptz,
  decided_by   uuid,                                                        -- staff id; null = automatic
  reminded_at  timestamptz
);
alter table app_private.delete_requests enable row level security;
revoke all on app_private.delete_requests from public, anon, authenticated, app_read, app_write, app_public, app_admin;
select audit.enable('app_private.delete_requests');

create table if not exists app_private.deleted_customers (
  id          bigint generated always as identity primary key,
  name        text not null,
  email       text not null,
  deleted_at  timestamptz not null default now(),
  purge_after timestamptz not null default now() + interval '2 years'
);
alter table app_private.deleted_customers enable row level security;
revoke all on app_private.deleted_customers from public, anon, authenticated, app_read, app_write, app_public, app_admin;

-- The customer asks (the Worker has already checked their password and 2-step code).
-- The account is locked at once; the Worker then ends every session.
create or replace function api.request_delete()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  me uuid := app_private.me_active();
begin
  update app_private.customer_profiles set status = 'locked', updated_at = now() where user_id = me;
  insert into app_private.delete_requests (user_id, status, requested_at)
  values (me, 'requested', now())
  on conflict (user_id) do update
    set status = 'requested', requested_at = now(), decided_at = null, decided_by = null, reminded_at = null;
  return jsonb_build_object('ok', true, 'restore_until', now() + interval '3 days');
end;
$$;

-- Delete one customer for good. Returns name, email and language for the last email.
create or replace function app_private.delete_customer(p_user uuid, p_staff uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  nm text; em text; lg text;
  mid uuid;
begin
  select c.display_name, u.email, c.lang into nm, em, lg
    from auth.users u left join app_private.customer_profiles c on c.user_id = u.id
   where u.id = p_user;
  if em is null then
    return null;
  end if;
  -- members nobody else looks after go too
  for mid in select l.member_id from app_private.links l
              where l.kind = 'member' and l.holder = p_user and l.status = 'active' loop
    if not exists (select 1 from app_private.links o
                    where o.member_id = mid and o.status = 'active' and o.holder <> p_user) then
      perform app_private.forget_member(mid);
    end if;
  end loop;
  update app_private.delete_requests
     set status = 'deleted', decided_at = now(), decided_by = p_staff
   where user_id = p_user;
  insert into app_private.deleted_customers (name, email) values (coalesce(nm, 'Customer'), em);
  delete from auth.users where id = p_user;      -- profile, links, history, sessions, 2-step go with it
  -- audit lines that held this customer's details (written before and by the delete above)
  delete from audit.log a
   where a.table_schema = 'app_private'
     and ((a.table_name = 'customer_profiles'                -- its key is user_id, so row_id is empty
           and (a.old_row ->> 'user_id' = p_user::text or a.new_row ->> 'user_id' = p_user::text))
       or (a.table_name = 'links' and (a.old_row ->> 'holder' = p_user::text or a.old_row ->> 'target_user' = p_user::text
                                    or a.new_row ->> 'holder' = p_user::text or a.new_row ->> 'target_user' = p_user::text))
       or (a.table_name = 'delete_requests' and (a.old_row ->> 'user_id' = p_user::text or a.new_row ->> 'user_id' = p_user::text)));
  update audit.log set user_id = null where user_id = p_user;     -- app records stay, without the person
  return jsonb_build_object('name', coalesce(nm, 'Customer'), 'email', em, 'lang', coalesce(lg, 'en'));
end;
$$;

-- ---------------------------------------------------------------------
-- 6. Admin kit (app_admin): delete requests and the archive
-- ---------------------------------------------------------------------
create or replace function api.admin_delete_requests(p_actor text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  a app_private.staff := app_private.admin_actor(p_actor);
begin
  return jsonb_build_object(
    'requests', (select coalesce(jsonb_agg(jsonb_build_object(
        'id', r.id, 'name', c.display_name, 'email', u.email, 'requested_at', r.requested_at,
        'can_restore', r.requested_at > now() - interval '3 days',
        'can_delete',  r.requested_at <= now() - interval '3 days',
        'auto_delete_at', r.requested_at + interval '30 days') order by r.requested_at), '[]'::jsonb)
      from app_private.delete_requests r
      join auth.users u on u.id = r.user_id
      left join app_private.customer_profiles c on c.user_id = r.user_id
     where r.status = 'requested'),
    'archive', (select coalesce(jsonb_agg(jsonb_build_object('name', d.name, 'email', d.email,
                  'deleted_at', d.deleted_at, 'purge_after', d.purge_after) order by d.deleted_at desc), '[]'::jsonb)
                  from (select * from app_private.deleted_customers order by deleted_at desc limit 100) d));
end;
$$;

-- Restore: only in the first 3 days. Returns who to tell.
create or replace function api.admin_delete_restore(p_actor text, p_id bigint)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  a app_private.staff := app_private.admin_actor(p_actor);
  r app_private.delete_requests;
  out jsonb;
begin
  perform app_private.set_actor(a.id);
  select * into r from app_private.delete_requests where id = p_id and status = 'requested' for update;
  if r.id is null then
    raise exception 'no such request' using errcode = 'P0002';
  end if;
  if r.requested_at <= now() - interval '3 days' then
    raise exception 'the 3-day restore window has passed' using errcode = '22023';
  end if;
  update app_private.customer_profiles set status = 'active', updated_at = now() where user_id = r.user_id;
  update app_private.delete_requests set status = 'restored', decided_at = now(), decided_by = a.id where id = p_id;
  select jsonb_build_object('name', c.display_name, 'email', u.email, 'lang', c.lang) into out
    from auth.users u join app_private.customer_profiles c on c.user_id = u.id where u.id = r.user_id;
  return out;
end;
$$;

-- Delete now: only after the 3-day restore window. Returns who to tell.
create or replace function api.admin_delete_now(p_actor text, p_id bigint)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  a app_private.staff := app_private.admin_actor(p_actor);
  r app_private.delete_requests;
begin
  perform app_private.set_actor(a.id);
  select * into r from app_private.delete_requests where id = p_id and status = 'requested' for update;
  if r.id is null or r.user_id is null then
    raise exception 'no such request' using errcode = 'P0002';
  end if;
  if r.requested_at > now() - interval '3 days' then
    raise exception 'the 3-day restore window is still open' using errcode = '22023';
  end if;
  return app_private.delete_customer(r.user_id, a.id);
end;
$$;

-- ---------------------------------------------------------------------
-- 7. Daily housekeeping (the API Worker's daily run, as app_public)
--    - invites older than 7 days end
--    - delete requests: reminder count from day 7, automatic delete at day 30
--    - the archive forgets entries older than 2 years
--    Returns counts only, plus who to tell about an automatic delete.
-- ---------------------------------------------------------------------
create or replace function api.daily_maintenance()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  ended int; purged int; overdue int;
  r record;
  told jsonb := '[]'::jsonb;
  d jsonb;
begin
  update app_private.links set status = 'ended', ended_at = now()
   where kind = 'adult' and status = 'pending' and expires_at <= now();
  get diagnostics ended = row_count;
  for r in select id, user_id from app_private.delete_requests
            where status = 'requested' and user_id is not null and requested_at <= now() - interval '30 days' loop
    d := app_private.delete_customer(r.user_id, null);
    if d is not null then told := told || jsonb_build_array(d); end if;
  end loop;
  delete from app_private.deleted_customers where purge_after <= now();
  get diagnostics purged = row_count;
  select count(*) into overdue from app_private.delete_requests
   where status = 'requested' and requested_at <= now() - interval '7 days';
  update app_private.delete_requests set reminded_at = now()
   where status = 'requested' and requested_at <= now() - interval '7 days';
  return jsonb_build_object('invites_ended', ended, 'overdue', overdue,
                            'auto_deleted', jsonb_array_length(told), 'archive_purged', purged, 'tell', told);
end;
$$;

-- ---------------------------------------------------------------------
-- 8. Who may call what
-- ---------------------------------------------------------------------
revoke execute on function
  app_private.active_customer(uuid), app_private.me_active(), app_private.member_right(uuid, uuid, text),
  app_private.adult_right(uuid, uuid, text), app_private.check_member_input(text, text, integer),
  app_private.forget_member(uuid), app_private.delete_customer(uuid, uuid),
  api.my_members(), api.member_add(text, text, integer), api.member_update(uuid, text, text, integer),
  api.member_remove(uuid), api.my_links(), api.link_respond(uuid, boolean), api.link_end(uuid),
  api.link_invite(uuid, text, boolean, boolean, boolean), api.signup_attempt(text), api.my_export(),
  api.request_delete(), api.admin_delete_requests(text), api.admin_delete_restore(text, bigint),
  api.admin_delete_now(text, bigint), api.daily_maintenance()
  from public, anon, authenticated, app_read, app_write, app_public, app_admin;

-- signed-in customers, with their own token
grant execute on function api.my_members(), api.member_add(text, text, integer),
  api.member_update(uuid, text, text, integer), api.member_remove(uuid), api.my_links(),
  api.link_respond(uuid, boolean), api.link_end(uuid), api.my_export(), api.request_delete()
  to authenticated;
-- the API Worker's service account
grant execute on function api.link_invite(uuid, text, boolean, boolean, boolean), api.signup_attempt(text),
  api.daily_maintenance() to app_public;
-- the admin kit
grant execute on function api.admin_delete_requests(text), api.admin_delete_restore(text, bigint),
  api.admin_delete_now(text, bigint) to app_admin;
