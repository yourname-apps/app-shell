-- =====================================================================
-- INVITE CHECK (Phase 7 step 7, user decision Dec 24)
-- An invite to an address with no account now answers "no account", so a
-- typo is caught at once. This tells a signed-in customer whether an address
-- is a customer, so it is capped: at most 10 "no account" answers per
-- customer per day. After the 10th, every invite from that customer is
-- refused until the next day (UTC), found or not, so the refusal itself
-- reveals nothing more. Accepted risk on S9, recorded in the re-grade.
-- =====================================================================

alter table app_private.customer_profiles
  add column if not exists invite_miss_day date,                         -- the UTC day the misses below were counted
  add column if not exists invite_misses   integer not null default 0;   -- "no account" answers that day

create or replace function api.link_invite(p_user uuid, p_email text, p_view boolean, p_manage boolean, p_pay boolean)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  target  uuid;
  t_lang  text;
  t_name  text;
  inviter text;
  today   date := (now() at time zone 'utc')::date;
  misses  int;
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
  -- the daily cap comes first: once reached, nothing is looked up
  select case when c.invite_miss_day = today then c.invite_misses else 0 end into misses
    from app_private.customer_profiles c where c.user_id = p_user;
  if misses >= 10 then
    raise exception 'too many invites to unknown addresses today' using errcode = '54000';
  end if;
  if (select count(*) from app_private.links l
       where l.holder = p_user and l.kind = 'adult' and l.status = 'pending' and l.expires_at > now()) >= 10 then
    raise exception 'too many open invites' using errcode = '54000';
  end if;
  select u.id, c.lang, c.display_name into target, t_lang, t_name
    from auth.users u join app_private.customer_profiles c on c.user_id = u.id
   where lower(u.email) = lower(btrim(p_email)) and c.status = 'active' and u.id <> p_user
   limit 1;
  if target is null then                                     -- no account: count it, create nothing
    update app_private.customer_profiles
       set invite_misses = misses + 1, invite_miss_day = today
     where user_id = p_user;
    return jsonb_build_object('ok', false, 'found', false, 'notify', null);
  end if;
  if exists (select 1 from app_private.links l
              where l.kind = 'adult' and l.holder = p_user and l.target_user = target and l.status in ('pending', 'active')) then
    return jsonb_build_object('ok', true, 'found', true, 'notify', null);     -- already invited or linked
  end if;
  insert into app_private.links (kind, holder, target_user, can_view, can_manage, can_pay, status, expires_at)
  values ('adult', p_user, target, coalesce(p_view, false), coalesce(p_manage, false), coalesce(p_pay, false),
          'pending', now() + interval '7 days');
  select c.display_name into inviter from app_private.customer_profiles c where c.user_id = p_user;
  return jsonb_build_object('ok', true, 'found', true, 'notify',
           jsonb_build_object('email', lower(btrim(p_email)), 'lang', t_lang, 'name', t_name, 'inviter', inviter));
end;
$$;
-- create or replace keeps the grants (app_public only); restated here so this file reads on its own
revoke execute on function api.link_invite(uuid, text, boolean, boolean, boolean) from public, anon, authenticated, app_read, app_write, app_admin;
grant execute on function api.link_invite(uuid, text, boolean, boolean, boolean) to app_public;
