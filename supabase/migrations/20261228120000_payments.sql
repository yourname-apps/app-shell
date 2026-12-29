-- Phase 8 · Payments (optional module, OFF by default)
--
-- Customers pay on Stripe's hosted pages. The shell keeps no card data: only Stripe ids, amounts and
-- what each payment unlocks. Access ("entitlements") changes ONLY when a verified Stripe event arrives
-- (the API Worker checks the signature, then calls api.pay_event). Checklist rows:
--   P2 repeated events are recorded once (webhook_events), P3 prices come from billing_prices only,
--   P4 entitlements are written only by pay_event, P6 the AI tools can read payments but never write them.
--
-- The module switch: app_private.modules. While 'payments' is off, every payment function below stops
-- with errcode 55000 ("payments are off"), so the tables stay empty and unreachable.
-- Turn it on for a project, once, in the SQL editor:  select app_private.module_set('payments', true);

-- ---------------------------------------------------------------------
-- 1. The module switch
-- ---------------------------------------------------------------------
create table if not exists app_private.modules (
  name       text primary key check (name ~ '^[a-z][a-z0-9_]{0,30}$'),
  enabled    boolean not null default false,
  changed_at timestamptz not null default now()
);
alter table app_private.modules enable row level security;
revoke all on app_private.modules from public, anon, authenticated, app_read, app_write, app_public, app_admin;
insert into app_private.modules (name, enabled) values ('payments', false) on conflict (name) do nothing;

create or replace function app_private.module_set(p_name text, p_enabled boolean)
returns void
language sql
set search_path = ''
as $$
  update app_private.modules set enabled = p_enabled, changed_at = now() where name = p_name;
$$;
revoke execute on function app_private.module_set(text, boolean) from public;   -- SQL editor (owner) only

create or replace function app_private.payments_on()
returns void
language plpgsql
stable
set search_path = ''
as $$
begin
  if not coalesce((select m.enabled from app_private.modules m where m.name = 'payments'), false) then
    raise exception 'payments are off' using errcode = '55000';
  end if;
end;
$$;

-- ---------------------------------------------------------------------
-- 2. Tables. RLS on, no grants: only the functions below read or write them.
-- ---------------------------------------------------------------------
-- What can be bought. The app's own key, Stripe's price id, and what a payment unlocks ("grants").
create table if not exists app_private.billing_prices (
  key             text primary key check (key ~ '^[a-z][a-z0-9_]{0,39}$'),
  product_name    text not null check (char_length(btrim(product_name)) between 1 and 80),
  stripe_price_id text not null unique check (stripe_price_id ~ '^price_[A-Za-z0-9_]{8,64}$'),
  mode            text not null check (mode in ('payment', 'subscription')),
  amount_cents    integer not null check (amount_cents between 50 and 100000000),
  currency        text not null check (currency ~ '^[a-z]{3}$'),
  billing_interval text check (billing_interval in ('month', 'year')),
  grants          text not null check (grants ~ '^[a-z][a-z0-9_]{0,39}$'),
  active          boolean not null default true,
  updated_at      timestamptz not null default now(),
  check ((mode = 'payment') = (billing_interval is null))
);
alter table app_private.billing_prices enable row level security;
revoke all on app_private.billing_prices from public, anon, authenticated, app_read, app_write, app_public, app_admin;
select audit.enable('app_private.billing_prices');   -- price changes are traceable (no personal data here)

-- One Stripe customer per paying account (Stripe's id only: no card, no address).
create table if not exists app_private.billing_customers (
  user_id            uuid primary key references auth.users (id) on delete cascade,
  stripe_customer_id text not null unique check (stripe_customer_id ~ '^cus_[A-Za-z0-9_]{6,64}$'),
  created_at         timestamptz not null default now()
);
alter table app_private.billing_customers enable row level security;
revoke all on app_private.billing_customers from public, anon, authenticated, app_read, app_write, app_public, app_admin;

-- Each "start checkout": who pays, for whom, which price. The Stripe session points back here.
create table if not exists app_private.checkout_requests (
  id                uuid primary key default gen_random_uuid(),
  payer             uuid not null references auth.users (id) on delete cascade,
  for_user          uuid references auth.users (id) on delete cascade,              -- the payer or a linked adult
  for_member        uuid references app_private.members (id) on delete cascade,     -- or a managed member
  price_key         text not null references app_private.billing_prices (key),
  status            text not null default 'open' check (status in ('open', 'completed', 'expired')),
  stripe_session_id text unique check (stripe_session_id ~ '^cs_[A-Za-z0-9_]{8,200}$'),
  payment_intent    text check (payment_intent ~ '^pi_[A-Za-z0-9_]{8,64}$'),
  created_at        timestamptz not null default now(),
  completed_at      timestamptz,
  check ((for_user is null) <> (for_member is null))
);
alter table app_private.checkout_requests enable row level security;
revoke all on app_private.checkout_requests from public, anon, authenticated, app_read, app_write, app_public, app_admin;
create index if not exists checkout_requests_payer on app_private.checkout_requests (payer, created_at);
create index if not exists checkout_requests_pi on app_private.checkout_requests (payment_intent) where payment_intent is not null;

-- Subscriptions, as Stripe last told us.
create table if not exists app_private.billing_subscriptions (
  stripe_subscription_id text primary key check (stripe_subscription_id ~ '^sub_[A-Za-z0-9_]{6,64}$'),
  request_id           uuid not null references app_private.checkout_requests (id) on delete cascade,
  status               text not null,
  current_period_end   timestamptz,
  cancel_at_period_end boolean not null default false,
  updated_at           timestamptz not null default now()
);
alter table app_private.billing_subscriptions enable row level security;
revoke all on app_private.billing_subscriptions from public, anon, authenticated, app_read, app_write, app_public, app_admin;

-- What a person may use. Written only by api.pay_event (P4).
create table if not exists app_private.entitlements (
  id           bigint generated always as identity primary key,
  user_id      uuid references auth.users (id) on delete cascade,
  member_id    uuid references app_private.members (id) on delete cascade,
  grants       text not null,
  source       text not null check (source in ('purchase', 'subscription')),
  source_id    text not null unique,            -- the Checkout session (purchase) or subscription id
  request_id   uuid references app_private.checkout_requests (id) on delete cascade,
  active_until timestamptz,                     -- null = no end (one-time purchase)
  revoked_at   timestamptz,
  updated_at   timestamptz not null default now(),
  check ((user_id is null) <> (member_id is null))
);
alter table app_private.entitlements enable row level security;
revoke all on app_private.entitlements from public, anon, authenticated, app_read, app_write, app_public, app_admin;
create index if not exists entitlements_user on app_private.entitlements (user_id) where user_id is not null;
create index if not exists entitlements_member on app_private.entitlements (member_id) where member_id is not null;

-- Every Stripe event, once (P2). Type and outcome only: the event body is not kept.
create table if not exists app_private.webhook_events (
  event_id    text primary key check (event_id ~ '^evt_[A-Za-z0-9_]{6,64}$'),
  type        text not null,
  livemode    boolean not null,
  created_at  timestamptz,
  received_at timestamptz not null default now(),
  result      text not null
);
alter table app_private.webhook_events enable row level security;
revoke all on app_private.webhook_events from public, anon, authenticated, app_read, app_write, app_public, app_admin;

-- The money ledger: add-only. Amounts in cents (refunds and disputes negative). No names or emails.
create table if not exists app_private.billing_ledger (
  id           bigint generated always as identity primary key,
  at           timestamptz not null default now(),
  event_id     text not null references app_private.webhook_events (event_id),
  kind         text not null check (kind in ('payment', 'invoice', 'refund', 'dispute')),
  amount_cents bigint not null,
  currency     text not null check (currency ~ '^[a-z]{3}$'),
  request_id   uuid,                              -- no foreign key: the line stays after a customer is deleted
  price_key    text,
  stripe_ref   text not null,                     -- the Stripe object (cs_, in_, ch_, du_ …)
  note         text
);
alter table app_private.billing_ledger enable row level security;
revoke all on app_private.billing_ledger from public, anon, authenticated, app_read, app_write, app_public, app_admin;

-- Add-only, and only from api.pay_event: anything else (including an AI "add") is refused.
create or replace function app_private.billing_ledger_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if tg_op <> 'INSERT' then
    raise exception 'the payment ledger is add-only' using errcode = '42501';
  end if;
  if coalesce(current_setting('app.billing_writer', true), '') <> 'on' then
    raise exception 'only verified Stripe events write the payment ledger' using errcode = '42501';
  end if;
  return new;
end;
$$;
drop trigger if exists billing_ledger_guard on app_private.billing_ledger;
create trigger billing_ledger_guard before insert or update or delete on app_private.billing_ledger
  for each row execute function app_private.billing_ledger_guard();
drop trigger if exists billing_ledger_no_truncate on app_private.billing_ledger;
create trigger billing_ledger_no_truncate before truncate on app_private.billing_ledger
  for each statement execute function app_private.billing_ledger_guard();

-- Entitlements, same rule: only pay_event changes them (P4).
create or replace function app_private.entitlements_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if coalesce(current_setting('app.billing_writer', true), '') <> 'on' then
    raise exception 'only verified Stripe events change access' using errcode = '42501';
  end if;
  return coalesce(new, old);
end;
$$;
drop trigger if exists entitlements_guard on app_private.entitlements;
create trigger entitlements_guard before insert or update on app_private.entitlements
  for each row execute function app_private.entitlements_guard();
-- (deletes are allowed: they only happen when the person or member is deleted)

-- ---------------------------------------------------------------------
-- 3. Helpers
-- ---------------------------------------------------------------------
create or replace function app_private.entitlement_active(e app_private.entitlements)
returns boolean
language sql
stable
set search_path = ''
as $$
  select e.revoked_at is null and (e.active_until is null or e.active_until > now());
$$;

-- Unix seconds (as JSON) to a timestamp.
create or replace function app_private.from_unix(p jsonb)
returns timestamptz
language sql
immutable
set search_path = ''
as $$
  select case when jsonb_typeof(p) = 'number' then to_timestamp((p #>> '{}')::double precision) end;
$$;

-- A Stripe id of the expected kind, or null.
create or replace function app_private.stripe_id(p jsonb, p_prefix text)
returns text
language sql
immutable
set search_path = ''
as $$
  select case when jsonb_typeof(p) = 'string' and (p #>> '{}') ~ ('^' || p_prefix || '_[A-Za-z0-9_]{6,200}$')
              then p #>> '{}' end;
$$;

-- ---------------------------------------------------------------------
-- 4. Customers (signed in, their own token)
-- ---------------------------------------------------------------------
-- What can be bought.
create or replace function api.pay_prices()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  perform app_private.payments_on();
  perform app_private.me_active();
  return (select coalesce(jsonb_agg(jsonb_build_object(
            'key', p.key, 'name', p.product_name, 'mode', p.mode, 'amount_cents', p.amount_cents,
            'currency', p.currency, 'interval', p.billing_interval) order by p.mode, p.amount_cents), '[]'::jsonb)
            from app_private.billing_prices p where p.active);
end;
$$;

-- Start a checkout for me, a member I manage, or an adult I may pay for.
-- Returns what the Worker needs to create the Stripe session; the price comes from here only (P3).
create or replace function api.pay_checkout_start(p_price_key text, p_member uuid default null, p_adult uuid default null)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  me  uuid;
  pr  app_private.billing_prices;
  fu  uuid;
  rid uuid;
begin
  perform app_private.payments_on();
  me := app_private.me_active();
  if p_member is not null and p_adult is not null then
    raise exception 'pay for one person at a time' using errcode = '22023';
  end if;
  select * into pr from app_private.billing_prices where key = p_price_key and active;
  if not found then
    raise exception 'unknown price' using errcode = 'P0002';
  end if;
  if p_member is not null and not app_private.member_right(me, p_member, 'pay') then
    raise exception 'not allowed to pay for this member' using errcode = '42501';
  end if;
  if p_adult is not null and p_adult <> me and not app_private.adult_right(me, p_adult, 'pay') then
    raise exception 'not allowed to pay for this person' using errcode = '42501';
  end if;
  fu := case when p_member is null then coalesce(p_adult, me) end;
  -- at most 10 checkout starts per hour per payer
  if (select count(*) from app_private.checkout_requests r
       where r.payer = me and r.created_at > now() - interval '1 hour') >= 10 then
    raise exception 'too many checkouts' using errcode = '54000';
  end if;
  -- no second subscription to the same thing while one is active
  if pr.mode = 'subscription' and exists (
       select 1 from app_private.entitlements e
        where e.grants = pr.grants and e.source = 'subscription' and app_private.entitlement_active(e)
          and ((fu is not null and e.user_id = fu) or (p_member is not null and e.member_id = p_member))) then
    raise exception 'already subscribed' using errcode = '23505';
  end if;
  insert into app_private.checkout_requests (payer, for_user, for_member, price_key)
  values (me, fu, p_member, pr.key)
  returning id into rid;
  return jsonb_build_object(
    'request_id', rid,
    'stripe_price_id', pr.stripe_price_id,
    'mode', pr.mode,
    'customer', (select c.stripe_customer_id from app_private.billing_customers c where c.user_id = me),
    'email', (select u.email from auth.users u where u.id = me));
end;
$$;

-- The Worker stores the Stripe session id it created for my request.
create or replace function api.pay_checkout_attach(p_request uuid, p_session text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  me uuid;
begin
  perform app_private.payments_on();
  me := app_private.me_active();
  if p_session is null or p_session !~ '^cs_[A-Za-z0-9_]{8,200}$' then
    raise exception 'bad session id' using errcode = '22023';
  end if;
  update app_private.checkout_requests
     set stripe_session_id = p_session
   where id = p_request and payer = me and status = 'open' and stripe_session_id is null;
  if not found then
    raise exception 'no such open checkout' using errcode = 'P0002';
  end if;
end;
$$;

-- My Stripe customer id, for the customer portal. Only my own.
create or replace function api.pay_portal_customer()
returns text
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  me  uuid;
  cus text;
begin
  perform app_private.payments_on();
  me := app_private.me_active();
  select c.stripe_customer_id into cus from app_private.billing_customers c where c.user_id = me;
  if cus is null then
    raise exception 'no billing account yet' using errcode = 'P0002';
  end if;
  return cus;
end;
$$;

-- What I (and the members I see) can use, what I bought, and my subscriptions.
create or replace function app_private.pay_summary(me uuid)
returns jsonb
language sql
stable
set search_path = ''
as $$
  select jsonb_build_object(
    'access', (select coalesce(jsonb_agg(jsonb_build_object(
                  'for', coalesce(e.member_id::text, 'me'), 'name', m.name, 'grants', e.grants,
                  'source', e.source, 'until', e.active_until) order by e.id), '[]'::jsonb)
                 from app_private.entitlements e
                 left join app_private.members m on m.id = e.member_id
                where app_private.entitlement_active(e)
                  and (e.user_id = me or (e.member_id is not null and app_private.member_right(me, e.member_id, 'view')))),
    'purchases', (select coalesce(jsonb_agg(jsonb_build_object(
                  'id', r.id, 'at', r.completed_at, 'product', p.product_name, 'mode', p.mode,
                  'amount_cents', p.amount_cents, 'currency', p.currency,
                  'for', case when r.for_member is not null then r.for_member::text
                              when r.for_user = me then 'me' else 'other' end) order by r.completed_at desc), '[]'::jsonb)
                 from app_private.checkout_requests r
                 join app_private.billing_prices p on p.key = r.price_key
                where r.payer = me and r.status = 'completed'),
    'subscriptions', (select coalesce(jsonb_agg(jsonb_build_object(
                  'product', p.product_name, 'status', s.status, 'until', s.current_period_end,
                  'cancel_at_period_end', s.cancel_at_period_end,
                  'for', case when r.for_member is not null then r.for_member::text
                              when r.for_user = me then 'me' else 'other' end) order by s.updated_at desc), '[]'::jsonb)
                 from app_private.billing_subscriptions s
                 join app_private.checkout_requests r on r.id = s.request_id
                 join app_private.billing_prices p on p.key = r.price_key
                where r.payer = me),
    'has_billing', exists (select 1 from app_private.billing_customers c where c.user_id = me));
$$;

create or replace function api.pay_mine()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  me uuid;
begin
  perform app_private.payments_on();
  me := app_private.me_active();
  return app_private.pay_summary(me);
end;
$$;

-- Apps ask this before showing paid content: does this person (or managed member) have <grants> now?
create or replace function api.pay_has(p_grants text, p_member uuid default null)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  me uuid;
begin
  perform app_private.payments_on();
  me := app_private.me_active();
  if p_member is not null and not app_private.member_right(me, p_member, 'view') then
    return false;
  end if;
  return exists (select 1 from app_private.entitlements e
                  where e.grants = p_grants and app_private.entitlement_active(e)
                    and (case when p_member is null then e.user_id = me else e.member_id = p_member end));
end;
$$;

-- ---------------------------------------------------------------------
-- 5. Stripe events (the API Worker's service account, after checking the signature)
-- ---------------------------------------------------------------------
-- Grant or extend access for the person a request was for.
create or replace function app_private.pay_grant(r app_private.checkout_requests, p_source text, p_source_id text,
                                                 p_until timestamptz, p_revoke boolean)
returns void
language plpgsql
set search_path = ''
as $$
declare
  g text := (select p.grants from app_private.billing_prices p where p.key = r.price_key);
begin
  insert into app_private.entitlements (user_id, member_id, grants, source, source_id, request_id, active_until, revoked_at)
  values (r.for_user, r.for_member, g, p_source, p_source_id, r.id, p_until, case when p_revoke then now() end)
  on conflict (source_id) do update
    set active_until = excluded.active_until,
        revoked_at   = case when p_revoke then coalesce(app_private.entitlements.revoked_at, now()) else null end,
        updated_at   = now();
end;
$$;

create or replace function api.pay_event(p_event jsonb)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  ev_id  text := app_private.stripe_id(p_event -> 'id', 'evt');
  ev     text := p_event ->> 'type';
  o      jsonb := p_event #> '{data,object}';
  res    text := 'ignored';
  r      app_private.checkout_requests;
  pr     app_private.billing_prices;
  sub    text;
  st     text;
  pend   timestamptz;
  pi     text;
begin
  perform app_private.payments_on();
  if ev_id is null or ev is null or jsonb_typeof(o) <> 'object' then
    raise exception 'not a Stripe event' using errcode = '22023';
  end if;
  -- P2: each event once. A repeat changes nothing.
  insert into app_private.webhook_events (event_id, type, livemode, created_at, result)
  values (ev_id, left(ev, 80), coalesce((p_event ->> 'livemode')::boolean, false),
          app_private.from_unix(p_event -> 'created'), 'received')
  on conflict (event_id) do nothing;
  if not found then
    return 'duplicate';
  end if;
  perform set_config('app.billing_writer', 'on', true);   -- the ledger and access accept writes in this call only

  if ev in ('checkout.session.completed', 'checkout.session.async_payment_succeeded') then
    select * into r from app_private.checkout_requests
     where id::text = coalesce(o ->> 'client_reference_id', '')
       and (stripe_session_id is null or stripe_session_id = o ->> 'id');
    if not found then
      res := 'unknown_request';
    else
      select * into pr from app_private.billing_prices where key = r.price_key;
      -- remember the Stripe customer of the payer (first one wins)
      if app_private.stripe_id(o -> 'customer', 'cus') is not null then
        insert into app_private.billing_customers (user_id, stripe_customer_id)
        values (r.payer, o ->> 'customer') on conflict do nothing;
      end if;
      if r.status = 'completed' then
        res := 'already_completed';
      elsif o ->> 'mode' = 'payment' then
        if o ->> 'payment_status' <> 'paid' then
          res := 'waiting_for_payment';             -- a delayed method: async_payment_succeeded follows
        else
          pi := app_private.stripe_id(o -> 'payment_intent', 'pi');
          update app_private.checkout_requests
             set status = 'completed', completed_at = now(), stripe_session_id = o ->> 'id', payment_intent = pi
           where id = r.id;
          insert into app_private.billing_ledger (event_id, kind, amount_cents, currency, request_id, price_key, stripe_ref)
          values (ev_id, 'payment', coalesce((o ->> 'amount_total')::bigint, 0), lower(coalesce(o ->> 'currency', pr.currency)),
                  r.id, r.price_key, o ->> 'id');
          -- P3, second line of defence: grant only if Stripe charged exactly our price
          if coalesce((o ->> 'amount_total')::bigint, -1) = pr.amount_cents and lower(o ->> 'currency') = pr.currency then
            perform app_private.pay_grant(r, 'purchase', o ->> 'id', null, false);
            res := 'granted';
          else
            res := 'amount_mismatch';
          end if;
        end if;
      elsif o ->> 'mode' = 'subscription' then
        update app_private.checkout_requests
           set status = 'completed', completed_at = now(), stripe_session_id = o ->> 'id'
         where id = r.id;
        res := 'subscription_started';               -- access follows the customer.subscription.* events
      end if;
    end if;

  elsif ev in ('customer.subscription.created', 'customer.subscription.updated', 'customer.subscription.deleted') then
    sub := app_private.stripe_id(o -> 'id', 'sub');
    select * into r from app_private.checkout_requests where id::text = coalesce(o #>> '{metadata,request_id}', '');
    if sub is null or not found then
      res := 'unknown_request';
    else
      st := case when ev = 'customer.subscription.deleted' then 'canceled' else coalesce(o ->> 'status', 'unknown') end;
      -- newer Stripe API versions keep the period end on the subscription item
      pend := coalesce(app_private.from_unix(o -> 'current_period_end'),
                       app_private.from_unix(o #> '{items,data,0,current_period_end}'));
      insert into app_private.billing_subscriptions (stripe_subscription_id, request_id, status, current_period_end, cancel_at_period_end)
      values (sub, r.id, left(st, 40), pend, coalesce((o ->> 'cancel_at_period_end')::boolean, false))
      on conflict (stripe_subscription_id) do update
        set status = excluded.status, current_period_end = excluded.current_period_end,
            cancel_at_period_end = excluded.cancel_at_period_end, updated_at = now();
      if st in ('active', 'trialing', 'past_due') and pend is not null then
        perform app_private.pay_grant(r, 'subscription', sub, pend, false);
        res := 'access_until_period_end';
      elsif st in ('canceled', 'unpaid', 'incomplete_expired') then
        if exists (select 1 from app_private.entitlements e where e.source_id = sub) then
          perform app_private.pay_grant(r, 'subscription', sub, now(), true);
        end if;
        res := 'access_ended';
      else
        res := 'no_access_yet';                      -- incomplete: wait for payment
      end if;
    end if;

  elsif ev = 'invoice.paid' then
    sub := coalesce(app_private.stripe_id(o -> 'subscription', 'sub'),
                    app_private.stripe_id(o #> '{parent,subscription_details,subscription}', 'sub'));
    select r2.* into r from app_private.billing_subscriptions s join app_private.checkout_requests r2 on r2.id = s.request_id
     where s.stripe_subscription_id = sub;
    insert into app_private.billing_ledger (event_id, kind, amount_cents, currency, request_id, price_key, stripe_ref)
    values (ev_id, 'invoice', coalesce((o ->> 'amount_paid')::bigint, 0), lower(coalesce(o ->> 'currency', 'usd')),
            r.id, r.price_key, coalesce(app_private.stripe_id(o -> 'id', 'in'), 'in_unknown'));
    res := 'recorded';

  elsif ev = 'charge.refunded' then
    pi := app_private.stripe_id(o -> 'payment_intent', 'pi');
    select * into r from app_private.checkout_requests where payment_intent = pi;
    insert into app_private.billing_ledger (event_id, kind, amount_cents, currency, request_id, price_key, stripe_ref, note)
    values (ev_id, 'refund', -coalesce((o ->> 'amount_refunded')::bigint, 0), lower(coalesce(o ->> 'currency', 'usd')),
            r.id, r.price_key, coalesce(app_private.stripe_id(o -> 'id', 'ch'), 'ch_unknown'),
            case when (o ->> 'refunded')::boolean then 'full' else 'partial' end);
    -- a fully refunded one-time purchase ends its access
    if r.id is not null and (o ->> 'refunded')::boolean and r.stripe_session_id is not null
       and exists (select 1 from app_private.entitlements e where e.source_id = r.stripe_session_id) then
      perform app_private.pay_grant(r, 'purchase', r.stripe_session_id, null, true);
      res := 'recorded_access_ended';
    else
      res := 'recorded';
    end if;

  elsif ev = 'charge.dispute.created' then
    pi := app_private.stripe_id(o -> 'payment_intent', 'pi');
    select * into r from app_private.checkout_requests where payment_intent = pi;
    insert into app_private.billing_ledger (event_id, kind, amount_cents, currency, request_id, price_key, stripe_ref)
    values (ev_id, 'dispute', -coalesce((o ->> 'amount')::bigint, 0), lower(coalesce(o ->> 'currency', 'usd')),
            r.id, r.price_key, coalesce(app_private.stripe_id(o -> 'id', 'du'), app_private.stripe_id(o -> 'id', 'dp'), 'du_unknown'));
    res := 'recorded';                               -- the owner decides; Stripe emails them

  elsif ev = 'checkout.session.expired' then
    update app_private.checkout_requests set status = 'expired'
     where id::text = coalesce(o ->> 'client_reference_id', '') and status = 'open';
    res := 'expired';
  end if;

  update app_private.webhook_events set result = res where event_id = ev_id;
  return res;
end;
$$;

-- Daily: checkouts nobody finished (Stripe sessions end after 24 hours).
create or replace function api.pay_daily()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  n integer := 0;
begin
  if not coalesce((select m.enabled from app_private.modules m where m.name = 'payments'), false) then
    return jsonb_build_object('payments', 'off');
  end if;
  update app_private.checkout_requests set status = 'expired'
   where status = 'open' and created_at < now() - interval '25 hours';
  get diagnostics n = row_count;
  return jsonb_build_object('expired_checkouts', n);
end;
$$;

-- ---------------------------------------------------------------------
-- 6. Admin kit (owners and admins): read payments, keep the price list
-- ---------------------------------------------------------------------
create or replace function api.admin_payments(p_actor text)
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
    'enabled', coalesce((select m.enabled from app_private.modules m where m.name = 'payments'), false),
    'prices', (select coalesce(jsonb_agg(to_jsonb(p) - 'updated_at' order by p.key), '[]'::jsonb)
                 from app_private.billing_prices p),
    'totals_30d', (select coalesce(jsonb_agg(jsonb_build_object('currency', t.currency, 'kind', t.kind,
                      'amount_cents', t.total, 'count', t.n) order by t.currency, t.kind), '[]'::jsonb)
                     from (select currency, kind, sum(amount_cents) total, count(*) n from app_private.billing_ledger
                            where at > now() - interval '30 days' group by currency, kind) t),
    'active_subscriptions', (select count(*) from app_private.billing_subscriptions s
                              where s.status in ('active', 'trialing', 'past_due')),
    'recent', (select coalesce(jsonb_agg(jsonb_build_object(
                  'at', l.at, 'kind', l.kind, 'amount_cents', l.amount_cents, 'currency', l.currency,
                  'product', p.product_name, 'customer', c.display_name, 'note', l.note) order by l.id desc), '[]'::jsonb)
                 from (select * from app_private.billing_ledger order by id desc limit 50) l
                 left join app_private.billing_prices p on p.key = l.price_key
                 left join app_private.checkout_requests r on r.id = l.request_id
                 left join app_private.customer_profiles c on c.user_id = r.payer),
    'events', (select coalesce(jsonb_agg(jsonb_build_object('at', w.received_at, 'type', w.type,
                  'result', w.result, 'livemode', w.livemode) order by w.received_at desc), '[]'::jsonb)
                 from (select * from app_private.webhook_events order by received_at desc limit 20) w));
end;
$$;

create or replace function api.admin_price_save(p_actor text, p_key text, p_name text, p_stripe_price text,
  p_mode text, p_amount_cents integer, p_currency text, p_interval text, p_grants text, p_active boolean)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  a app_private.staff := app_private.admin_actor(p_actor);
begin
  perform app_private.set_actor(a.id);
  insert into app_private.billing_prices (key, product_name, stripe_price_id, mode, amount_cents, currency,
                                          billing_interval, grants, active, updated_at)
  values (p_key, btrim(p_name), p_stripe_price, p_mode, p_amount_cents, lower(p_currency), p_interval, p_grants,
          coalesce(p_active, true), now())
  on conflict (key) do update
    set product_name = excluded.product_name, stripe_price_id = excluded.stripe_price_id, mode = excluded.mode,
        amount_cents = excluded.amount_cents, currency = excluded.currency,
        billing_interval = excluded.billing_interval, grants = excluded.grants, active = excluded.active,
        updated_at = now();
exception
  when check_violation or not_null_violation or unique_violation then
    raise exception 'price not valid: %', sqlerrm using errcode = '22023';
end;
$$;

-- ---------------------------------------------------------------------
-- 7. AI tools: payments can be read (if a role allows), never written (P6)
-- ---------------------------------------------------------------------
create or replace view app_private.ai_payments
with (security_barrier = true) as
select l.id, l.at, l.kind, l.amount_cents, l.currency, p.product_name as product, l.note
  from app_private.billing_ledger l
  left join app_private.billing_prices p on p.key = l.price_key;
revoke all on app_private.ai_payments from public, anon, authenticated, app_read, app_write, app_public, app_admin;

insert into app_private.ai_tables (name, table_name, read_view, writable_columns, allow_delete, description)
values ('payments', 'app_private.billing_ledger', 'app_private.ai_payments', '{}', false,
        'Payments ledger (read only): date, kind (payment, invoice, refund, dispute), amount in cents, currency, product. No customer names.')
on conflict (name) do nothing;

-- ---------------------------------------------------------------------
-- 8. Download my data (S10) now includes my payments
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
    'links', (select coalesce(jsonb_agg(jsonb_build_object('id', l.id,
                                  'direction', case when l.holder = me then 'out' else 'in' end,
                                  'status', l.status, 'can_view', l.can_view, 'can_manage', l.can_manage,
                                  'can_pay', l.can_pay, 'created_at', l.created_at, 'accepted_at', l.accepted_at,
                                  'ended_at', l.ended_at) order by l.created_at), '[]'::jsonb)
                from app_private.links l
               where l.kind = 'adult' and (l.holder = me or l.target_user = me)),
    'history', (select coalesce(jsonb_agg(jsonb_build_object('at', h.at, 'event', h.event, 'ok', h.ok,
                                  'country', h.country) order by h.at desc), '[]'::jsonb)
                  from audit.customer_auth h where h.user_id = me),
    'payments', app_private.pay_summary(me));
end;
$$;

-- ---------------------------------------------------------------------
-- 9. Who may call what
-- ---------------------------------------------------------------------
revoke execute on function
  app_private.payments_on(), app_private.billing_ledger_guard(), app_private.entitlements_guard(),
  app_private.entitlement_active(app_private.entitlements), app_private.from_unix(jsonb),
  app_private.stripe_id(jsonb, text), app_private.pay_summary(uuid),
  app_private.pay_grant(app_private.checkout_requests, text, text, timestamptz, boolean),
  api.pay_prices(), api.pay_checkout_start(text, uuid, uuid), api.pay_checkout_attach(uuid, text),
  api.pay_portal_customer(), api.pay_mine(), api.pay_has(text, uuid), api.pay_event(jsonb), api.pay_daily(),
  api.admin_payments(text),
  api.admin_price_save(text, text, text, text, text, integer, text, text, text, boolean)
  from public, anon, authenticated, app_read, app_write, app_public, app_admin;

-- signed-in customers, with their own token
grant execute on function api.pay_prices(), api.pay_checkout_start(text, uuid, uuid),
  api.pay_checkout_attach(uuid, text), api.pay_portal_customer(), api.pay_mine(), api.pay_has(text, uuid)
  to authenticated;
-- the API Worker's service account: verified Stripe events and the daily run
grant execute on function api.pay_event(jsonb), api.pay_daily() to app_public;
-- the admin kit
grant execute on function api.admin_payments(text),
  api.admin_price_save(text, text, text, text, text, integer, text, text, text, boolean) to app_admin;
