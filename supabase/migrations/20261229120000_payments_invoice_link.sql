-- Phase 8 step 7: a paid invoice is tied to its plan even when it arrives before the subscription event.
-- Found in the step 7 test: Stripe delivered invoice.paid first, so the ledger line had no product or customer.
-- Only api.pay_event changes; grants and everything else stay as they were.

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
    -- Stripe sends events in parallel: the invoice can arrive before customer.subscription.created.
    -- Then the subscription's metadata (copied onto the invoice) names our request.
    if r.id is null then
      select r2.* into r from app_private.checkout_requests r2
       where r2.id::text = coalesce(o #>> '{parent,subscription_details,metadata,request_id}',
                                    o #>> '{subscription_details,metadata,request_id}', '');
    end if;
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
