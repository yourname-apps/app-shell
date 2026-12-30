-- Phase 8 step 7: "My purchases" says when a purchase was refunded.
-- Found in the step 7 refund test: access ended correctly, but the purchase list didn't say why.
-- Only app_private.pay_summary changes (it adds 'refunded' to each purchase).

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
                              when r.for_user = me then 'me' else 'other' end,
                  -- refunded by the owner in Stripe: 'full' or 'partial' (null if not refunded)
                  'refunded', (select case when bool_or(l.note = 'full') then 'full' else 'partial' end
                                 from app_private.billing_ledger l where l.request_id = r.id and l.kind = 'refund'
                               having count(*) > 0)) order by r.completed_at desc), '[]'::jsonb)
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
