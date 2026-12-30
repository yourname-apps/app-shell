-- Phase 8 step 8: polish found in the step 7 tests.
-- 1. app_private.pay_summary: each access line gains 'product' (the name, not the grant key) and
--    'renews' (false once a customer cancels a plan; it then ends at the period end). Null for purchases.
-- 2. api.ai_describe: can_add / can_edit are false for a table with no writable columns (payments),
--    so the AI tools no longer advertise writes that are always refused. Grants are unchanged.

create or replace function app_private.pay_summary(me uuid)
returns jsonb
language sql
stable
set search_path = ''
as $$
  select jsonb_build_object(
    'access', (select coalesce(jsonb_agg(jsonb_build_object(
                  'for', coalesce(e.member_id::text, 'me'), 'name', m.name, 'grants', e.grants,
                  'source', e.source, 'until', e.active_until,
                  -- the product's name for the page (the grant key is for code), and whether a plan renews
                  'product', p.product_name,
                  'renews', case when e.source = 'subscription' then coalesce(not s.cancel_at_period_end, true) end)
                  order by e.id), '[]'::jsonb)
                 from app_private.entitlements e
                 left join app_private.members m on m.id = e.member_id
                 left join app_private.checkout_requests r on r.id = e.request_id
                 left join app_private.billing_prices p on p.key = r.price_key
                 left join app_private.billing_subscriptions s on e.source = 'subscription' and s.stripe_subscription_id = e.source_id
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
             -- a table with no writable columns (payments) can never be added to or edited: say so
             'can_add',    app_private.staff_can(s.id, t.name, 'add') and cardinality(t.writable_columns) > 0,
             'can_edit',   app_private.staff_can(s.id, t.name, 'edit') and cardinality(t.writable_columns) > 0,
             'can_delete', t.allow_delete and app_private.staff_can(s.id, t.name, 'delete'))
             order by t.name), '[]'::jsonb)
      from app_private.ai_tables t
     where app_private.staff_can(s.id, t.name, 'read'));
end;
$$;
