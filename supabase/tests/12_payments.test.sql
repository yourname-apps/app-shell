-- Phase 8 · Payments (optional module).
-- P2: an event is recorded once; P3 (second line): access only if Stripe charged our price;
-- P4: access changes only through a verified event; P6: the AI tools can read payments, never write them.
-- Also: the module is off by default, customers see only their own, deletion leaves no person in the ledger.
begin;
create extension if not exists pgtap with schema extensions;
select plan(64);

do $$ declare f regprocedure; begin for f in select p.oid::regprocedure from pg_proc p join pg_depend d on d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e' join pg_extension e on e.oid = d.refobjid and e.extname = 'pgtap' loop execute format('grant execute on function %s to authenticated, app_public, app_admin, app_read, app_write', f); end loop; end $$;
grant usage on schema extensions to authenticated, app_public, app_admin, app_read, app_write;

-- Two customers and an owner (rolled back at the end)
insert into auth.users (id, aud, role, email, raw_user_meta_data) values
  ('aaaaaaaa-0000-4000-8000-0000000000a1', 'authenticated', 'authenticated', 'ana@example.com', '{"kind":"customer","name":"Ana"}'),
  ('bbbbbbbb-0000-4000-8000-0000000000b2', 'authenticated', 'authenticated', 'ben@example.com', '{"kind":"customer","name":"Ben"}');
select app_private.bootstrap_owner('owner@example.com', 'Olivia Owner');

-- 1. Who may call what
select ok(has_function_privilege('authenticated', 'api.pay_checkout_start(text, uuid, uuid)', 'EXECUTE')
      and has_function_privilege('authenticated', 'api.pay_mine()', 'EXECUTE')
      and not has_function_privilege('authenticated', 'api.pay_event(jsonb)', 'EXECUTE')
      and not has_function_privilege('authenticated', 'api.admin_price_save(text, text, text, text, text, integer, text, text, text, boolean)', 'EXECUTE')
      and has_function_privilege('app_public', 'api.pay_event(jsonb)', 'EXECUTE')
      and not has_function_privilege('app_public', 'api.pay_mine()', 'EXECUTE')
      and has_function_privilege('app_admin', 'api.admin_payments(text)', 'EXECUTE')
      and not has_function_privilege('app_admin', 'api.pay_event(jsonb)', 'EXECUTE')
      and not has_function_privilege('anon', 'api.pay_prices()', 'EXECUTE')
      and not has_function_privilege('authenticated', 'app_private.module_set(text, boolean)', 'EXECUTE')
      and not has_function_privilege('app_admin', 'app_private.module_set(text, boolean)', 'EXECUTE'),
  'customers, the Worker''s service account and the admin kit each reach only their own payment functions');
select ok(not has_table_privilege('authenticated', 'app_private.entitlements', 'SELECT')
      and not has_table_privilege('app_public', 'app_private.billing_ledger', 'INSERT')
      and not has_table_privilege('app_admin', 'app_private.billing_prices', 'SELECT')
      and not has_table_privilege('app_read', 'app_private.ai_payments', 'SELECT'),
  'no role reads or writes the payment tables directly');
select ok((select bool_and(c.relrowsecurity) from pg_class c join pg_namespace n on n.oid = c.relnamespace
            where n.nspname = 'app_private' and c.relname in ('modules', 'billing_prices', 'billing_customers',
              'checkout_requests', 'billing_subscriptions', 'entitlements', 'webhook_events', 'billing_ledger')),
  'every payment table has row-level security on');

-- 2. Off by default
select is((select enabled from app_private.modules where name = 'payments'), false, 'the payments module starts OFF');
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select throws_ok($$ select api.pay_prices() $$, '55000', null, 'while off, a customer gets "payments are off"');
reset role;
set local role app_public;
select throws_ok($$ select api.pay_event('{"id":"evt_test0001","type":"checkout.session.completed","data":{"object":{}}}') $$,
  '55000', null, 'while off, Stripe events are refused too');
reset role;

-- 3. Turn it on (the owner does this once, in the SQL editor) and add two prices (admin kit)
select app_private.module_set('payments', true);
set local role app_admin;
select lives_ok($$ select api.admin_price_save('owner@example.com', 'sample_product', 'Sample product', 'price_TESTproduct01',
  'payment', 1000, 'USD', null, 'sample_product', true) $$, 'an owner adds a one-time price');
select lives_ok($$ select api.admin_price_save('owner@example.com', 'sample_plan', 'Sample plan', 'price_TESTplan0001',
  'subscription', 500, 'usd', 'month', 'sample_plan', true) $$, 'and a monthly price');
select throws_ok($$ select api.admin_price_save('owner@example.com', 'bad', 'Bad', 'not-a-price', 'payment', 1000, 'usd', null, 'bad', true) $$,
  '22023', null, 'a price without a real Stripe price id is refused');
select throws_ok($$ select api.admin_price_save('owner@example.com', 'bad', 'Bad', 'price_TESTbad00001', 'payment', 1000, 'usd', 'month', 'bad', true) $$,
  '22023', null, 'a one-time price with a billing interval is refused');
select throws_ok($$ select api.admin_price_save('nobody@example.com', 'x', 'X', 'price_TESTxxxxxxxx', 'payment', 1000, 'usd', null, 'x', true) $$,
  '42501', null, 'someone who is not an owner or admin can''t change prices');
reset role;

-- 4. Ana buys the sample product for herself
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select is(jsonb_array_length(api.pay_prices()), 2, 'a customer sees the two active prices');
select set_config('t.co1', api.pay_checkout_start('sample_product')::text, true);
select is(current_setting('t.co1')::jsonb ->> 'stripe_price_id', 'price_TESTproduct01',
  'P3: the Stripe price comes from the server''s list, not from the browser');
select is(current_setting('t.co1')::jsonb ->> 'email', 'ana@example.com', 'the payer''s own email is returned for Stripe');
select throws_ok($$ select api.pay_checkout_start('no_such_price') $$, 'P0002', null, 'an unknown price is refused');
select lives_ok(format('select api.pay_checkout_attach(%L, %L)', current_setting('t.co1')::jsonb ->> 'request_id', 'cs_test_session0001'),
  'the Worker stores the Stripe session id for Ana''s request');
select is(api.pay_has('sample_product'), false, 'P4: starting a checkout (or reaching the thank-you page) unlocks nothing');
reset role;
select throws_ok($$ insert into app_private.entitlements (user_id, grants, source, source_id)
                    values ('aaaaaaaa-0000-4000-8000-0000000000a1', 'sample_product', 'purchase', 'cs_fake_000001') $$,
  '42501', null, 'P4: even the database owner can''t grant access outside a Stripe event');

-- 5. Stripe's event arrives (the Worker has checked its signature)
set local role app_public;
select set_config('t.ev1', jsonb_build_object('id', 'evt_test_paid0001', 'type', 'checkout.session.completed', 'livemode', false,
  'created', 1798500000, 'data', jsonb_build_object('object', jsonb_build_object(
    'id', 'cs_test_session0001', 'client_reference_id', current_setting('t.co1')::jsonb ->> 'request_id',
    'mode', 'payment', 'payment_status', 'paid', 'amount_total', 1000, 'currency', 'usd',
    'customer', 'cus_TESTana0001', 'payment_intent', 'pi_TESTana00001',
    'customer_details', jsonb_build_object('email', 'ana@example.com', 'name', 'Ana Card'))))::text, true);
select is(api.pay_event(current_setting('t.ev1')::jsonb), 'granted', 'a paid checkout grants access');
select is(api.pay_event(current_setting('t.ev1')::jsonb), 'duplicate', 'P2: the same event again is recorded once and changes nothing');
select throws_ok($$ select api.pay_event('{"type":"checkout.session.completed","data":{"object":{}}}') $$, '22023', null,
  'something that isn''t a Stripe event is refused');
select is(api.pay_event('{"id":"evt_test_other001","type":"customer.created","data":{"object":{"id":"cus_TESTzzz0001"}}}'),
  'ignored', 'events the shell doesn''t use are recorded as ignored');
reset role;
select is((select count(*)::int from app_private.billing_ledger), 1, 'P2: one ledger line for that payment, not two');
select ok(not exists (select 1 from app_private.webhook_events w where w.result::text like '%@%')
      and not exists (select 1 from app_private.billing_ledger l where coalesce(l.note, '') like '%Ana%'),
  'no email or card name from the event is stored');

set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select is(api.pay_has('sample_product'), true, 'after the verified event, Ana has access');
select is(api.pay_portal_customer(), 'cus_TESTana0001', 'Ana''s own Stripe customer is used for the portal');
select is(jsonb_array_length(api.pay_mine() -> 'purchases'), 1, 'Ana sees her purchase');

-- 6. P3 second line: Stripe reports a different amount → no access
select set_config('t.co2', api.pay_checkout_start('sample_product')::text, true);
reset role;
set local role app_public;
select is(api.pay_event(jsonb_build_object('id', 'evt_test_cheap001', 'type', 'checkout.session.completed',
  'data', jsonb_build_object('object', jsonb_build_object('id', 'cs_test_session0002',
    'client_reference_id', current_setting('t.co2')::jsonb ->> 'request_id', 'mode', 'payment', 'payment_status', 'paid',
    'amount_total', 1, 'currency', 'usd', 'payment_intent', 'pi_TESTcheap0001')))), 'amount_mismatch',
  'P3: a payment for a different amount than our price grants nothing');
reset role;
select is((select count(*)::int from app_private.entitlements where source_id = 'cs_test_session0002'), 0,
  'no access row was made for the wrong amount');

-- 7. Ben: no link to Ana's member, sees none of Ana's payments
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select set_config('t.leo', api.member_add('Leo', null, 2015) ->> 'id', true);
select set_config('request.jwt.claims', '{"sub":"bbbbbbbb-0000-4000-8000-0000000000b2","role":"authenticated"}', true);
select throws_ok(format('select api.pay_checkout_start(%L, %L)', 'sample_plan', current_setting('t.leo')), '42501', null,
  'a customer can''t pay for a member he has no link to');
select throws_ok($$ select api.pay_checkout_start('sample_plan', null, 'aaaaaaaa-0000-4000-8000-0000000000a1') $$, '42501', null,
  'or for another adult without the pay right');
select is(api.pay_mine() -> 'purchases', '[]'::jsonb, 'Ben sees none of Ana''s purchases');
select is(api.pay_mine() -> 'access', '[]'::jsonb, 'and none of Ana''s access');
select throws_ok($$ select api.pay_portal_customer() $$, 'P0002', null, 'Ben has no billing account, so no portal');

-- 8. Ana subscribes for Leo (a member she manages)
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select set_config('t.co3', api.pay_checkout_start('sample_plan', current_setting('t.leo')::uuid)::text, true);
reset role;
set local role app_public;
-- the subscription event can arrive before the checkout event; it finds the request through its metadata
select is(api.pay_event(jsonb_build_object('id', 'evt_test_subcre01', 'type', 'customer.subscription.created',
  'data', jsonb_build_object('object', jsonb_build_object('id', 'sub_TESTleo0001', 'status', 'active',
    'cancel_at_period_end', false, 'metadata', jsonb_build_object('request_id', current_setting('t.co3')::jsonb ->> 'request_id'),
    'items', jsonb_build_object('data', jsonb_build_array(jsonb_build_object(
      'current_period_end', extract(epoch from now() + interval '30 days')::bigint))))))),
  'access_until_period_end', 'an active subscription gives access until the end of the paid period');
select is(api.pay_event(jsonb_build_object('id', 'evt_test_subchk01', 'type', 'checkout.session.completed',
  'data', jsonb_build_object('object', jsonb_build_object('id', 'cs_test_session0003',
    'client_reference_id', current_setting('t.co3')::jsonb ->> 'request_id', 'mode', 'subscription',
    'payment_status', 'paid', 'customer', 'cus_TESTana0001', 'subscription', 'sub_TESTleo0001')))),
  'subscription_started', 'the checkout event for a subscription completes the request');
select is(api.pay_event(jsonb_build_object('id', 'evt_test_invpd001', 'type', 'invoice.paid',
  'data', jsonb_build_object('object', jsonb_build_object('id', 'in_TESTleo0001', 'amount_paid', 500, 'currency', 'usd',
    'parent', jsonb_build_object('subscription_details', jsonb_build_object('subscription', 'sub_TESTleo0001')))))),
  'recorded', 'a paid invoice (new API shape) is recorded in the ledger');
reset role;
select is((select request_id::text from app_private.billing_ledger where kind = 'invoice'), current_setting('t.co3')::jsonb ->> 'request_id',
  'the invoice line is tied to the subscription''s request');
-- the next month's invoice arrives before Stripe's subscription event: its metadata still ties it to the plan
set local role app_public;
select is(api.pay_event(jsonb_build_object('id', 'evt_test_invpd002', 'type', 'invoice.paid',
  'data', jsonb_build_object('object', jsonb_build_object('id', 'in_TESTearly001', 'amount_paid', 500, 'currency', 'usd',
    'parent', jsonb_build_object('subscription_details', jsonb_build_object('subscription', 'sub_TESTnotyet01',
      'metadata', jsonb_build_object('request_id', current_setting('t.co3')::jsonb ->> 'request_id'))))))),
  'recorded', 'an invoice that arrives first is still recorded');
reset role;
select is((select price_key from app_private.billing_ledger where stripe_ref = 'in_TESTearly001'), 'sample_plan',
  'and tied to its plan through the subscription''s metadata');

set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select is(api.pay_has('sample_plan', current_setting('t.leo')::uuid), true, 'Leo has the plan');
select is(api.pay_has('sample_plan'), false, 'Ana herself doesn''t: access goes to the person paid for');
select is((select x ->> 'product' from jsonb_array_elements(api.pay_mine() -> 'access') x where x ->> 'grants' = 'sample_plan'),
  'Sample plan', 'the access list names the product, not the grant key');
select is((select x ->> 'renews' from jsonb_array_elements(api.pay_mine() -> 'access') x where x ->> 'grants' = 'sample_plan'),
  'true', 'an active plan renews');
select throws_ok(format('select api.pay_checkout_start(%L, %L)', 'sample_plan', current_setting('t.leo')), '23505', null,
  'a second subscription to the same plan for Leo is refused while one is active');

-- 9. Cancelled at the period end → still active, but no longer renews; then cancelled now → access ends
reset role;
set local role app_public;
select is(api.pay_event(jsonb_build_object('id', 'evt_test_subupd01', 'type', 'customer.subscription.updated',
  'data', jsonb_build_object('object', jsonb_build_object('id', 'sub_TESTleo0001', 'status', 'active',
    'cancel_at_period_end', true, 'metadata', jsonb_build_object('request_id', current_setting('t.co3')::jsonb ->> 'request_id'),
    'items', jsonb_build_object('data', jsonb_build_array(jsonb_build_object(
      'current_period_end', extract(epoch from now() + interval '30 days')::bigint))))))),
  'access_until_period_end', 'a plan cancelled at the period end keeps access until then');
reset role;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select is((select x ->> 'renews' from jsonb_array_elements(api.pay_mine() -> 'access') x where x ->> 'grants' = 'sample_plan'),
  'false', 'and the access list says it won''t renew');
reset role;
set local role app_public;
select is(api.pay_event(jsonb_build_object('id', 'evt_test_subdel01', 'type', 'customer.subscription.deleted',
  'data', jsonb_build_object('object', jsonb_build_object('id', 'sub_TESTleo0001', 'status', 'canceled',
    'metadata', jsonb_build_object('request_id', current_setting('t.co3')::jsonb ->> 'request_id'))))),
  'access_ended', 'a cancelled subscription ends access');
reset role;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select is(api.pay_has('sample_plan', current_setting('t.leo')::uuid), false, 'after cancelling, Leo no longer has the plan');

-- 10. A full refund of the one-time purchase ends that access
reset role;
set local role app_public;
select is(api.pay_event('{"id":"evt_test_refund01","type":"charge.refunded","data":{"object":{"id":"ch_TESTana00001",
  "payment_intent":"pi_TESTana00001","amount_refunded":1000,"currency":"usd","refunded":true}}}'),
  'recorded_access_ended', 'a full refund is recorded and ends the purchase''s access');
reset role;
select is((select sum(amount_cents)::int from app_private.billing_ledger where request_id::text = current_setting('t.co1')::jsonb ->> 'request_id'),
  0, 'the ledger nets the payment and its refund to zero');
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select is((select p ->> 'refunded' from jsonb_array_elements(api.pay_mine() -> 'purchases') p
            where p ->> 'id' = current_setting('t.co1')::jsonb ->> 'request_id'), 'full',
  'my purchase list says the purchase was refunded');
reset role;

-- 11. The ledger is add-only
select throws_ok($$ update app_private.billing_ledger set amount_cents = 0 $$, '42501', null, 'the ledger can''t be changed');
select throws_ok($$ delete from app_private.billing_ledger $$, '42501', null, 'or deleted');

-- 12. P6: the AI tools read payments (if a role allows) but can never write them
set local role app_write;
select throws_ok($$ select api.ai_add('owner@example.com', 'payments', '{"kind":"payment","amount_cents":100}') $$, '42501', null,
  'P6: even the owner can''t add a payment through the AI tools');
reset role;
set local role app_read;
select is((select x -> 'can_add' from jsonb_array_elements(api.ai_describe('owner@example.com')) x where x ->> 'table' = 'payments')::text
          || (select x -> 'can_edit' from jsonb_array_elements(api.ai_describe('owner@example.com')) x where x ->> 'table' = 'payments')::text,
  'falsefalse', 'P6: describe says payments can''t be added to or edited, even for the owner');
select ok((select bool_and(not (x ? 'customer') and not (x ? 'request_id') and not (x ? 'stripe_ref'))
             from jsonb_array_elements(api.ai_query('owner@example.com', 'payments')) x)
      and jsonb_array_length(api.ai_query('owner@example.com', 'payments')) >= 4,
  'P6: the AI reads amounts, kinds and products, with no customer or Stripe ids');
reset role;

-- 13. Admin view, export, daily run
set local role app_admin;
select ok(jsonb_array_length(api.admin_payments('owner@example.com') -> 'recent') >= 4
      and (api.admin_payments('owner@example.com') ->> 'enabled')::boolean,
  'the admin kit reads recent payments');
reset role;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select ok(api.my_export() ? 'payments', 'S10: "download my data" now includes my payments');
reset role;
update app_private.checkout_requests set created_at = now() - interval '2 days' where id::text = current_setting('t.co2')::jsonb ->> 'request_id';
update app_private.checkout_requests set status = 'open' where id::text = current_setting('t.co2')::jsonb ->> 'request_id';
set local role app_public;
select is((api.pay_daily() ->> 'expired_checkouts')::int, 1, 'the daily run closes checkouts nobody finished');
reset role;

-- 14. Too many checkouts in an hour
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"bbbbbbbb-0000-4000-8000-0000000000b2","role":"authenticated"}', true);
do $$ begin for i in 1..10 loop perform api.pay_checkout_start('sample_product'); end loop; end $$;
select throws_ok($$ select api.pay_checkout_start('sample_product') $$, '54000', null, 'the 11th checkout start in an hour is refused');
reset role;

-- 15. Deleting Ana leaves no person in the payment records
select app_private.delete_customer('aaaaaaaa-0000-4000-8000-0000000000a1', null);
select is((select count(*)::int from app_private.checkout_requests where payer = 'aaaaaaaa-0000-4000-8000-0000000000a1'), 0,
  'S10: her checkouts are gone');
select is((select count(*)::int from app_private.entitlements e left join app_private.members m on m.id = e.member_id
            where e.user_id = 'aaaaaaaa-0000-4000-8000-0000000000a1' or m.name = 'Leo'), 0,
  'S10: so are her (and Leo''s) access rows and her Stripe customer link');
select ok((select count(*) from app_private.billing_ledger) >= 4
      and not exists (select 1 from app_private.billing_customers where user_id = 'aaaaaaaa-0000-4000-8000-0000000000a1'),
  'the money lines stay (accounting), with no person attached');

select * from finish();
rollback;
