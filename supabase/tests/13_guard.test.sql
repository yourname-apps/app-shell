-- D1, D2, D6, D7: the guard refuses, locks, pauses and tells by itself.
begin;
create extension if not exists pgtap with schema extensions;
select plan(44);
-- Hold the guard's own lock, so its real once-a-minute run can't step into this test
select pg_advisory_xact_lock(710010);

-- pgTAP must be callable while acting as an API role
grant usage on schema extensions to app_read, app_write, app_watch, app_public, authenticated;
do $$ declare f regprocedure; begin for f in select p.oid::regprocedure from pg_proc p join pg_depend d on d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e' join pg_extension e on e.oid = d.refobjid and e.extname = 'pgtap' loop execute format('grant execute on function %s to app_read, app_write, app_watch, app_public, authenticated', f); end loop; end $$;

create schema t_guard;
create function t_guard.key(k text) returns void language sql as $$ select set_config('request.headers', case when k is null then '{}' else json_build_object('x-door-key', k)::text end, true) $$;
create function t_guard.hash(k text) returns text language sql as $$ select encode(sha256(convert_to(k, 'UTF8')), 'hex') $$;
create function t_guard.new_user(e text) returns uuid language sql as $$ insert into auth.users (id, email) values (gen_random_uuid(), e) returning id $$;
grant usage on schema t_guard to public; grant execute on all functions in schema t_guard to public;

-- Start clean (a local database may already have events from its own runs)
delete from app_private.guard_events;
update app_private.guard_state set mode = 'observe', paused_until = null, locked_at = null, ai_on = true, door_hashes = '{}', worker_tags = '{}',
  sign_out_all = false, rules_ok = null, rules_seen = null, cap_rows_day = 5, cap_writes_day = 3, max_refused_ai = 3, max_failed_signins = 4, max_door = 2;

-- ---- who may touch it
select is((select count(*)::int from (values ('anon'), ('authenticated'), ('app_read'), ('app_write'), ('app_public'), ('app_admin'), ('app_watch')) r(n),
  pg_proc p join pg_namespace s on s.oid = p.pronamespace where s.nspname = 'app_private' and p.proname like 'guard\_%' and has_function_privilege(r.n, p.oid, 'EXECUTE')),
  0, 'no API role can run, unlock or change the guard');
select is((select array_agg(p.proname::text order by p.proname) from pg_proc p join pg_namespace s on s.oid = p.pronamespace
  where s.nspname = 'api' and has_function_privilege('app_watch', p.oid, 'EXECUTE')), array['watch_poll', 'watch_sent'], 'the watch can do two things only');
select ok(not has_function_privilege('app_read', 'api.watch_poll()', 'EXECUTE') and not has_function_privilege('app_admin', 'api.watch_poll()', 'EXECUTE')
  and not has_function_privilege('authenticated', 'api.watch_poll()', 'EXECUTE'), 'nobody else can read the alarms');
select is((select s from pg_db_role_setting d join pg_roles r on r.oid = d.setrole, unnest(d.setconfig) s where r.rolname = 'authenticator' and s like 'pgrst.db_pre_request%'),
  'pgrst.db_pre_request=gate.check', 'the gate runs before every Data API request');
select is((select mode from app_private.guard_state), 'observe', 'a new app starts in observe mode');
select ok(not exists (select from pg_available_extensions where name = 'pg_cron')
  or (select count(*) = 1 from pg_class where relname = 'job' and relnamespace = to_regnamespace('cron')), 'where pg_cron exists, it is switched on');

-- ---- D1: the door key
set local role app_read; select t_guard.key(null);
select lives_ok('select gate.check()', 'before a door key is set, requests pass');
reset role;
select throws_ok($$ select app_private.guard_door('{plain-key}', '{x}') $$, '22023', null, 'the key itself is not accepted, only its hash');
select app_private.guard_door(array[t_guard.hash('right')], array['app-shell/' || repeat('a', 32)]);
set local role app_read;
select throws_ok('select gate.check()', 'PT403', 'not allowed', 'D1: a valid role without the door key is refused');
select t_guard.key('wrong');
select throws_ok('select gate.check()', 'PT403', null, 'D1: a wrong door key is refused');
select t_guard.key('right');
select lives_ok('select gate.check()', 'our Workers, with the key, pass');
reset role;
select app_private.guard_door(array[t_guard.hash('right'), t_guard.hash('new')], array['app-shell/' || repeat('a', 32), 'app-shell/' || repeat('b', 32)]);
set local role app_read; select t_guard.key('new');
select lives_ok('select gate.check()', 'while the key is changed over, old and new both pass');
reset role;

-- refusals are counted although each refused request is rolled back
select app_private.guard_run();
select is((select count(*)::int from app_private.guard_events where code = 'door_refusals'), 1, 'refusals at the door raise an orange alarm');

-- ---- D7: a stolen service password
create temp table t on commit drop as select t_guard.new_user('svc@example.com') svc, t_guard.new_user('decoy@example.com') decoy, t_guard.new_user('cust@example.com') cust;
insert into app_private.service_accounts (user_id, db_role, purpose) select svc, 'app_read', 'test' from t;
delete from audit.log where table_name = 'service_accounts';
insert into app_private.decoys select decoy from t;
insert into auth.sessions (id, user_id, user_agent, created_at, updated_at) select gen_random_uuid(), svc, 'app-shell/' || repeat('b', 32), now(), now() from t;
insert into auth.sessions (id, user_id, user_agent, created_at, updated_at) select gen_random_uuid(), cust, 'Mozilla', now(), now() from t;
select is((select count(*)::int from app_private.guard_events where level = 'red'), 0, 'our own Workers and customers signing in raise nothing');
select app_private.guard_mode('act');
insert into auth.sessions (id, user_id, user_agent, created_at, updated_at) select gen_random_uuid(), svc, 'curl/8', now(), now() from t;
select is((select action from app_private.guard_events where code = 'service_password_used'), 'signed out', 'D7: a service account signing in from elsewhere is caught at once');
select app_private.guard_run();
select is((select count(*)::int from auth.sessions s, t where s.user_id = t.svc), 1, 'D7: that session is gone, the Worker''s stays');
select ok((select locked_at is null from app_private.guard_state), 'and the app stays open: the door key already refuses it');

-- ---- observe mode never locks
select app_private.guard_mode('observe');
insert into auth.sessions (id, user_id, created_at, updated_at) select gen_random_uuid(), decoy, now(), now() from t;
select is((select action from app_private.guard_events where code = 'decoy_used'), 'would lock', 'observe mode says what it would do');
select ok((select locked_at is null from app_private.guard_state), 'observe mode never locks');
delete from app_private.guard_events; delete from auth.sessions s using t where s.user_id = t.decoy;

-- ---- hand work: no lock while paused
select app_private.guard_mode('act'); select app_private.guard_pause(30);
insert into auth.sessions (id, user_id, created_at, updated_at) select gen_random_uuid(), decoy, now(), now() from t;
select ok((select locked_at is null from app_private.guard_state), 'no automatic lock during announced hand work');
select app_private.guard_pause(0); delete from app_private.guard_events; delete from auth.sessions s using t where s.user_id = t.decoy;
update app_private.guard_state set paused_until = null;

-- ---- D2: the decoy locks everything
insert into auth.sessions (id, user_id, created_at, updated_at) select gen_random_uuid(), decoy, now(), now() from t;
select ok((select locked_at is not null from app_private.guard_state), 'D2: a decoy sign-in locks the database at once');
set local role app_read;    select throws_ok('select gate.check()', 'PT503', 'closed for safety', 'D2: locked: the AI is refused even with the door key');
set local role authenticated; select throws_ok('select gate.check()', 'PT503', null, 'D2: locked: customers are refused');
set local role app_watch;   select lives_ok('select gate.check()', 'locked: the watch still gets through, so alarms go out');
select is(api.watch_poll() -> 'locked', 'true'::jsonb, 'the watch sees the lock');
select is((select array_agg(k order by k) from jsonb_object_keys(api.watch_poll() -> 'events' -> 0) k), array['action', 'at', 'code', 'id', 'level'], 'alarms carry codes only');
select is(jsonb_array_length(api.watch_poll() -> 'events'), 1, 'one new alarm is waiting');
select api.watch_sent(array(select (e ->> 'id')::bigint from jsonb_array_elements(api.watch_poll() -> 'events') e));
select is(jsonb_array_length(api.watch_poll() -> 'events'), 0, 'once sent, it is not sent again');
reset role;
select app_private.guard_run();
select is((select count(*)::int from auth.sessions), 0, 'D2: the lock signs everyone out');
select app_private.guard_unlock();
set local role app_read; select lives_ok('select gate.check()', 'D2: unlocking opens it again'); reset role;
delete from app_private.guard_events;

-- ---- security rules changed by hand
select app_private.guard_run();
select is((select count(*)::int from app_private.guard_events), 0, 'a quiet minute raises nothing');
alter table app_private.sample_items disable row level security;
select app_private.guard_run();
select is((select count(*)::int from app_private.guard_events), 0, 'a change is looked at twice before acting');
select app_private.guard_run();
select ok((select locked_at is not null from app_private.guard_state) and exists (select 1 from app_private.guard_events where code = 'rules_changed' and level = 'red'),
  'row-level security switched off by hand: locked');
alter table app_private.sample_items enable row level security;
select app_private.guard_unlock(); delete from app_private.guard_events;
-- the same kind of change through a migration is accepted
create function api.t_new() returns int language sql as 'select 1';
update app_private.guard_state set rules_migration = 'older';
select app_private.guard_run();
select is((select action from app_private.guard_events where code = 'migration_applied'), 'accepted', 'a new migration is accepted, and told');
drop function api.t_new(); select app_private.guard_unlock(); delete from app_private.guard_events;

-- ---- an owner appears outside the admin kit
select set_config('t.owner', app_private.bootstrap_owner('owner@example.com', 'Owner')::text, true);
select app_private.guard_run();
select ok((select locked_at is not null from app_private.guard_state) and exists (select 1 from app_private.guard_events where code = 'admin_added_outside'),
  'an owner added outside the admin kit: locked');
select app_private.guard_unlock(); delete from app_private.guard_events; delete from audit.log;

-- ---- D6: AI caps and pauses, one person only
insert into app_private.staff (email, name) values ('mario@example.com', 'Mario');
insert into app_private.roles (id, label_en, label_es) values ('t_role', 'T', 'T');
insert into app_private.role_ai_grants values ('t_role', 'sample_items', true, true, true, true);
insert into app_private.staff_roles select id, 't_role' from app_private.staff where email = 'mario@example.com';
insert into app_private.sample_items (title) select 'row ' || n from generate_series(1, 6) n;
set local role app_read;
select is(jsonb_array_length(api.ai_query('mario@example.com', 'sample_items')) >= 6, true, 'the AI reads as before');
select throws_ok($$ select api.ai_query('mario@example.com', 'sample_items') $$, '42501', 'daily limit of rows read reached; it resets at midnight UTC', 'D6: past the daily cap, that person is refused');
select lives_ok($$ select api.ai_query('owner@example.com', 'sample_items', '{}', null, 1) $$, 'D6: another person is not affected');
set local role app_write;
select api.ai_add('owner@example.com', 'sample_items', '{"title":"a"}'), api.ai_add('owner@example.com', 'sample_items', '{"title":"b"}'), api.ai_add('owner@example.com', 'sample_items', '{"title":"c"}');
select throws_ok($$ select api.ai_add('owner@example.com', 'sample_items', '{"title":"d"}') $$, '42501', 'daily limit of changes reached; it resets at midnight UTC', 'D6: changes have a daily cap too');
reset role;
insert into audit.ai_calls (actor, tool, ok) select current_setting('t.owner'), 'query', false from generate_series(1, 3);
select app_private.guard_run();
select is((select array_agg(code order by code) from app_private.guard_events), array['ai_read_cap', 'ai_refusals', 'ai_write_cap'], 'each one raises its own orange alarm');
set local role app_read;
select throws_ok($$ select api.ai_query('owner@example.com', 'sample_items') $$, '42501', 'your AI access is paused for safety; try again later', 'refused again and again: paused for an hour');
reset role;
update app_private.ai_pauses set until = now() - interval '1 second';
set local role app_read;
select lives_ok($$ select api.ai_query('owner@example.com', 'sample_items', '{}', null, 1) $$, 'the pause ends by itself');
reset role;
select app_private.guard_ai(false);
set local role app_read;
select throws_ok($$ select api.ai_query('owner@example.com', 'sample_items', '{}', null, 1) $$, '42501', 'the AI tools are switched off', 'the AI off switch stops everyone');
reset role;

-- ---- a sign-in attack on customers
insert into audit.customer_auth (event, ok) select 'signin', false from generate_series(1, 4);
select app_private.guard_run(); select app_private.guard_run();
select is((select count(*)::int from app_private.guard_events where code = 'signin_attack'), 1, 'many failed sign-ins: one alarm an hour, not one a minute');

select * from finish();
rollback;
