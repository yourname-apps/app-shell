-- =====================================================================
-- Guard alarms (Phase 10 step 4, checklist rows D3 and D4)
-- What the jobs Worker needs to ring your phone:
--   api.watch_poll()             now also says whether a red or orange alarm is still open
--   app_private.guard_test(...)  sends a harmless test alarm (SQL editor only)
--   guard_sessions               once a day, forgets old sign-ins of our own servers
-- =====================================================================

-- "Open" = it should still show as an alarm: red for 24 hours or while locked, orange for 6 hours.
create or replace function api.watch_poll()
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select jsonb_build_object(
    'mode', g.mode,
    'locked', g.locked_at is not null,
    'run_age', coalesce(extract(epoch from now() - g.last_run_at)::integer, -1),   -- seconds; -1 = never ran
    'red_open', g.locked_at is not null
                or exists (select 1 from app_private.guard_events e where e.level = 'red' and e.at > now() - interval '24 hours'),
    'orange_open', exists (select 1 from app_private.guard_events e where e.level = 'orange' and e.at > now() - interval '6 hours'),
    'events', (select coalesce(jsonb_agg(jsonb_build_object('id', e.id, 'at', e.at, 'level', e.level,
                                                           'code', e.code, 'action', e.action) order by e.id), '[]'::jsonb)
                 from (select * from app_private.guard_events where sent_at is null order by id limit 20) e))
    from app_private.guard_state g;
$$;

-- A test alarm: goes the whole way to your phone and email, and never locks anything.
--   select app_private.guard_test('red');     or 'orange'
create or replace function app_private.guard_test(p_level text default 'red')
returns text
language plpgsql
set search_path = ''
as $$
begin
  if p_level is null or p_level not in ('red', 'orange') then
    raise exception 'use red or orange' using errcode = '22023';
  end if;
  insert into app_private.guard_events (level, code, ref, action)
  values (p_level, 'test_alarm', to_char(clock_timestamp(), 'YYYY-MM-DD HH24:MI:SS.US'), 'nothing');
  return 'Test alarm written. Your phone should ring within about 6 minutes.';
end;
$$;

-- Our servers sign in many times a day and never sign out. Their tokens last 1 hour, so a sign-in
-- older than a day is only clutter. Customers' and staff's sign-ins are not touched.
create or replace function app_private.guard_sessions()
returns void
language sql
set search_path = ''
as $$
  delete from auth.sessions s using app_private.service_accounts a
   where a.user_id = s.user_id and s.created_at < now() - interval '1 day';
$$;

revoke execute on function app_private.guard_test(text), app_private.guard_sessions()
  from public, anon, authenticated, app_read, app_write, app_public, app_admin, app_watch;
revoke execute on function api.watch_poll() from public, anon, authenticated, app_read, app_write, app_public, app_admin;
grant execute on function api.watch_poll() to app_watch;

do $$
begin
  if to_regnamespace('cron') is null then
    raise warning 'pg_cron is not available here: old server sign-ins will not be cleared by themselves';
    return;
  end if;
  perform cron.schedule('guard-sessions', '37 4 * * *', 'select app_private.guard_sessions()');
end
$$;
