-- =====================================================================
-- ADMIN KIT (Phase 7 step 4, checklist rows S1, S3, S6)
-- Two additions for the admin kit Worker, both for the app_admin role only:
--   1. api.admin_overview now also says who is using the kit ("me"),
--      so the screens can grey out what that person may not change.
--      (The database still refuses it either way; this is only for the screen.)
--   2. api.admin_activity: the latest AI tool calls with the staff member's
--      name, the tool, the table and the result. Never the values that were
--      read or written: the activity list is about WHO did WHAT, not the data.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. The overview, plus "me" (id, name, owner yes/no)
-- ---------------------------------------------------------------------
create or replace function api.admin_overview(p_actor text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  a app_private.staff := app_private.admin_actor(p_actor);   -- owner or admin, or stop
begin
  return jsonb_build_object(
    'me', jsonb_build_object('id', a.id, 'name', a.name,
                             'owner', app_private.staff_has_role(a.id, 'owner')),
    'staff', (select coalesce(jsonb_agg(jsonb_build_object(
                'id', s.id, 'email', s.email, 'name', s.name, 'active', s.active,
                'roles', (select coalesce(jsonb_agg(sr.role_id order by sr.role_id), '[]'::jsonb)
                            from app_private.staff_roles sr where sr.staff_id = s.id))
                order by s.name), '[]'::jsonb) from app_private.staff s),
    'roles', (select coalesce(jsonb_agg(jsonb_build_object(
                'id', r.id, 'label_en', r.label_en, 'label_es', r.label_es, 'built_in', r.built_in,
                'grants', (select coalesce(jsonb_agg(jsonb_build_object(
                             'table', g.ai_table, 'read', g.can_read, 'add', g.can_add,
                             'edit', g.can_edit, 'delete', g.can_delete) order by g.ai_table), '[]'::jsonb)
                             from app_private.role_ai_grants g where g.role_id = r.id))
                order by r.built_in desc, r.id), '[]'::jsonb) from app_private.roles r),
    'ai_tables', (select coalesce(jsonb_agg(jsonb_build_object(
                'table', t.name, 'description', t.description, 'can_delete', t.allow_delete)
                order by t.name), '[]'::jsonb) from app_private.ai_tables t));
end;
$$;

-- ---------------------------------------------------------------------
-- 2. Recent AI activity (newest first, 1 to 200 rows, default 50)
--    who:   the staff member's name (null for a refused sign-in or a pre-Phase-7 row)
--    table: the table the call named (if any)
--    error: the refusal message, cut to 160 characters (only for failed calls)
-- ---------------------------------------------------------------------
create or replace function api.admin_activity(p_actor text, p_limit integer default 50)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform app_private.admin_actor(p_actor);   -- owner or admin, or stop
  return (
    select coalesce(jsonb_agg(jsonb_build_object(
             'id', c.id, 'at', c.at, 'tool', c.tool, 'ok', c.ok,
             'staff_id', s.id, 'who', s.name,
             'table', case when jsonb_typeof(c.input) = 'object' and jsonb_typeof(c.input -> 'table') = 'string'
                           then left(c.input ->> 'table', 63) end,
             'error', case when not c.ok then left(coalesce(c.result ->> 'error', c.result ->> 'reason'), 160) end)
             order by c.id desc), '[]'::jsonb)
      from (select * from audit.ai_calls
             order by id desc
             limit least(greatest(coalesce(p_limit, 50), 1), 200)) c
      left join app_private.staff s on s.id::text = c.actor);
end;
$$;

-- Who may call them: the admin kit's role only (same as the other admin functions).
revoke execute on function api.admin_overview(text), api.admin_activity(text, integer)
  from public, anon, authenticated, app_read, app_write, app_public, app_admin;
grant execute on function api.admin_overview(text), api.admin_activity(text, integer) to app_admin;
