-- =====================================================================
-- AI TOOLS SIGN-IN CHECK (Phase 7 step 3, checklist rows S1, S2, S3)
-- After Cloudflare Access proves who someone is (their email), the AI tools
-- server asks here whether that person is ACTIVE staff, and gets their staff id.
-- Not active staff -> refused at sign-in. The staff id (not the email) goes
-- into the call log, so the log holds no personal data.
-- Read role only; it reveals nothing about anyone else.
-- =====================================================================
create or replace function api.ai_whoami(p_staff text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  s app_private.staff := app_private.staff_lookup(p_staff);   -- refuses unknown or deactivated people
begin
  return jsonb_build_object('staff_id', s.id);
end;
$$;
revoke execute on function api.ai_whoami(text)
  from public, anon, authenticated, app_read, app_write, app_public, app_admin;
grant execute on function api.ai_whoami(text) to app_read;
