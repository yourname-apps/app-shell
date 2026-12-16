-- =====================================================================
-- SAMPLE FORM (Phase 3). A working, safe example every app can copy:
-- browsers never touch this table. The API Worker calls ONE function,
-- api.submit_sample_form, with a token for the app_public role.
-- That role can add a row and do nothing else: no read, no edit, no delete (C1, C5).
-- Apps rename or delete this sample when they build their own forms.
-- =====================================================================

-- The table lives in app_private, which the Data API never exposes.
create table if not exists app_private.sample_form_submissions (
  id         bigint generated always as identity primary key,
  name       text not null check (char_length(name) between 1 and 100),
  email      text not null check (char_length(email) <= 254 and email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
  message    text not null check (char_length(message) between 1 and 2000),
  created_at timestamptz not null default now()
);

-- Row-level security on (the RLS guard does this too; saying it here makes it obvious).
alter table app_private.sample_form_submissions enable row level security;
-- No role gets direct rights on the table. No policies either, so even a leaked token reads nothing.
revoke all on app_private.sample_form_submissions from public, anon, authenticated, app_read, app_write, app_public;

-- Every insert lands in the audit log (with undo), like every other write in the shell.
select audit.enable('app_private.sample_form_submissions');

-- The only way in: add one submission. Returns nothing, so a caller learns no ids or counts.
create or replace function api.submit_sample_form(p_name text, p_email text, p_message text)
returns void
language plpgsql
security definer          -- runs with the owner's rights, so app_public needs no table rights
set search_path = ''      -- no search-path tricks: every name below is fully qualified
as $$
begin
  insert into app_private.sample_form_submissions (name, email, message)
  values (btrim(p_name), lower(btrim(p_email)), btrim(p_message));
end;
$$;

-- The public role may see the api schema (needed to call anything in it).
grant usage on schema api to app_public;
-- Only the public role may call it. Everyone else, including signed-in users, may not.
revoke execute on function api.submit_sample_form(text, text, text) from public, anon, authenticated, app_read, app_write;
grant  execute on function api.submit_sample_form(text, text, text) to app_public;
