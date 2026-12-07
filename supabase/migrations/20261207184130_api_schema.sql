-- The "api" schema is the ONLY schema the Data API shows to apps.
-- Apps reach data through views and functions placed here, never the raw tables (checklist row R5).
create schema if not exists api;

-- Lets the Data API's built-in roles look inside api. They get no rights on anything in it yet:
-- every view or function added later grants its own narrow rights.
grant usage on schema api to anon, authenticated;
