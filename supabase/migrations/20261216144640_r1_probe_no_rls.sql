-- R1 exit test: a table WITHOUT row-level security. CI must turn red. Never merge.
create table api.r1_probe (id int);
alter table api.r1_probe disable row level security;
