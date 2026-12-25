-- First observed interactive sign-in establishes a baseline. No history is replayed.
create table if not exists {{ index .Options "Namespace" }}.security_mail_state (
    user_id uuid primary key references {{ index .Options "Namespace" }}.users (id) on delete cascade,
    devices text[] not null default '{}',
    password_at timestamptz
);
