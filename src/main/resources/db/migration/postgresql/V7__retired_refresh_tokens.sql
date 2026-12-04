-- Refresh tokens replaced by rotation, kept as SHA-256 (hex) for as long as their authorization: one presented
-- again is told apart from an unknown value (RFC 9700 4.14.2).
create table retired_refresh_tokens
(
    token_hash       char(64)     not null,
    authorization_id varchar(100) not null references oauth2_authorization (id) on delete cascade,
    retired_at       timestamptz  not null,
    primary key (token_hash)
);
create index retired_refresh_tokens_authorization on retired_refresh_tokens (authorization_id);
