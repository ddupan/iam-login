-- MySQL counterpart of postgresql/V8.
alter table retired_refresh_tokens add column expires_at datetime(6) null;
update retired_refresh_tokens set expires_at = coalesce((select refresh_token_expires_at from oauth2_authorization
    where oauth2_authorization.id = retired_refresh_tokens.authorization_id), retired_at);
alter table retired_refresh_tokens modify column expires_at datetime(6) not null;
create index retired_refresh_tokens_expiry on retired_refresh_tokens (expires_at);
