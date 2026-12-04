-- A replaced refresh token is kept only until it would have expired: past that, presenting it proves nothing.
-- Rows from before are given their authorization's current refresh token expiry, which is never earlier.
alter table retired_refresh_tokens add column expires_at timestamptz;
update retired_refresh_tokens set expires_at = coalesce((select refresh_token_expires_at from oauth2_authorization
    where oauth2_authorization.id = retired_refresh_tokens.authorization_id), retired_at);
alter table retired_refresh_tokens alter column expires_at set not null;
create index retired_refresh_tokens_expiry on retired_refresh_tokens (expires_at);
