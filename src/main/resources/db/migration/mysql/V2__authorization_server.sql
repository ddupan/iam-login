-- MySQL counterpart of postgresql/V2: Spring Security 7.1 authorization server schema as bundled (blob), with
-- timestamp -> datetime(6). Expired rows are removed by ExpiredAuthorizations.
CREATE TABLE oauth2_registered_client (
    id varchar(100) NOT NULL,
    client_id varchar(100) NOT NULL,
    client_id_issued_at datetime(6) DEFAULT CURRENT_TIMESTAMP(6) NOT NULL,
    client_secret varchar(200) DEFAULT NULL,
    client_secret_expires_at datetime(6) DEFAULT NULL,
    client_name varchar(200) NOT NULL,
    client_authentication_methods varchar(1000) NOT NULL,
    authorization_grant_types varchar(1000) NOT NULL,
    redirect_uris varchar(1000) DEFAULT NULL,
    post_logout_redirect_uris varchar(1000) DEFAULT NULL,
    scopes varchar(1000) NOT NULL,
    client_settings varchar(2000) NOT NULL,
    token_settings varchar(2000) NOT NULL,
    PRIMARY KEY (id),
    UNIQUE (client_id)
);

CREATE TABLE oauth2_authorization_consent (
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorities varchar(1000) NOT NULL,
    PRIMARY KEY (registered_client_id, principal_name)
);

CREATE TABLE oauth2_authorization (
    id varchar(100) NOT NULL,
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorization_grant_type varchar(100) NOT NULL,
    authorized_scopes varchar(1000) DEFAULT NULL,
    attributes blob DEFAULT NULL,
    state varchar(500) DEFAULT NULL,
    authorization_code_value blob DEFAULT NULL,
    authorization_code_issued_at datetime(6) DEFAULT NULL,
    authorization_code_expires_at datetime(6) DEFAULT NULL,
    authorization_code_metadata blob DEFAULT NULL,
    access_token_value blob DEFAULT NULL,
    access_token_issued_at datetime(6) DEFAULT NULL,
    access_token_expires_at datetime(6) DEFAULT NULL,
    access_token_metadata blob DEFAULT NULL,
    access_token_type varchar(100) DEFAULT NULL,
    access_token_scopes varchar(1000) DEFAULT NULL,
    oidc_id_token_value blob DEFAULT NULL,
    oidc_id_token_issued_at datetime(6) DEFAULT NULL,
    oidc_id_token_expires_at datetime(6) DEFAULT NULL,
    oidc_id_token_metadata blob DEFAULT NULL,
    refresh_token_value blob DEFAULT NULL,
    refresh_token_issued_at datetime(6) DEFAULT NULL,
    refresh_token_expires_at datetime(6) DEFAULT NULL,
    refresh_token_metadata blob DEFAULT NULL,
    user_code_value blob DEFAULT NULL,
    user_code_issued_at datetime(6) DEFAULT NULL,
    user_code_expires_at datetime(6) DEFAULT NULL,
    user_code_metadata blob DEFAULT NULL,
    device_code_value blob DEFAULT NULL,
    device_code_issued_at datetime(6) DEFAULT NULL,
    device_code_expires_at datetime(6) DEFAULT NULL,
    device_code_metadata blob DEFAULT NULL,
    PRIMARY KEY (id)
);

-- Token lookups are exact matches (findByToken). MySQL indexes a blob only by a prefix: opaque values (codes,
-- refresh tokens) are random from the first byte; JWTs share their header, so their prefix narrows to a
-- client's or user's tokens only. ponytail: prefix indexes, add a hashed generated column if JWT lookups get slow.
CREATE INDEX oauth2_authorization_state ON oauth2_authorization (state);
CREATE INDEX oauth2_authorization_code ON oauth2_authorization (authorization_code_value(255));
CREATE INDEX oauth2_authorization_access_token ON oauth2_authorization (access_token_value(255));
CREATE INDEX oauth2_authorization_id_token ON oauth2_authorization (oidc_id_token_value(255));
CREATE INDEX oauth2_authorization_refresh_token ON oauth2_authorization (refresh_token_value(255));
CREATE INDEX oauth2_authorization_user_code ON oauth2_authorization (user_code_value(255));
CREATE INDEX oauth2_authorization_device_code ON oauth2_authorization (device_code_value(255));
