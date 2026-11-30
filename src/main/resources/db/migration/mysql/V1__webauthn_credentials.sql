-- MySQL counterpart of postgresql/V1: Spring Security 7.1.1 WebAuthn JDBC schemas (Apache-2.0), blob for bytea.
-- Ids are base64url, so ascii: utf8mb4 varchar(1000) is past InnoDB's 3072-byte key limit.
-- Timestamps are datetime(6) (no 2038 limit); the JDBC URL must keep instants in UTC (docs/webauthn.md).
create table user_entities
(
    id           varchar(1000) character set ascii not null,
    name         varchar(100)  not null,
    display_name varchar(200),
    primary key (id)
);

create table user_credentials
(
    credential_id                varchar(1000) character set ascii not null,
    user_entity_user_id          varchar(1000) character set ascii not null,
    public_key                   blob          not null,
    signature_count              bigint,
    uv_initialized               boolean,
    backup_eligible              boolean       not null,
    authenticator_transports     varchar(1000),
    public_key_credential_type   varchar(100),
    backup_state                 boolean       not null,
    attestation_object           blob,
    attestation_client_data_json blob,
    created                      datetime(6),
    last_used                    datetime(6),
    label                        varchar(1000) not null,
    primary key (credential_id)
);

create unique index user_entities_name on user_entities(name);
create index user_credentials_owner on user_credentials(user_entity_user_id);
