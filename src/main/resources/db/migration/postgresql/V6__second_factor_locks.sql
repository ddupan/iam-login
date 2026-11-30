-- One row per account whose second factors have changed: CredentialRegistration locks it (an upsert) for the
-- change's transaction. Replaces a PostgreSQL advisory lock so MySQL serializes the same way.
create table second_factor_locks
(
    owner varchar(100) not null,
    primary key (owner)
);
