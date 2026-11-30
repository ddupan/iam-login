-- MySQL counterpart of postgresql/V5.
create table totp_credentials
(
    owner     varchar(100) not null,
    secret    blob         not null,
    created   datetime(6)  not null default current_timestamp(6),
    last_used datetime(6),
    last_step bigint       not null,
    primary key (owner)
);
