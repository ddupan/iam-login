-- MySQL counterpart of postgresql/V7. InnoDB indexes the foreign key column itself.
create table retired_refresh_tokens
(
    token_hash       char(64)     not null,
    authorization_id varchar(100) not null,
    retired_at       datetime(6)  not null,
    primary key (token_hash),
    foreign key (authorization_id) references oauth2_authorization (id) on delete cascade
);
