-- See postgresql/V6.
create table second_factor_locks
(
    owner varchar(100) not null,
    primary key (owner)
);
