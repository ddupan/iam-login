-- MySQL counterpart of postgresql/V4.
create table subjects
(
    subject      varchar(255) not null,
    authority    varchar(255) not null,
    directory_id varchar(255) not null,
    created      datetime(6)  not null default current_timestamp(6),
    primary key (subject),
    unique (authority, directory_id)
);
