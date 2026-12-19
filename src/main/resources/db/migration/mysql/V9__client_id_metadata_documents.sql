-- See postgresql/V9.
create table client_id_metadata_documents
(
    url     varchar(100)  not null,
    scopes  varchar(1000) not null,
    enabled boolean       not null,
    primary key (url)
);
