-- Client ID Metadata Documents administrators allow (draft-ietf-oauth-client-id-metadata-document-03 10.8: the
-- trust policy), keyed by the URL that is the client_id. scopes: what the client may be granted, permissions
-- included, space-separated. A fetched document is stored apart from this, as a registered client.
create table client_id_metadata_documents
(
    url     varchar(100)  not null,
    scopes  varchar(1000) not null,
    enabled boolean       not null,
    primary key (url)
);
