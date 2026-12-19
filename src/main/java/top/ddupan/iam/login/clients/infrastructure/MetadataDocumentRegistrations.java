package top.ddupan.iam.login.clients.infrastructure;

import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.jooq.DSLContext;
import org.jooq.Record;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.transaction.support.TransactionOperations;
import top.ddupan.iam.login.clients.domain.ClientRepositoryException;
import top.ddupan.iam.login.clients.domain.MetadataDocumentClient;
import top.ddupan.iam.login.clients.domain.MetadataDocumentClientRepository;
import top.ddupan.iam.login.clients.domain.Permissions;
import static top.ddupan.iam.login.persistence.schema.Tables.CLIENT_ID_METADATA_DOCUMENTS;

/**
 * The allowlist, in its own table; the documents fetched for it are registered clients (ClientIdMetadataDocuments).
 * A URL may not be one this server trusts as itself or a resource (draft-ietf-oauth-client-id-metadata-document-03
 * 10.1), which {@code reserved} lists. {@code stored} is where the documents are, read directly rather than through
 * the allowlist this class keeps.
 */
public final class MetadataDocumentRegistrations implements MetadataDocumentClientRepository {
    private final DSLContext db;
    private final TransactionOperations transactions;
    private final RegisteredClientRepository stored;
    private final Set<String> reserved;

    public MetadataDocumentRegistrations(DSLContext db, TransactionOperations transactions, RegisteredClientRepository stored,
            Set<String> reserved) {
        this.db = db; this.transactions = transactions; this.stored = stored; this.reserved = Set.copyOf(reserved);
    }

    @Override public List<MetadataDocumentClient> list(int page, int size) {
        if (page < 0 || size < 1 || size > 100) throw new IllegalArgumentException("Invalid pagination");
        return db.selectFrom(CLIENT_ID_METADATA_DOCUMENTS).orderBy(CLIENT_ID_METADATA_DOCUMENTS.URL)
            .limit(size).offset((long) page * size).fetch(MetadataDocumentRegistrations::view);
    }

    @Override public Optional<MetadataDocumentClient> find(String url) {
        return db.selectFrom(CLIENT_ID_METADATA_DOCUMENTS).where(CLIENT_ID_METADATA_DOCUMENTS.URL.eq(url))
            .fetchOptional(MetadataDocumentRegistrations::view);
    }

    @Override public MetadataDocumentClient create(MetadataDocumentClient client) {
        requireNotReserved(client.url());
        try {
            db.insertInto(CLIENT_ID_METADATA_DOCUMENTS).set(CLIENT_ID_METADATA_DOCUMENTS.URL, client.url())
                .set(CLIENT_ID_METADATA_DOCUMENTS.SCOPES, String.join(" ", client.granted()))
                .set(CLIENT_ID_METADATA_DOCUMENTS.ENABLED, client.enabled()).execute();
        } catch (DuplicateKeyException ex) {
            throw new ClientRepositoryException(ClientRepositoryException.Kind.CONFLICT);
        }
        return client;
    }

    @Override public MetadataDocumentClient update(MetadataDocumentClient client) {
        var updated = db.update(CLIENT_ID_METADATA_DOCUMENTS).set(CLIENT_ID_METADATA_DOCUMENTS.SCOPES, String.join(" ", client.granted()))
            .set(CLIENT_ID_METADATA_DOCUMENTS.ENABLED, client.enabled()).where(CLIENT_ID_METADATA_DOCUMENTS.URL.eq(client.url())).execute();
        if (updated == 0) throw new ClientRepositoryException(ClientRepositoryException.Kind.NOT_FOUND);
        return client;
    }

    @Override public void delete(String url) {
        transactions.executeWithoutResult(status -> {
            if (db.deleteFrom(CLIENT_ID_METADATA_DOCUMENTS).where(CLIENT_ID_METADATA_DOCUMENTS.URL.eq(url)).execute() == 0) {
                throw new ClientRepositoryException(ClientRepositoryException.Kind.NOT_FOUND);
            }
            // Only the stored document: a client registered by other means under this client_id is not this one's.
            var document = stored.findByClientId(url);
            if (document != null && Boolean.TRUE.equals(document.getClientSettings().getSetting(RegisteredClients.CLIENT_ID_METADATA_DOCUMENT))) {
                RegisteredClients.deleteClient(db, document.getId());
            }
        });
    }

    @Override public boolean anyEnabled() {
        return db.fetchExists(CLIENT_ID_METADATA_DOCUMENTS, CLIENT_ID_METADATA_DOCUMENTS.ENABLED.isTrue());
    }

    private void requireNotReserved(String url) {
        if (reserved.contains(url)) throw new IllegalArgumentException("A client_id must not equal the issuer or a resource: " + url);
    }

    private static MetadataDocumentClient view(Record row) {
        var scopes = new HashSet<String>();
        var permissions = new HashSet<String>();
        for (var scope : row.get(CLIENT_ID_METADATA_DOCUMENTS.SCOPES).split(" ", -1)) {
            if (scope.isEmpty()) continue;
            (Permissions.reserved(scope) ? permissions : scopes).add(scope);
        }
        return new MetadataDocumentClient(row.get(CLIENT_ID_METADATA_DOCUMENTS.URL), scopes, permissions,
            row.get(CLIENT_ID_METADATA_DOCUMENTS.ENABLED));
    }
}
