package top.ddupan.iam.login.clients.domain;

import java.util.List;
import java.util.Optional;

/** The allowed Client ID Metadata Documents. Removing one also removes its stored document and authorizations. */
public interface MetadataDocumentClientRepository {
    List<MetadataDocumentClient> list(int page, int size);
    Optional<MetadataDocumentClient> find(String url);
    MetadataDocumentClient create(MetadataDocumentClient client);
    MetadataDocumentClient update(MetadataDocumentClient client);
    void delete(String url);
    /** Whether any client may currently use a document (what discovery advertises). */
    boolean anyEnabled();
}
