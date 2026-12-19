package top.ddupan.iam.login.clients.domain;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * A Client ID Metadata Document an administrator allows (draft-ietf-oauth-client-id-metadata-document-03; 10.8: the
 * trust policy is this allowlist), and what its client may be granted. The document at {@code url}, which is also the
 * client_id, describes the client; the scopes it obtains are these and its permissions, narrowed to what the document
 * asks for. {@code enabled} is required for the same reason as {@link OidcClient#loginEnabled()}.
 */
public record MetadataDocumentClient(String url, Set<String> scopes, Set<String> permissions, Boolean enabled) {
    /** The client_id column's width. */
    public static final int MAX_URL = 100;
    /** Stored space-separated, in a column of this width. */
    private static final int MAX_GRANTED = 1000;

    public MetadataDocumentClient {
        requireUrl(url);
        scopes = OidcClient.requireScopes(scopes == null ? Set.of() : scopes);
        permissions = Permissions.require(permissions);
        if (enabled == null) throw new IllegalArgumentException("enabled is required");
        if (String.join(" ", granted(scopes, permissions)).length() > MAX_GRANTED) throw new IllegalArgumentException("Too many scopes");
    }

    /** Scopes and permissions together, as a registered client carries them. */
    public Set<String> granted() { return granted(scopes, permissions); }

    private static Set<String> granted(Set<String> scopes, Set<String> permissions) {
        var granted = new HashSet<>(scopes);
        granted.addAll(permissions);
        return Set.copyOf(granted);
    }

    /** 3: https, a path other than /, no userinfo, dot segments or fragment; and it fits the client_id column. */
    public static void requireUrl(String url) {
        if (url == null || url.length() > MAX_URL) throw new IllegalArgumentException("Not a Client Identifier URL of at most " + MAX_URL + " characters");
        URI uri;
        try {
            uri = new URI(url);
        } catch (URISyntaxException ex) {
            throw new IllegalArgumentException("Not a URL: " + url, ex);
        }
        var path = uri.getRawPath();
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getRawUserInfo() != null
                || uri.getRawFragment() != null || path == null || path.isEmpty() || "/".equals(path)
                || List.of(path.split("/", -1)).stream().anyMatch(segment -> segment.equals(".") || segment.equals(".."))) {
            throw new IllegalArgumentException("Not a Client Identifier URL (https, a path other than /, no userinfo, "
                + "dot segments or fragment): " + url);
        }
    }
}
