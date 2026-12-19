package top.ddupan.iam.login.configuration;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import top.ddupan.iam.login.clients.domain.MetadataDocumentClient;
import top.ddupan.iam.login.clients.domain.MetadataDocumentClientRepository;
import top.ddupan.iam.login.clients.infrastructure.RegisteredClients;

/**
 * OAuth Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document-03; section numbers below refer
 * to it): a client's {@code client_id} is an https URL, and the client's metadata is the JSON document served there.
 * MCP clients identify themselves this way.
 * <p>
 * Only URLs an administrator registered and left enabled ({@link MetadataDocumentClient}) are fetched (10.8: the
 * trust policy is an allowlist); any other URL is an unknown client. Clients are public: their document must allow
 * {@code none}, and they use PKCE and see the consent page like any other public client. A fetched document is
 * stored as a registered client (marked {@link RegisteredClients#CLIENT_ID_METADATA_DOCUMENT}), so authorizations can
 * load it, and fetched again once its cache lifetime is over. Its scopes are those the registration grants and the
 * document asks for, decided at each lookup, so a narrower registration or a disabled one applies at once.
 */
public final class ClientIdMetadataDocuments {
    private ClientIdMetadataDocuments() { }

    /** 8: the authorization server metadata parameter. */
    static final String SUPPORTED = "client_id_metadata_document_supported";
    /** 10.11: the recommended limit. */
    static final int MAX_BYTES = 5 * 1024;
    /** The columns of oauth2_registered_client a document is stored in (V2__authorization_server.sql). */
    static final int MAX_NAME = 200;
    static final int MAX_REDIRECT_URIS = 1000;
    /** 6.2: bounds on the cache lifetime, and the lifetime when the response gives none. */
    static final Duration MIN_CACHE = Duration.ofMinutes(5);
    static final Duration MAX_CACHE = Duration.ofHours(24);
    static final Duration DEFAULT_CACHE = Duration.ofHours(1);
    /** After a failed fetch, the pause before the next one. */
    static final Duration RETRY = Duration.ofMinutes(1);
    /** How long past its cache lifetime a stored document still serves while its website is unavailable. */
    static final Duration MAX_STALE = Duration.ofHours(24);
    /** How long a lookup waits for a fetch: the fetch's own deadline, and a little for storing the result. */
    private static final Duration WAIT = Http.TIMEOUT.plusSeconds(1);
    /** Client setting: when the stored document is to be fetched again (ISO-8601). */
    private static final String EXPIRES_AT = "settings.client.iam.client-id-metadata-expires-at";
    /** Client setting: until when the stored document serves while its website is unavailable (ISO-8601). */
    private static final String STALE_UNTIL = "settings.client.iam.client-id-metadata-stale-until";
    /** Client setting: the document last fetched was invalid, so the client is unknown. */
    private static final String REJECTED = "settings.client.iam.client-id-metadata-rejected";
    /**
     * Client setting: the scopes the document asks for, space-separated, or {@code false} when it has no scope
     * parameter (any). Absent on documents stored before registrations, whose stored scopes are what they asked for.
     */
    private static final String ASKED = "settings.client.iam.client-id-metadata-scope";
    private static final Logger LOG = LoggerFactory.getLogger(ClientIdMetadataDocuments.class);

    /** The document could not be had this time (network, timeout, server error); a cached one stays valid (6.1). */
    public static final class Unavailable extends Exception {
        private static final long serialVersionUID = 1L;
        public Unavailable(String message) { super(message); }
    }

    /** The document was had and is unacceptable (6.1: a terminal failure). */
    public static final class Invalid extends Exception {
        private static final long serialVersionUID = 1L;
        public Invalid(String message) { super(message); }
    }

    /** The parts of a document this server uses, validated (4, 4.1, 5, 6). */
    record Document(String clientId, @Nullable String name, List<String> redirectUris, Set<AuthorizationGrantType> grantTypes,
            @Nullable Set<String> scopes) {
        private static final Set<String> SHARED_SECRET_METHODS = Set.of(ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue(),
            ClientAuthenticationMethod.CLIENT_SECRET_POST.getValue(), ClientAuthenticationMethod.CLIENT_SECRET_JWT.getValue());

        static Document parse(String clientId, String json) throws Invalid {
            Map<String, Object> metadata;
            try {
                metadata = JSONObjectUtils.parse(json);
            } catch (ParseException ex) {
                throw new Invalid("not a JSON object");
            }
            if (!clientId.equals(metadata.get("client_id"))) throw new Invalid("client_id does not match the URL");
            if (metadata.containsKey("client_secret") || metadata.containsKey("client_secret_expires_at")) {
                throw new Invalid("carries a client secret");
            }
            if (metadata.containsKey("jwks") && metadata.containsKey("jwks_uri")) throw new Invalid("has both jwks and jwks_uri");
            var method = string(metadata, "token_endpoint_auth_method");
            var methods = strings(metadata, "token_endpoint_auth_methods_supported");
            // 5: without either property the method is none, never RFC 7591's client_secret_basic default.
            if (methods == null) methods = method == null ? List.of(ClientAuthenticationMethod.NONE.getValue()) : List.of(method);
            else if (method != null && !methods.contains(method)) throw new Invalid("token_endpoint_auth_method is not among the supported ones");
            if (methods.stream().anyMatch(SHARED_SECRET_METHODS::contains)) throw new Invalid("declares a shared-secret authentication method");
            if (!methods.contains(ClientAuthenticationMethod.NONE.getValue())) throw new Invalid("does not allow authentication method none");
            var grants = new LinkedHashSet<AuthorizationGrantType>();
            for (var grant : Optional.ofNullable(strings(metadata, "grant_types")).orElse(List.of("authorization_code"))) {
                if (grant.equals(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())) grants.add(AuthorizationGrantType.AUTHORIZATION_CODE);
                if (grant.equals(AuthorizationGrantType.REFRESH_TOKEN.getValue())) grants.add(AuthorizationGrantType.REFRESH_TOKEN);
            }
            if (!grants.contains(AuthorizationGrantType.AUTHORIZATION_CODE)) throw new Invalid("does not use the authorization_code grant");
            if (!Optional.ofNullable(strings(metadata, "response_types")).orElse(List.of("code")).contains("code")) {
                throw new Invalid("does not use response type code");
            }
            var redirectUris = strings(metadata, "redirect_uris");
            if (redirectUris == null || redirectUris.isEmpty()) throw new Invalid("has no redirect_uris");
            for (var redirectUri : redirectUris) {
                if (!redirectUri(redirectUri)) {
                    throw new Invalid("redirect URI is not https or http on loopback, or has userinfo or a comma: " + redirectUri);
                }
            }
            // Stored comma-separated.
            if (String.join(",", redirectUris).length() > MAX_REDIRECT_URIS) throw new Invalid("redirect_uris too long to store");
            var name = string(metadata, "client_name");
            if (name != null && name.length() > MAX_NAME) throw new Invalid("client_name longer than " + MAX_NAME + " characters");
            var scope = string(metadata, "scope");
            return new Document(clientId, name, List.copyOf(redirectUris), Set.copyOf(grants),
                scope == null ? null : scope.isBlank() ? Set.of() : Set.copyOf(List.of(scope.trim().split("\\s+"))));
        }

        /**
         * RFC 9700 2.1 / RFC 8252 7.3: https, or http on the loopback interface. No userinfo, and no comma: the
         * framework stores redirect URIs comma-separated.
         */
        private static boolean redirectUri(String value) {
            if (value.contains(",")) return false;
            try {
                var uri = new URI(value);
                if (!uri.isAbsolute() || uri.getRawFragment() != null || uri.getRawUserInfo() != null || uri.getHost() == null) return false;
                return "https".equals(uri.getScheme()) || ("http".equals(uri.getScheme())
                    && Set.of("localhost", "127.0.0.1", "[::1]").contains(uri.getHost().toLowerCase(Locale.ROOT)));
            } catch (URISyntaxException ex) {
                return false;
            }
        }

        private static @Nullable String string(Map<String, Object> metadata, String name) throws Invalid {
            var value = metadata.get(name);
            if (value == null || value instanceof String) return (String) value;
            throw new Invalid(name + " is not a string");
        }

        private static @Nullable List<String> strings(Map<String, Object> metadata, String name) throws Invalid {
            var value = metadata.get(name);
            if (value == null) return null;
            if (!(value instanceof List<?> list)) throw new Invalid(name + " is not an array");
            var strings = new ArrayList<String>();
            for (var item : list) {
                if (!(item instanceof String string)) throw new Invalid(name + " is not an array of strings");
                strings.add(string);
            }
            return strings;
        }
    }

    /** A fetched document and how long it may be used. */
    public record Fetched(String body, Duration lifetime) { }

    /** Where documents come from: the client's web server, or a stand-in in tests. */
    public interface Fetcher {
        Fetched fetch(URI url) throws Unavailable, Invalid;
    }

    /**
     * 6 and 10.7: a GET asking for JSON, no redirects, no cookies, no proxy, at most {@link #MAX_BYTES} within
     * {@link #TIMEOUT} for the whole exchange ({@link BoundedGet}), only to addresses the guard allows (in
     * production: no special-use address, RFC 6890).
     * <p>
     * HACK: the host is resolved for the guard and again by the HTTP client, so a DNS answer that changes between
     * the two (rebinding) gets past the guard; the allowlist of exact URLs bounds this to hosts the operator chose.
     * Connecting to the checked address would close it.
     */
    record Http(HttpClient client, Predicate<InetAddress> allowed) implements Fetcher {
        static final Duration TIMEOUT = Duration.ofSeconds(5);

        static Http withoutSpecialUseAddresses() {
            return new Http(BoundedGet.client(TIMEOUT), address -> !SpecialUse.contains(address));
        }

        @Override public Fetched fetch(URI url) throws Unavailable, Invalid {
            InetAddress[] addresses;
            try {
                addresses = InetAddress.getAllByName(url.getHost());
            } catch (UnknownHostException ex) {
                throw new Unavailable("host does not resolve");
            }
            for (var address : addresses) {
                if (!allowed.test(address)) throw new Invalid("host resolves to a special-use address " + address.getHostAddress());
            }
            var request = HttpRequest.newBuilder(url).timeout(TIMEOUT).header("Accept", "application/json").GET().build();
            BoundedGet.Response response;
            try {
                response = BoundedGet.send(client, request, TIMEOUT, MAX_BYTES);
            } catch (BoundedGet.TooLarge ex) {
                throw new Invalid(ex.getMessage());
            } catch (IOException ex) {
                throw new Unavailable(ex.toString());
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new Unavailable("interrupted");
            }
            var status = response.status();
            if (status >= 500 || status == 429) throw new Unavailable("status " + status);
            if (status != 200) throw new Invalid("status " + status);
            var type = response.headers().firstValue("Content-Type").orElse("").split(";", -1)[0].trim().toLowerCase(Locale.ROOT);
            if (!type.equals("application/json") && !(type.startsWith("application/") && type.endsWith("+json"))) {
                throw new Invalid("content type " + type);
            }
            return new Fetched(response.body(), lifetime(response.headers().allValues("Cache-Control")));
        }

        /** 6.2: max-age within [MIN_CACHE, MAX_CACHE]; no-store and no-cache mean the minimum. */
        static Duration lifetime(List<String> cacheControl) {
            var lifetime = DEFAULT_CACHE;
            for (var header : cacheControl) {
                for (var directive : header.split(",", -1)) {
                    var name = directive.trim().toLowerCase(Locale.ROOT);
                    if (name.equals("no-store") || name.equals("no-cache")) return MIN_CACHE;
                    if (name.startsWith("max-age=")) {
                        try {
                            lifetime = Duration.ofSeconds(Long.parseLong(name.substring("max-age=".length()).replace("\"", "")));
                        } catch (NumberFormatException ex) {
                            lifetime = MIN_CACHE;
                        }
                    }
                }
            }
            return lifetime.compareTo(MIN_CACHE) < 0 ? MIN_CACHE : lifetime.compareTo(MAX_CACHE) > 0 ? MAX_CACHE : lifetime;
        }
    }

    /** RFC 6890 and the IANA special-purpose address registries: addresses a document must not be fetched from. */
    static final class SpecialUse {
        private SpecialUse() { }
        private static final class Block {
            private final byte[] prefix;
            private final int bits;
            Block(byte[] prefix, int bits) { this.prefix = prefix.clone(); this.bits = bits; }
        }
        private static final List<Block> BLOCKS = List.of(
            block("0.0.0.0/8"), block("10.0.0.0/8"), block("100.64.0.0/10"), block("127.0.0.0/8"), block("169.254.0.0/16"),
            block("172.16.0.0/12"), block("192.0.0.0/24"), block("192.0.2.0/24"), block("192.88.99.0/24"), block("192.168.0.0/16"),
            block("198.18.0.0/15"), block("198.51.100.0/24"), block("203.0.113.0/24"), block("224.0.0.0/4"), block("240.0.0.0/4"),
            // ::/96 holds ::, ::1 and the deprecated IPv4-compatible addresses (RFC 4291 2.5.5.1).
            block("::/96"), block("64:ff9b::/96"), block("64:ff9b:1::/48"), block("100::/64"), block("2001::/23"),
            block("2001:db8::/32"), block("2002::/16"), block("3fff::/20"), block("5f00::/16"), block("fc00::/7"),
            block("fe80::/10"), block("fec0::/10"), block("ff00::/8"));

        /** IPv4-mapped IPv6 addresses (::ffff:0:0/96) are judged as the IPv4 address they carry. */
        static boolean contains(InetAddress address) {
            var bytes = address.getAddress();
            if (bytes.length == 16 && ipv4Mapped(bytes)) bytes = Arrays.copyOfRange(bytes, 12, 16);
            var candidate = bytes;
            return BLOCKS.stream().anyMatch(block -> block.prefix.length == candidate.length && matches(block, candidate));
        }

        private static boolean ipv4Mapped(byte[] address) {
            for (int i = 0; i < 10; i++) if (address[i] != 0) return false;
            return address[10] == (byte) 0xff && address[11] == (byte) 0xff;
        }

        private static boolean matches(Block block, byte[] address) {
            for (int bit = 0; bit < block.bits; bit++) {
                int mask = 0x80 >>> (bit % 8);
                if ((block.prefix[bit / 8] & mask) != (address[bit / 8] & mask)) return false;
            }
            return true;
        }

        private static Block block(String cidr) {
            var parts = cidr.split("/", -1);
            try {
                // Literal addresses only: no name lookup.
                var prefix = InetAddress.getByName(parts[0]).getAddress();
                // An IPv4-mapped literal would come back as an IPv4 address.
                if (parts[0].contains(":") != (prefix.length == 16)) throw new IllegalStateException("Not an IPv6 block: " + cidr);
                return new Block(prefix, Integer.parseInt(parts[1]));
            } catch (UnknownHostException ex) {
                throw new IllegalStateException(ex);
            }
        }
    }

    /**
     * Registered clients, with the allowlisted Client Identifier URLs among them. A client registered by other means
     * under the same client_id takes precedence (9.2). A document is fetched when first needed and again once
     * expired; until a fresh one is had, a transient failure keeps the stored one (6.1) for at most {@link #MAX_STALE}
     * past its cache lifetime, and an invalid document, or a URL taken off the allowlist, makes the client unknown.
     * Lookups by id (from stored authorizations) are not refetched.
     * <p>
     * Lookups come from unauthenticated requests, so a URL is fetched by one request at a time ({@link SingleFlight}),
     * and not again for {@link #RETRY} after a failure of either kind. The pause is stored with the document, so all
     * replicas keep it; for a URL with no stored document yet, each replica keeps its own.
     */
    static final class Clients implements RegisteredClientRepository {
        private final RegisteredClientRepository delegate;
        private final MetadataDocumentClientRepository registrations;
        private final Fetcher fetcher;
        private final Clock clock;
        private final SingleFlight<String> fetches = new SingleFlight<>();
        /** Allowlisted URLs with no stored document whose first fetch failed: when to try again. */
        private final Map<String, Instant> firstFetchRetry = new ConcurrentHashMap<>();

        Clients(RegisteredClientRepository delegate, MetadataDocumentClientRepository registrations, Fetcher fetcher, Clock clock) {
            this.delegate = delegate; this.registrations = registrations; this.fetcher = fetcher; this.clock = clock;
        }

        @Override public void save(RegisteredClient client) { delegate.save(client); }

        @Override public @Nullable RegisteredClient findById(String id) { return delegate.findById(id); }

        @Override public @Nullable RegisteredClient findByClientId(String clientId) {
            var stored = delegate.findByClientId(clientId);
            if (stored != null && !fromDocument(stored)) return stored;
            var registration = registered(clientId).filter(MetadataDocumentClient::enabled).orElse(null);
            if (registration == null) return null;
            if (!clock.instant().isBefore(stored != null ? expiresAt(stored) : firstFetchRetry.getOrDefault(clientId, Instant.MIN))) {
                // Requests that find a refresh running answer from the stored document meanwhile, if there is one.
                fetches.refresh(clientId, () -> refresh(clientId), WAIT, stored == null ? WAIT : Duration.ZERO);
                stored = delegate.findByClientId(clientId);
                if (stored != null && !fromDocument(stored)) return stored;
            }
            return stored != null && !rejected(stored) && clock.instant().isBefore(staleUntil(stored))
                ? granted(stored, registration) : null;
        }

        /** The stored document with the scopes the registration grants now and the document asks for. */
        private static RegisteredClient granted(RegisteredClient stored, MetadataDocumentClient registration) {
            var scopes = new LinkedHashSet<>(registration.granted());
            var asked = stored.getClientSettings().getSetting(ASKED);
            if (asked instanceof String list) scopes.retainAll(list.isEmpty() ? Set.of() : Set.of(list.split(" ", -1)));
            else if (asked == null) scopes.retainAll(stored.getScopes());
            return RegisteredClient.from(stored).scopes(granted -> { granted.clear(); granted.addAll(scopes); }).build();
        }

        /**
         * The registration for exactly this client_id. The database may compare text more loosely (MySQL's default
         * collation ignores case), and a variant must neither match nor be fetched.
         */
        private Optional<MetadataDocumentClient> registered(String clientId) {
            return registrations.find(clientId).filter(registration -> registration.url().equals(clientId));
        }

        private void refresh(String clientId) {
            var stored = delegate.findByClientId(clientId);
            var now = clock.instant();
            if (stored != null && (!fromDocument(stored) || now.isBefore(expiresAt(stored)))) return;
            var registration = registered(clientId).orElse(null);
            if (registration == null) return;
            try {
                // The URL as registered, not as requested.
                var fetched = fetcher.fetch(URI.create(registration.url()));
                var expiresAt = now.plus(fetched.lifetime());
                delegate.save(register(Document.parse(registration.url(), fetched.body()), registration, stored, now, expiresAt, expiresAt.plus(MAX_STALE)));
                firstFetchRetry.remove(clientId);
            } catch (DuplicateKeyException ex) {
                LOG.debug("Client ID metadata document {} was stored by another replica first", clientId);
            } catch (Unavailable ex) {
                LOG.warn("Client ID metadata document {} is unavailable{}: {}", clientId,
                    stored == null || rejected(stored) ? "" : ", keeping the stored one", ex.getMessage());
                failed(clientId, stored, now, false);
            } catch (Invalid ex) {
                LOG.warn("Client ID metadata document {} is rejected: {}", clientId, ex.getMessage());
                failed(clientId, stored, now, true);
            }
        }

        /** The next attempt waits {@link #RETRY}; a stored document stays usable unless rejected or too stale. */
        private void failed(String clientId, @Nullable RegisteredClient stored, Instant now, boolean invalid) {
            if (stored == null) {
                firstFetchRetry.put(clientId, now.plus(RETRY));
                return;
            }
            delegate.save(RegisteredClient.from(stored).clientSettings(ClientSettings.withSettings(stored.getClientSettings().getSettings())
                .setting(EXPIRES_AT, now.plus(RETRY).toString()).setting(STALE_UNTIL, staleUntil(stored).toString())
                .setting(REJECTED, invalid || rejected(stored)).build()).build());
        }

        private static RegisteredClient register(Document document, MetadataDocumentClient registration, @Nullable RegisteredClient stored,
                Instant now, Instant expiresAt, Instant staleUntil) {
            var builder = stored != null ? RegisteredClient.from(stored)
                // One id per URL: replicas fetching the same new document write the same row.
                : RegisteredClient.withId(UUID.nameUUIDFromBytes(("client-id-metadata-document:" + document.clientId())
                    .getBytes(StandardCharsets.UTF_8)).toString()).clientId(document.clientId()).clientIdIssuedAt(now);
            // What it was granted when fetched; lookups decide afresh (granted).
            var scopes = new LinkedHashSet<>(registration.granted());
            if (document.scopes() != null) scopes.retainAll(document.scopes());
            return builder.clientName(document.name() != null && !document.name().isBlank() ? document.name()
                    : URI.create(document.clientId()).getHost())
                .clientAuthenticationMethods(methods -> { methods.clear(); methods.add(ClientAuthenticationMethod.NONE); })
                .authorizationGrantTypes(grants -> { grants.clear(); grants.addAll(document.grantTypes()); })
                .redirectUris(uris -> { uris.clear(); uris.addAll(document.redirectUris()); })
                .postLogoutRedirectUris(Set::clear)
                .scopes(granted -> { granted.clear(); granted.addAll(scopes); })
                .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(true)
                    .setting(RegisteredClients.CLIENT_ID_METADATA_DOCUMENT, true).setting(EXPIRES_AT, expiresAt.toString())
                    .setting(STALE_UNTIL, staleUntil.toString()).setting(REJECTED, false)
                    .setting(ASKED, document.scopes() == null ? false : String.join(" ", document.scopes())).build())
                // Rotated, as for every public client (PublicClients.RefreshTokens).
                .tokenSettings(TokenSettings.builder().reuseRefreshTokens(false).build())
                .build();
        }

        private static boolean fromDocument(RegisteredClient client) {
            return Boolean.TRUE.equals(client.getClientSettings().getSetting(RegisteredClients.CLIENT_ID_METADATA_DOCUMENT));
        }

        private static Instant expiresAt(RegisteredClient client) {
            var expiresAt = instant(client, EXPIRES_AT);
            return expiresAt == null ? Instant.MIN : expiresAt;
        }

        /** Documents stored before this setting existed: their cache lifetime plus {@link #MAX_STALE}. */
        private static Instant staleUntil(RegisteredClient client) {
            var staleUntil = instant(client, STALE_UNTIL);
            if (staleUntil != null) return staleUntil;
            var expiresAt = instant(client, EXPIRES_AT);
            return expiresAt == null ? Instant.MIN : expiresAt.plus(MAX_STALE);
        }

        private static boolean rejected(RegisteredClient client) {
            return Boolean.TRUE.equals(client.getClientSettings().getSetting(REJECTED));
        }

        private static @Nullable Instant instant(RegisteredClient client, String setting) {
            try {
                return client.getClientSettings().getSetting(setting) instanceof String value ? Instant.parse(value) : null;
            } catch (DateTimeParseException ex) {
                return null;
            }
        }
    }
}
