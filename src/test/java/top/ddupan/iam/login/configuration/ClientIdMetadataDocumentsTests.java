package top.ddupan.iam.login.configuration;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.IntStream;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import top.ddupan.iam.login.clients.domain.MetadataDocumentClient;
import top.ddupan.iam.login.clients.domain.MetadataDocumentClientRepository;
import static org.assertj.core.api.Assertions.*;

/** Fetching (over real HTTP on loopback) and validating Client ID Metadata Documents. */
class ClientIdMetadataDocumentsTests {
    private static final String ID = "https://client.example.test/oauth/metadata.json";
    private static HttpServer server;
    private static final CountDownLatch STOPPED = new CountDownLatch(1);

    @BeforeAll static void serve() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        respond("/ok", 200, "application/json; charset=utf-8", "max-age=600", "{\"client_id\":\"x\"}");
        respond("/typed", 200, "application/oauth-client+json", null, "{}");
        respond("/html", 200, "text/html", null, "<html></html>");
        respond("/large", 200, "application/json", null, "{\"pad\":\"" + "x".repeat(ClientIdMetadataDocuments.MAX_BYTES) + "\"}");
        respond("/down", 503, "application/json", null, "{}");
        respond("/gone", 404, "application/json", null, "{}");
        server.createContext("/moved", exchange -> {
            exchange.getResponseHeaders().add("Location", "/ok");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.createContext("/stalled", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, 100);
            var out = exchange.getResponseBody();
            out.write("{\"client_id\":".getBytes(StandardCharsets.UTF_8));
            out.flush();
            try { STOPPED.await(); } catch (InterruptedException ex) { Thread.currentThread().interrupt(); }
            exchange.close();
        });
        server.start();
    }

    @AfterAll static void stop() { STOPPED.countDown(); server.stop(0); }

    private static void respond(String path, int status, String type, String cacheControl, String body) {
        server.createContext(path, exchange -> {
            assertThat(exchange.getRequestHeaders().getFirst("Accept")).isEqualTo("application/json");
            var bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", type);
            if (cacheControl != null) exchange.getResponseHeaders().add("Cache-Control", cacheControl);
            exchange.sendResponseHeaders(status, bytes.length);
            try (var out = exchange.getResponseBody()) { out.write(bytes); }
        });
    }

    private static URI local(String path) { return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path); }

    /** The production fetcher, except that it may reach the loopback server. */
    private static ClientIdMetadataDocuments.Http loopbackAllowed() {
        return new ClientIdMetadataDocuments.Http(BoundedGet.client(ClientIdMetadataDocuments.Http.TIMEOUT),
            address -> address.isLoopbackAddress());
    }

    @Test void theProductionFetcherRefusesSpecialUseAddresses() {
        assertThatExceptionOfType(ClientIdMetadataDocuments.Invalid.class)
            .isThrownBy(() -> ClientIdMetadataDocuments.Http.withoutSpecialUseAddresses().fetch(local("/ok")))
            .withMessageContaining("special-use");
    }

    @Test void fetchesJsonWithinTheSizeLimitAndNoRedirects() throws Exception {
        var fetched = loopbackAllowed().fetch(local("/ok"));
        assertThat(fetched.body()).isEqualTo("{\"client_id\":\"x\"}");
        assertThat(fetched.lifetime()).isEqualTo(Duration.ofMinutes(10));
        assertThat(loopbackAllowed().fetch(local("/typed")).lifetime()).isEqualTo(ClientIdMetadataDocuments.DEFAULT_CACHE);
        for (var path : List.of("/html", "/large", "/moved", "/gone")) {
            assertThatExceptionOfType(ClientIdMetadataDocuments.Invalid.class).as(path).isThrownBy(() -> loopbackAllowed().fetch(local(path)));
        }
        assertThatExceptionOfType(ClientIdMetadataDocuments.Unavailable.class).isThrownBy(() -> loopbackAllowed().fetch(local("/down")));
    }

    @Test void aResponseThatStallsIsAbandonedAtTheDeadline() {
        var started = System.nanoTime();
        assertThatExceptionOfType(ClientIdMetadataDocuments.Unavailable.class).isThrownBy(() -> {
            var fetching = Executors.newVirtualThreadPerTaskExecutor().submit(() -> loopbackAllowed().fetch(local("/stalled")));
            try {
                fetching.get(ClientIdMetadataDocuments.Http.TIMEOUT.toSeconds() + 5, TimeUnit.SECONDS);
            } catch (ExecutionException ex) {
                throw ex.getCause();
            }
        });
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(ClientIdMetadataDocuments.Http.TIMEOUT.plusSeconds(2));
    }

    @Test void cacheLifetimesAreBounded() {
        var lifetime = (java.util.function.Function<String, Duration>) header -> ClientIdMetadataDocuments.Http.lifetime(List.of(header));
        assertThat(lifetime.apply("max-age=10")).isEqualTo(ClientIdMetadataDocuments.MIN_CACHE);
        assertThat(lifetime.apply("public, max-age=31536000")).isEqualTo(ClientIdMetadataDocuments.MAX_CACHE);
        assertThat(lifetime.apply("no-store")).isEqualTo(ClientIdMetadataDocuments.MIN_CACHE);
    }

    @Test void specialUseAddressesAreRecognised() throws Exception {
        for (var address : List.of("10.1.2.3", "172.20.0.1", "192.168.10.5", "100.64.0.1", "127.0.0.1", "169.254.169.254", "0.0.0.0",
                "224.0.0.1", "::1", "fd00::1", "fe80::1", "64:ff9b::a00:1", "2001:db8::1")) {
            assertThat(ClientIdMetadataDocuments.SpecialUse.contains(InetAddress.getByName(address))).as(address).isTrue();
        }
        for (var address : List.of("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111")) {
            assertThat(ClientIdMetadataDocuments.SpecialUse.contains(InetAddress.getByName(address))).as(address).isFalse();
        }
        // IPv6 forms of IPv4 addresses (getByName would return these as Inet4Address), and deprecated site-local.
        for (var address : List.of(ipv6("::ffff:7f00:1"), ipv6("::ffff:a00:1"), ipv6("::ffff:a9fe:a9fe"), ipv6("::7f00:1"), ipv6("::a00:1"),
                ipv6("::808:808"), ipv6("fec0::1"))) {
            assertThat(ClientIdMetadataDocuments.SpecialUse.contains(address)).as(address.getHostAddress()).isTrue();
        }
        assertThat(ClientIdMetadataDocuments.SpecialUse.contains(ipv6("::ffff:808:808"))).as("IPv4-mapped 8.8.8.8").isFalse();
    }

    /** An Inet6Address as written, even for IPv4-mapped forms that name resolution turns into IPv4. */
    private static InetAddress ipv6(String literal) throws Exception {
        var bytes = InetAddress.getByName(literal).getAddress();
        if (bytes.length == 4) {
            var mapped = new byte[16];
            mapped[10] = (byte) 0xff;
            mapped[11] = (byte) 0xff;
            System.arraycopy(bytes, 0, mapped, 12, 4);
            bytes = mapped;
        }
        return java.net.Inet6Address.getByAddress(null, bytes, -1);
    }

    @Test void clientIdentifierUrls() {
        MetadataDocumentClient.requireUrl(ID);
        MetadataDocumentClient.requireUrl("https://client.example.test:8443/c?v=1");
        for (var url : List.of("http://client.example.test/c", "https://client.example.test", "https://client.example.test/",
                "https://user@client.example.test/c", "https://client.example.test/a/../c", "https://client.example.test/./c",
                "https://client.example.test/c#f", "client.example.test/c",
                // Stored as client_id, at most 100 characters.
                "https://client.example.test/" + "c".repeat(73))) {
            assertThatIllegalArgumentException().as(url).isThrownBy(() -> MetadataDocumentClient.requireUrl(url));
        }
    }

    @Test void aDocumentDescribesAPublicClient() throws Exception {
        var document = ClientIdMetadataDocuments.Document.parse(ID, """
            {"client_id":"%s","client_name":"Agent","redirect_uris":["http://127.0.0.1/cb","https://client.example.test/cb"],
             "grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:device_code"],
             "token_endpoint_auth_methods_supported":["private_key_jwt","none"],"jwks_uri":"https://client.example.test/jwks",
             "scope":"openid offline_access"}
            """.formatted(ID));
        assertThat(document.name()).isEqualTo("Agent");
        assertThat(document.grantTypes()).as("only what this server supports for these clients")
            .containsExactlyInAnyOrder(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN);
        assertThat(document.scopes()).isEqualTo(Set.of("openid", "offline_access"));
        assertThat(ClientIdMetadataDocuments.Document.parse(ID, "{\"client_id\":\"" + ID + "\",\"redirect_uris\":[\"http://localhost/cb\"],"
            + "\"scope\":\"openid openid\"}").scopes()).isEqualTo(Set.of("openid"));
        // Without any authentication property the method is none (5).
        assertThat(ClientIdMetadataDocuments.Document.parse(ID, "{\"client_id\":\"" + ID + "\",\"redirect_uris\":[\"http://localhost/cb\"]}")
            .grantTypes()).containsExactly(AuthorizationGrantType.AUTHORIZATION_CODE);
    }

    @Test void documentsThatCannotDescribeOneAreRejected() {
        var base = "\"client_id\":\"" + ID + "\",\"redirect_uris\":[\"http://127.0.0.1/cb\"]";
        for (var json : List.of(
                "{\"client_id\":\"https://client.example.test/other\",\"redirect_uris\":[\"http://127.0.0.1/cb\"]}",
                "{" + base + ",\"client_secret\":\"s\"}",
                "{" + base + ",\"token_endpoint_auth_method\":\"client_secret_basic\"}",
                "{" + base + ",\"token_endpoint_auth_methods_supported\":[\"none\",\"client_secret_post\"]}",
                "{" + base + ",\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\"],\"jwks_uri\":\"https://client.example.test/k\"}",
                "{" + base + ",\"token_endpoint_auth_method\":\"none\",\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\"]}",
                "{" + base + ",\"jwks\":{\"keys\":[]},\"jwks_uri\":\"https://client.example.test/k\"}",
                "{" + base + ",\"grant_types\":[\"client_credentials\"]}",
                "{" + base + ",\"response_types\":[\"token\"]}",
                "{\"client_id\":\"" + ID + "\"}",
                "{\"client_id\":\"" + ID + "\",\"redirect_uris\":[\"http://client.example.test/cb\"]}",
                "{\"client_id\":\"" + ID + "\",\"redirect_uris\":[\"https://client.example.test/cb#f\"]}",
                // Stored comma-separated by the framework.
                "{\"client_id\":\"" + ID + "\",\"redirect_uris\":[\"http://127.0.0.1/cb?a=1,https://elsewhere.example.test/cb\"]}",
                "{\"client_id\":\"" + ID + "\",\"redirect_uris\":[\"https://user@client.example.test/cb\"]}",
                "{" + base + ",\"client_name\":[\"x\"]}",
                // What a registered client can store.
                "{" + base + ",\"client_name\":\"" + "n".repeat(201) + "\"}",
                "{\"client_id\":\"" + ID + "\",\"redirect_uris\":[\"https://client.example.test/" + "r".repeat(500) + "\",\"https://client.example.test/"
                    + "s".repeat(500) + "\"]}",
                "[]", "not json")) {
            assertThatExceptionOfType(ClientIdMetadataDocuments.Invalid.class).as(json)
                .isThrownBy(() -> ClientIdMetadataDocuments.Document.parse(ID, json));
        }
    }

    // Lookups are unauthenticated, so they must not turn into one fetch each.
    @Test void concurrentLookupsOfANewDocumentFetchItOnce() throws Exception {
        var fetches = new AtomicInteger();
        var release = new CountDownLatch(1);
        var clients = clients(url -> {
            fetches.incrementAndGet();
            try {
                if (!release.await(5, TimeUnit.SECONDS)) throw new ClientIdMetadataDocuments.Unavailable("never released");
            } catch (InterruptedException ex) {
                throw new ClientIdMetadataDocuments.Unavailable("interrupted");
            }
            return new ClientIdMetadataDocuments.Fetched(DOCUMENT, Duration.ofHours(1));
        }, new TestClock());
        try (var threads = Executors.newVirtualThreadPerTaskExecutor()) {
            var lookups = IntStream.range(0, 4).mapToObj(i -> threads.submit(() -> clients.findByClientId(ID))).toList();
            Thread.sleep(300);
            release.countDown();
            for (var lookup : lookups) assertThat(lookup.get(5, TimeUnit.SECONDS)).isNotNull();
        }
        assertThat(fetches).hasValue(1);
    }

    @Test void afterAFailedFetchTheWebsiteIsAskedAgainOnlyAfterAPause() {
        var clock = new TestClock();
        var fetches = new AtomicInteger();
        var website = new AtomicReference<ClientIdMetadataDocuments.Fetcher>(
            url -> new ClientIdMetadataDocuments.Fetched(DOCUMENT, Duration.ofHours(1)));
        var clients = clients(url -> { fetches.incrementAndGet(); return website.get().fetch(url); }, clock);
        assertThat(clients.findByClientId(ID)).isNotNull();

        // Unavailable: the stored document is kept, and not fetched again until the pause is over.
        website.set(url -> { throw new ClientIdMetadataDocuments.Unavailable("down"); });
        clock.advance(Duration.ofHours(1));
        assertThat(clients.findByClientId(ID)).isNotNull();
        assertThat(clients.findByClientId(ID)).isNotNull();
        assertThat(fetches).hasValue(2);
        clock.advance(ClientIdMetadataDocuments.RETRY);
        assertThat(clients.findByClientId(ID)).isNotNull();
        assertThat(fetches).hasValue(3);

        // Invalid: unknown at once, and that answer is kept for the pause too.
        website.set(url -> new ClientIdMetadataDocuments.Fetched("{}", Duration.ofHours(1)));
        clock.advance(ClientIdMetadataDocuments.RETRY);
        assertThat(clients.findByClientId(ID)).isNull();
        assertThat(clients.findByClientId(ID)).isNull();
        assertThat(fetches).hasValue(4);
        // Still invalid while the website is down.
        website.set(url -> { throw new ClientIdMetadataDocuments.Unavailable("down"); });
        clock.advance(ClientIdMetadataDocuments.RETRY);
        assertThat(clients.findByClientId(ID)).isNull();
        website.set(url -> new ClientIdMetadataDocuments.Fetched(DOCUMENT, Duration.ofHours(1)));
        clock.advance(ClientIdMetadataDocuments.RETRY);
        assertThat(clients.findByClientId(ID)).isNotNull();
        assertThat(fetches).hasValue(6);
    }

    @Test void aStoredDocumentOutlivesItsCacheLifetimeOnlyForALimitedTime() {
        var clock = new TestClock();
        var up = new AtomicBoolean(true);
        var clients = clients(url -> {
            if (!up.get()) throw new ClientIdMetadataDocuments.Unavailable("down");
            return new ClientIdMetadataDocuments.Fetched(DOCUMENT, Duration.ofHours(1));
        }, clock);
        assertThat(clients.findByClientId(ID)).isNotNull();
        up.set(false);
        clock.advance(Duration.ofHours(1).plus(ClientIdMetadataDocuments.MAX_STALE).minusMinutes(1));
        assertThat(clients.findByClientId(ID)).isNotNull();
        clock.advance(Duration.ofMinutes(2));
        assertThat(clients.findByClientId(ID)).isNull();
    }

    @Test void aFirstFetchThatFailsIsNotRetriedAtOnce() {
        var fetches = new AtomicInteger();
        var clock = new TestClock();
        var clients = clients(url -> { fetches.incrementAndGet(); throw new ClientIdMetadataDocuments.Unavailable("down"); }, clock);
        assertThat(clients.findByClientId(ID)).isNull();
        assertThat(clients.findByClientId(ID)).isNull();
        assertThat(fetches).hasValue(1);
        clock.advance(ClientIdMetadataDocuments.RETRY);
        assertThat(clients.findByClientId(ID)).isNull();
        assertThat(fetches).hasValue(2);
    }

    // Replicas fetching the same new document at once write the same row; all but one find it written.
    @Test void aDocumentAnotherReplicaStoredFirstIsUsed() {
        var stored = new InMemoryRegisteredClientRepository(RegisteredClient.withId("unrelated").clientId("unrelated")
            .clientSecret("{noop}x").authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).build());
        var otherReplica = new AtomicBoolean(true);
        var repository = new org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository() {
            @Override public void save(RegisteredClient client) {
                stored.save(client);
                if (otherReplica.getAndSet(false)) throw new org.springframework.dao.DuplicateKeyException("written by another replica");
            }
            @Override public RegisteredClient findById(String id) { return stored.findById(id); }
            @Override public RegisteredClient findByClientId(String clientId) { return stored.findByClientId(clientId); }
        };
        var clients = new ClientIdMetadataDocuments.Clients(repository, registered(),
            url -> new ClientIdMetadataDocuments.Fetched(DOCUMENT, Duration.ofHours(1)), new TestClock());
        assertThat(clients.findByClientId(ID)).isNotNull();
    }

    private static final String DOCUMENT = "{\"client_id\":\"" + ID + "\",\"redirect_uris\":[\"http://127.0.0.1/cb\"]}";

    private static ClientIdMetadataDocuments.Clients clients(ClientIdMetadataDocuments.Fetcher fetcher, Clock clock) {
        var unrelated = RegisteredClient.withId("unrelated").clientId("unrelated").clientSecret("{noop}x")
            .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).build();
        return new ClientIdMetadataDocuments.Clients(new InMemoryRegisteredClientRepository(unrelated), registered(), fetcher, clock);
    }

    /** {@link #ID} registered for openid. */
    private static MetadataDocumentClientRepository registered() {
        var registration = new MetadataDocumentClient(ID, Set.of("openid"), Set.of(), true);
        return new MetadataDocumentClientRepository() {
            @Override public List<MetadataDocumentClient> list(int page, int size) { return List.of(registration); }
            @Override public Optional<MetadataDocumentClient> find(String url) { return Optional.of(registration).filter(r -> r.url().equals(url)); }
            @Override public MetadataDocumentClient create(MetadataDocumentClient client) { throw new UnsupportedOperationException(); }
            @Override public MetadataDocumentClient update(MetadataDocumentClient client) { throw new UnsupportedOperationException(); }
            @Override public void delete(String url) { throw new UnsupportedOperationException(); }
            @Override public boolean anyEnabled() { return true; }
        };
    }

    private static final class TestClock extends Clock {
        private volatile Instant now = Instant.parse("2026-12-01T00:00:00Z");
        void advance(Duration duration) { now = now.plus(duration); }
        @Override public Instant instant() { return now; }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
    }
}
