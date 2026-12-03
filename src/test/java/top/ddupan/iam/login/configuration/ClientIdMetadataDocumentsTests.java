package top.ddupan.iam.login.configuration;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import static org.assertj.core.api.Assertions.*;

/** Fetching (over real HTTP on loopback) and validating Client ID Metadata Documents. */
class ClientIdMetadataDocumentsTests {
    private static final String ID = "https://client.example.test/oauth/metadata.json";
    private static HttpServer server;

    @BeforeAll static void serve() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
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
        server.start();
    }

    @AfterAll static void stop() { server.stop(0); }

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
        return new ClientIdMetadataDocuments.Http(HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build(),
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
    }

    @Test void clientIdentifierUrls() {
        ClientIdMetadataDocuments.requireClientIdentifierUrl(ID);
        ClientIdMetadataDocuments.requireClientIdentifierUrl("https://client.example.test:8443/c?v=1");
        for (var url : List.of("http://client.example.test/c", "https://client.example.test", "https://client.example.test/",
                "https://user@client.example.test/c", "https://client.example.test/a/../c", "https://client.example.test/./c",
                "https://client.example.test/c#f", "client.example.test/c")) {
            assertThatIllegalArgumentException().as(url).isThrownBy(() -> ClientIdMetadataDocuments.requireClientIdentifierUrl(url));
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
                "{" + base + ",\"client_name\":[\"x\"]}",
                "[]", "not json")) {
            assertThatExceptionOfType(ClientIdMetadataDocuments.Invalid.class).as(json)
                .isThrownBy(() -> ClientIdMetadataDocuments.Document.parse(ID, json));
        }
    }
}
