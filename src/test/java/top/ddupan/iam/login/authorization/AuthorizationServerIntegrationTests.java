package top.ddupan.iam.login.authorization;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.jwk.RSAKey;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.hamcrest.Matchers;
import org.jooq.DSLContext;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.micrometer.metrics.test.autoconfigure.AutoConfigureMetrics;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.core.convert.ConversionService;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutableCredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCose;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialType;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.springframework.web.util.UriComponentsBuilder;
import org.testcontainers.containers.JdbcDatabaseContainer;
import top.ddupan.iam.login.TestDatabase;
import org.yaml.snakeyaml.Yaml;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;
import top.ddupan.iam.login.authentication.domain.User;
import top.ddupan.iam.login.authentication.infrastructure.totp.Totp;
import top.ddupan.iam.login.authentication.infrastructure.totp.TotpCode;
import top.ddupan.iam.login.authentication.interfaces.web.ErrorPages;
import top.ddupan.iam.login.authentication.interfaces.web.PageRenderer;
import top.ddupan.iam.login.authorization.infrastructure.persistence.Subjects;
import top.ddupan.iam.login.configuration.ClientIdMetadataDocuments;
import top.ddupan.iam.login.configuration.ExpiredAuthorizations;
import top.ddupan.iam.login.support.AdDirectoryFixture;
import top.ddupan.iam.login.support.SessionRoundTrip;
import top.ddupan.iam.login.support.SigningKeyFixture;
import top.ddupan.iam.login.clients.infrastructure.RegisteredClients;
import top.ddupan.iam.login.support.SpiffeFixture;
import static org.assertj.core.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import static top.ddupan.iam.login.persistence.schema.Tables.OAUTH2_AUTHORIZATION;
import static top.ddupan.iam.login.persistence.schema.Tables.OAUTH2_REGISTERED_CLIENT;
import static top.ddupan.iam.login.persistence.schema.Tables.RETIRED_REFRESH_TOKENS;
import static top.ddupan.iam.login.persistence.schema.Tables.SPRING_SESSION;
import static top.ddupan.iam.login.persistence.schema.Tables.SUBJECTS;
import static top.ddupan.iam.login.persistence.schema.Tables.TOTP_CREDENTIALS;
import static top.ddupan.iam.login.persistence.schema.Tables.USER_CREDENTIALS;

/** Spike: the in-process authorization server against simulated AD and a disposable database. */
// Container sessions: MockMvc hands sessions over as MockHttpSession, which Spring Session's cookie-based
// filter would ignore. What the database store must hold is checked by SessionRoundTrip.
@SpringBootTest(properties = {"spring.autoconfigure.exclude=org.springframework.boot.session.jdbc.autoconfigure.JdbcSessionAutoConfiguration", "iam.ad.enabled=true", "iam.ad.domain=example.test", "spring.ldap.base=dc=example,dc=test",
    "spring.datasource.hikari.maximum-pool-size=3",
    "iam.webauthn.enabled=true", "iam.webauthn.rp-id=localhost", "iam.webauthn.origin=https://localhost", "iam.totp.key=Zml4dHVyZS1vbmx5LXRvdHAta2V5LTMyLWJ5dGVzISE=",
    "iam.authorization-server.enabled=true", "iam.authorization-server.issuer=https://localhost",
    "iam.authorization-server.resources[0]=https://mcp.example.test/mcp", "iam.authorization-server.resources[1]=https://other.example.test",
    "iam.authorization-server.client-id-metadata-documents[0]=" + AuthorizationServerIntegrationTests.AGENT,
    "iam.authorization-server.client-id-metadata-documents[1]=" + AuthorizationServerIntegrationTests.BROKEN_AGENT,
    "iam.authorization-server.client-id-metadata-documents[2]=" + AuthorizationServerIntegrationTests.CLAUDE_CODE,
    "management.otlp.metrics.export.enabled=false",
    "iam.clients.admin-groups[0]=gitea-admins", "iam.clients.admin-clients[0]=admin-cli",
    "iam.clients.spiffe.issuer=" + SpiffeFixture.ISSUER, "iam.clients.spiffe.admin-ids[0]=spiffe://example.test/ci/terraform"})
@AutoConfigureMockMvc
@AutoConfigureMetrics
@ExtendWith(OutputCaptureExtension.class)
class AuthorizationServerIntegrationTests {
    static class Fixtures {
        static final AdDirectoryFixture DIRECTORY = new AdDirectoryFixture();
        static final JdbcDatabaseContainer<?> DATABASE = TestDatabase.container();
        static { DATABASE.start(); }
        static final Path ACTIVE_KEY = SigningKeyFixture.write();
        static final Path PREVIOUS_KEY = SigningKeyFixture.write();
        static final SpiffeFixture SPIRE = new SpiffeFixture();
    }
    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry r) {
        r.add("spring.ldap.urls", () -> Fixtures.DIRECTORY.url());
        r.add("spring.ldap.username", () -> AdDirectoryFixture.SERVICE_USER);
        r.add("spring.ldap.password", () -> AdDirectoryFixture.SERVICE_PASSWORD);
        r.add("spring.datasource.url", () -> Fixtures.DATABASE.getJdbcUrl());
        r.add("spring.datasource.username", () -> Fixtures.DATABASE.getUsername());
        r.add("spring.datasource.password", () -> Fixtures.DATABASE.getPassword());
        r.add("iam.authorization-server.signing-keys[0]", () -> "file:" + Fixtures.ACTIVE_KEY);
        r.add("iam.authorization-server.signing-keys[1]", () -> "file:" + Fixtures.PREVIOUS_KEY);
        r.add("iam.clients.spiffe.jwk-set-uri", () -> Fixtures.SPIRE.jwkSetUri());
        // One property source for the whole list entry: Boot does not merge an indexed list across sources.
        r.add("iam.spiffe.trust-domains[0].name", () -> "example.test");
        r.add("iam.spiffe.trust-domains[0].bundle-endpoint", () -> Fixtures.SPIRE.bundleEndpoint());
    }
    static final String AGENT = "https://agent.example.test/oauth/client.json";
    static final String BROKEN_AGENT = "https://broken.example.test/client.json";
    static final String CLAUDE_CODE = "https://claude.ai/oauth/claude-code-client-metadata";
    /** The client websites: what each Client Identifier URL serves now, and how often it was fetched. */
    static final Map<String, ClientIdMetadataDocuments.Fetcher> WEBSITES = new ConcurrentHashMap<>();
    static final Map<String, Integer> FETCHES = new ConcurrentHashMap<>();

    @TestConfiguration static class ClientWebsites {
        // The real fetcher refuses anything but public addresses, and these hosts do not exist; its HTTP behaviour
        // is tested in ClientIdMetadataDocumentsTests.
        @Bean @Primary ClientIdMetadataDocuments.Fetcher clientWebsites() {
            return url -> {
                FETCHES.merge(url.toString(), 1, Integer::sum);
                var website = WEBSITES.get(url.toString());
                if (website == null) throw new ClientIdMetadataDocuments.Unavailable("no such host");
                return website.fetch(url);
            };
        }
    }
    private static ClientIdMetadataDocuments.Fetcher serves(String json) {
        return url -> new ClientIdMetadataDocuments.Fetched(json, Duration.ofHours(1));
    }

    @AfterAll static void close() { Fixtures.DIRECTORY.close(); Fixtures.DATABASE.stop(); Fixtures.SPIRE.close(); }

    private static final String CALLBACK = "https://rp.example/cb";
    /** The issuer as it appears, URL-encoded, among the parameters of a redirect to the client. */
    private static final String ISSUER = "https%3A%2F%2Flocalhost";
    @Autowired MockMvc mvc;
    @Autowired RegisteredClientRepository clients;
    @Autowired DSLContext db;
    @Autowired Subjects subjects;

    @BeforeEach void client() {
        // alice's subject was carried over from the previous issuer, as the migration inserts it.
        db.insertInto(SUBJECTS).set(SUBJECTS.SUBJECT, "human:existing-subject").set(SUBJECTS.AUTHORITY, "example.test")
            .set(SUBJECTS.DIRECTORY_ID, "00112233-4455-6677-8899-aabbccddeeff").onConflictDoNothing().execute();
        if (clients.findByClientId("spike-rp") != null) return;
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId("spike-rp")
            .clientSecret("{noop}spike-secret").clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
            .redirectUri(CALLBACK).scope("openid").scope("profile").scope("groups").scope("offline_access")
            .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build())
            // The framework reuses refresh tokens by default; rotation must be set per client.
            .tokenSettings(TokenSettings.builder()
                .reuseRefreshTokens(false).build())
            .build());
    }

    // Overall health includes Boot's LDAP check, which must reach the configured AD (here the fixture)
    // over LDAPS, not some auto-configured default.
    @Test void overallHealthIsUpAgainstTheConfiguredDirectory() throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk()).andExpect(jsonPath("status").value("UP"));
    }

    @Test void prometheusIsScrapedWithoutCredentialsAndNothingElseUnderActuatorIsOpen() throws Exception {
        mvc.perform(get("/actuator/prometheus")).andExpect(status().isOk());
        mvc.perform(get("/actuator")).andExpect(status().isForbidden());
    }

    // Interrupted authorization request (saved request), both factors, CSRF token, prompt=login marker:
    // everything this flow leaves in the session must be storable in the database session store.
    @Test void sessionContentsOfALoginRoundTripThroughTheSessionStore(
            @Autowired @Qualifier("springSessionConversionService") ConversionService store) throws Exception {
        var session = new MockHttpSession();
        mvc.perform(get(URI.create(authorize(verifier()))).session(session).with(https()).accept(MediaType.TEXT_HTML))
            .andExpect(status().is3xxRedirection());
        mvc.perform(get("/signin").session(session).with(https())).andExpect(status().isOk());
        password(session);
        secondFactor(session);
        location(session, authorize(verifier(), Map.of("prompt", "login")));
        SessionRoundTrip.assertStorable(session, store);
    }

    // Our consent page replaces the framework's: it needs the full MFA, its CSP lets the decision redirect to the
    // client's callback origin, "allow" with only openid issues a code, and "deny" answers access_denied.
    @Test void consentPageShowsTheRequestAndHandsTheDecisionBackToTheFramework(CapturedOutput output) throws Exception {
        if (clients.findByClientId("consent-rp") == null) {
            clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId("consent-rp").clientName("Consent RP")
                .clientSecret("{noop}consent-secret").clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri("https://consent.example/cb")
                .scope("openid").scope("groups")
                .clientSettings(ClientSettings.builder().requireProofKey(false).requireAuthorizationConsent(true).build()).build());
        }
        var request = UriComponentsBuilder.fromPath("/oauth2/authorize").queryParam("response_type", "code")
            .queryParam("client_id", "consent-rp").queryParam("redirect_uri", "https://consent.example/cb")
            .queryParam("scope", "openid groups").queryParam("state", "rp-state").encode().build().toUriString();
        // Deny first: an allow is remembered, and the next request skips the page.
        for (var decision : List.of("deny", "allow")) {
            var session = login(); secondFactor(session);
            var consentPage = location(session, request);
            assertThat(URI.create(consentPage).getPath()).isEqualTo("/signin/consent");
            var page = mvc.perform(get(URI.create(consentPage)).with(https()).session(session)).andExpect(status().isOk())
                .andExpect(header().string("Content-Security-Policy", Matchers.containsString("form-action 'self' https://consent.example")))
                .andReturn().getResponse().getContentAsString();
            assertThat(page).contains("\"clientName\":\"Consent RP\"", "\"scopes\":[\"openid\",\"groups\"]");
            var post = post("/oauth2/authorize").with(https()).session(session)
                .param("client_id", "consent-rp")
                // query() keeps values URL-encoded; the browser's form gets the decoded state.
                .param("state", URLDecoder.decode(query(consentPage).get("state"), StandardCharsets.UTF_8));
            if (decision.equals("allow")) post = post.param("decision", "allow").param("scope", "openid").param("scope", "groups");
            var redirect = mvc.perform(post).andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
            assertThat(redirect).startsWith("https://consent.example/cb");
            if (decision.equals("allow")) assertThat(query(redirect)).containsKey("code").containsEntry("state", "rp-state");
            else assertThat(query(redirect)).containsEntry("error", "access_denied").doesNotContainKey("code");
        }
        assertThat(output.getOut()).contains("consent action=deny client=consent-rp user=alice scopes= address=127.0.0.1",
            "consent action=grant client=consent-rp user=alice scopes=groups,openid address=127.0.0.1");
        // Without the full MFA the page is not served.
        mvc.perform(get("/signin/consent").with(https()).session(login())
                .param("client_id", "consent-rp").param("state", "x").param("scope", "openid"))
            .andExpect(status().is3xxRedirection());
    }

    // A loopback callback may use any port, so the consent decision may redirect to any port there; elsewhere only
    // the registered origin.
    @Test void consentPageAllowsTheDecisionToReachEveryRegisteredCallback() throws Exception {
        var clientId = "callbacks-" + UUID.randomUUID();
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId)
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("http://localhost/callback").redirectUri("http://127.0.0.1/cb").redirectUri("http://[::1]/cb")
            .redirectUri("https://exact.example:8443/cb").redirectUri("https://default-port.example/cb").scope("openid")
            .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(true).build()).build());
        var session = login(); secondFactor(session);
        var csp = mvc.perform(get("/signin/consent").with(https()).session(session)
                .param("client_id", clientId).param("state", "x").param("scope", "openid"))
            .andExpect(status().isOk()).andReturn().getResponse().getHeader("Content-Security-Policy");
        assertThat(formAction(csp)).containsExactlyInAnyOrder("'self'", "http://localhost:*", "http://127.0.0.1:*", "http://[::1]:*",
            "https://exact.example:8443", "https://default-port.example");
    }

    // Only scheme, host and port of a callback become a source expression; the rest of the policy stays as it is.
    @Test void consentPageSourcesAreBuiltFromSchemeHostAndPortOnly() throws Exception {
        var clientId = "sources-" + UUID.randomUUID();
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId)
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("https://a%3B%20frame-ancestors%20*%3B@rp.example/cb").redirectUri("https://under_score.example/cb")
            .scope("openid")
            .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(true).build()).build());
        var session = login(); secondFactor(session);
        var csp = mvc.perform(get("/signin/consent").with(https()).session(session)
                .param("client_id", clientId).param("state", "x").param("scope", "openid"))
            .andExpect(status().isOk()).andReturn().getResponse().getHeader("Content-Security-Policy");
        assertThat(formAction(csp)).containsExactly("'self'", "https://rp.example");
        assertThat(csp).isEqualTo(PageRenderer.CONTENT_SECURITY_POLICY.replace("form-action 'self'", "form-action 'self' https://rp.example"));
    }

    private static List<String> formAction(String csp) {
        return Arrays.stream(csp.split(";")).map(String::strip).filter(d -> d.startsWith("form-action "))
            .flatMap(d -> Arrays.stream(d.substring("form-action ".length()).split(" "))).toList();
    }

    // Refusals that run ahead of the framework's providers must hold at the endpoint, not only in isolation.
    @Test void aClientDisabledForLoginGetsNoRefreshAndNoDeviceCode() throws Exception {
        var clientId = "disabled-app-" + UUID.randomUUID();
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId)
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
            .authorizationGrantType(AuthorizationGrantType.DEVICE_CODE)
            .redirectUri("http://127.0.0.1/cb").scope("openid").scope("offline_access")
            .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build())
            .tokenSettings(TokenSettings.builder().reuseRefreshTokens(false).build()).build());
        var session = login(); secondFactor(session);
        var verifier = verifier();
        var callback = location(session, publicAuthorize(clientId, verifier, Map.of()));
        var refresh = (String) json(publicToken(clientId, query(callback).get("code"), verifier, null)
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("refresh_token");
        var registered = clients.findByClientId(clientId);
        clients.save(RegisteredClient.from(registered).clientSettings(ClientSettings.withSettings(registered.getClientSettings().getSettings())
            .setting(RegisteredClients.LOGIN_ENABLED, false).build()).build());
        mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "refresh_token").param("client_id", clientId)
                .param("refresh_token", refresh))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("unauthorized_client"));
        mvc.perform(post("/oauth2/device_authorization").with(https()).param("client_id", clientId).param("scope", "openid"))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("unauthorized_client"));
        mvc.perform(post("/oauth2/device_authorization").with(https()).param("client_id", clientId).param("scope", "offline_access"))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("unauthorized_client"));
    }

    // /signin/device signs the user in first, but the verification endpoint itself is only "authenticated":
    // a password-only session posting there directly must be denied.
    @Test void deviceVerificationNeedsBothFactors() throws Exception {
        var clientId = "device-mfa-" + UUID.randomUUID();
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId)
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).authorizationGrantType(AuthorizationGrantType.DEVICE_CODE)
            .scope("offline_access").clientSettings(ClientSettings.builder().requireAuthorizationConsent(false).build()).build());
        var device = json(mvc.perform(post("/oauth2/device_authorization").with(https()).param("client_id", clientId)
                .param("scope", "offline_access")).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        mvc.perform(get("/oauth2/device_verification?user_code=" + device.get("user_code")).with(https()).session(login()))
            .andExpect(redirectedUrl("/signin/device?result=denied"));
        mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
                .param("device_code", (String) device.get("device_code")).param("client_id", clientId))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("authorization_pending"));
    }

    // As at the authorization endpoint: anything but "allow" denies, whatever was consented before.
    @Test void denyingADeviceIsADenialEvenWithEarlierConsent(@Autowired OAuth2AuthorizationConsentService consents) throws Exception {
        var client = deviceClient();
        var session = login(); secondFactor(session);
        var allowed = deviceCode(client, "openid offline_access");
        assertThat(deviceDecision(session, client, allowed, "openid offline_access", true)).isEqualTo("/signin/device?result=done");
        var principal = ((SecurityContext) session.getAttribute("SPRING_SECURITY_CONTEXT")).getAuthentication().getName();
        assertThat(consents.findById(client.getId(), principal)).isNotNull();
        var denied = deviceCode(client, "openid offline_access groups");
        assertThat(deviceDecision(session, client, denied, "openid offline_access groups", false)).isEqualTo("/signin/device?result=denied");
        deviceToken(client, denied).andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("access_denied"));
        assertThat(consents.findById(client.getId(), principal)).isNull();
    }

    // RFC 8628 5.4: the user confirms each device on the consent page; entering the code alone approves nothing.
    @Test void everyDeviceNeedsTheUsersConsent() throws Exception {
        var client = deviceClient();
        var session = login(); secondFactor(session);
        var first = deviceCode(client, "openid offline_access");
        assertThat(deviceDecision(session, client, first, "openid offline_access", true)).isEqualTo("/signin/device?result=done");
        var second = deviceCode(client, "openid offline_access");
        var location = mvc.perform(get("/oauth2/device_verification?user_code=" + second.get("user_code")).with(https()).session(session))
            .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        assertThat(URI.create(location).getPath()).isEqualTo("/signin/consent");
        deviceToken(client, second).andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("authorization_pending"));
    }

    private RegisteredClient deviceClient() {
        var client = RegisteredClient.withId(UUID.randomUUID().toString()).clientId("device-consent-" + UUID.randomUUID())
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).authorizationGrantType(AuthorizationGrantType.DEVICE_CODE)
            .scope("openid").scope("offline_access").scope("groups")
            .clientSettings(ClientSettings.builder().requireAuthorizationConsent(true).build()).build();
        clients.save(client);
        return client;
    }
    private Map<String, Object> deviceCode(RegisteredClient client, String scope) throws Exception {
        return json(mvc.perform(post("/oauth2/device_authorization").with(https()).param("client_id", client.getClientId())
                .param("scope", scope)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }
    /** Enters the user code, which must show the consent page, and allows all requested scopes or denies. */
    private String deviceDecision(MockHttpSession session, RegisteredClient client, Map<String, Object> device, String scope,
            boolean allow) throws Exception {
        var userCode = (String) device.get("user_code");
        var consentPage = mvc.perform(get("/oauth2/device_verification?user_code=" + userCode).with(https()).session(session))
            .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        assertThat(URI.create(consentPage).getPath()).isEqualTo("/signin/consent");
        var post = post("/oauth2/device_verification").with(https()).session(session).param("client_id", client.getClientId())
            .param("state", URLDecoder.decode(query(consentPage).get("state"), StandardCharsets.UTF_8)).param("user_code", userCode);
        if (allow) post = post.param("decision", "allow").param("scope", scope.split(" "));
        return mvc.perform(post).andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
    }
    private ResultActions deviceToken(RegisteredClient client, Map<String, Object> device) throws Exception {
        return mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
            .param("device_code", (String) device.get("device_code")).param("client_id", client.getClientId()));
    }

    private static String publicAuthorize(String clientId, String verifier, Map<String, String> extra) throws Exception {
        return publicAuthorize(clientId, "http://127.0.0.1/cb", verifier, extra);
    }
    private static String publicAuthorize(String clientId, String redirectUri, String verifier, Map<String, String> extra)
            throws Exception {
        var challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        var builder = UriComponentsBuilder.fromPath("/oauth2/authorize").queryParam("response_type", "code")
            .queryParam("client_id", clientId).queryParam("redirect_uri", redirectUri)
            .queryParam("scope", "openid offline_access").queryParam("state", "s")
            .queryParam("code_challenge", challenge).queryParam("code_challenge_method", "S256");
        extra.forEach(builder::queryParam);
        return builder.encode().build().toUriString();
    }
    private ResultActions publicToken(String clientId, String code, String verifier, String resource) throws Exception {
        return publicToken(clientId, "http://127.0.0.1/cb", code, verifier, resource);
    }
    private ResultActions publicToken(String clientId, String redirectUri, String code, String verifier, String resource)
            throws Exception {
        var request = post("/oauth2/token").with(https()).param("grant_type", "authorization_code").param("client_id", clientId)
            .param("code", code).param("redirect_uri", redirectUri).param("code_verifier", verifier);
        if (resource != null) request = request.param("resource", resource);
        return mvc.perform(request);
    }

    // The framework adds back the scopes consented earlier even when nothing was submitted; a denial must not
    // turn into a code for those.
    @Test void denyingAWiderRequestIsADenialEvenWithEarlierConsent() throws Exception {
        var clientId = "deny-rp-" + UUID.randomUUID();
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId).clientName("Deny RP")
            .clientSecret("{noop}deny-secret").clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri("https://deny.example/cb")
            .scope("openid").scope("groups").scope("profile")
            .clientSettings(ClientSettings.builder().requireProofKey(false).requireAuthorizationConsent(true).build()).build());
        var session = login(); secondFactor(session);
        var allowed = decide(session, clientId, "https://deny.example/cb", "openid groups", true);
        assertThat(query(allowed)).containsKey("code");
        var denied = decide(session, clientId, "https://deny.example/cb", "openid groups profile", false);
        assertThat(query(denied)).containsEntry("error", "access_denied").doesNotContainKey("code");
    }

    /** Requests authorization, which must show the consent page, and allows all requested scopes or denies. */
    private String decide(MockHttpSession session, String clientId, String callback, String scope, boolean allow,
            Map<String, String> extra) throws Exception {
        var consentPage = location(session, authorizeUri(clientId, callback, scope, extra));
        assertThat(URI.create(consentPage).getPath()).isEqualTo("/signin/consent");
        var post = post("/oauth2/authorize").with(https()).session(session).param("client_id", clientId)
            .param("state", URLDecoder.decode(query(consentPage).get("state"), StandardCharsets.UTF_8));
        if (allow) post = post.param("decision", "allow");
        if (allow && !scope.isEmpty()) post = post.param("scope", scope.split(" "));
        return mvc.perform(post).andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
    }
    /** An authorization request without PKCE; an empty scope leaves the parameter out. */
    private static String authorizeUri(String clientId, String callback, String scope, Map<String, String> extra) {
        var builder = UriComponentsBuilder.fromPath("/oauth2/authorize").queryParam("response_type", "code")
            .queryParam("client_id", clientId).queryParam("redirect_uri", callback).queryParam("state", "rp-state");
        if (!scope.isEmpty()) builder.queryParam("scope", scope);
        extra.forEach(builder::queryParam);
        return builder.encode().build().toUriString();
    }
    private String decide(MockHttpSession session, String clientId, String callback, String scope, boolean allow) throws Exception {
        return decide(session, clientId, callback, scope, allow, Map.of());
    }

    // RFC 8707 as MCP clients use it: one configured resource, named in the authorization request and again at the
    // token endpoint; the access token is for that resource alone, and consent is remembered per resource.
    @Test void accessTokensAreRestrictedToTheRequestedResource() throws Exception {
        var clientId = "resource-app-" + UUID.randomUUID();
        // https: an earlier approval stands only for a callback that proves the client (RFC 8252 8.6).
        var callback = "https://resource-app.example/cb";
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId).clientName("Resource App")
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
            .redirectUri(callback).scope("openid").scope("offline_access")
            .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(true).build())
            .tokenSettings(TokenSettings.builder().reuseRefreshTokens(false).build()).build());
        var mcp = "https://mcp.example.test/mcp";
        var session = login(); secondFactor(session);

        // Scheme and host are case-insensitive; the configured spelling is the audience.
        var verifier = verifier();
        var consentPage = location(session, publicAuthorize(clientId, callback, verifier, Map.of("resource", "https://MCP.example.test/mcp")));
        assertThat(URI.create(consentPage).getPath()).as("a new resource needs consent").isEqualTo("/signin/consent");
        mvc.perform(get(URI.create(consentPage)).with(https()).session(session)).andExpect(status().isOk())
            .andExpect(content().string(Matchers.containsString("\"resource\":\"https://MCP.example.test/mcp\"")));
        var redirect = mvc.perform(post("/oauth2/authorize").with(https()).session(session).param("client_id", clientId)
                .param("state", URLDecoder.decode(query(consentPage).get("state"), StandardCharsets.UTF_8))
                .param("decision", "allow").param("scope", "openid", "offline_access"))
            .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        var tokens = json(publicToken(clientId, callback, query(redirect).get("code"), verifier, mcp)
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(audience((String) tokens.get("access_token"))).containsExactly(mcp);
        assertThat(audience((String) tokens.get("id_token"))).as("the ID token stays the client's").containsExactly(clientId);

        // A refresh without a resource stays with the granted one; another resource is not granted.
        var refreshed = json(mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "refresh_token")
                .param("client_id", clientId).param("refresh_token", (String) tokens.get("refresh_token")))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(audience((String) refreshed.get("access_token"))).containsExactly(mcp);
        mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "refresh_token").param("client_id", clientId)
                .param("refresh_token", (String) refreshed.get("refresh_token")).param("resource", "https://other.example.test"))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_target"));

        // Consented: the same resource goes straight to a code, but the token request may not switch resources.
        verifier = verifier();
        redirect = location(session, publicAuthorize(clientId, callback, verifier, Map.of("resource", mcp)));
        assertThat(query(redirect)).containsKey("code");
        publicToken(clientId, callback, query(redirect).get("code"), verifier, "https://other.example.test")
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_target"));
        // Without a resource the token is the client's, as before.
        verifier = verifier();
        redirect = location(session, publicAuthorize(clientId, callback, verifier, Map.of()));
        assertThat(audience((String) json(publicToken(clientId, callback, query(redirect).get("code"), verifier, null)
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("access_token"))).containsExactly(clientId);

        // Consent covers a client and a resource together (draft-ietf-oauth-client-id-metadata-document-03 10.12).
        assertThat(URI.create(location(session, publicAuthorize(clientId, callback, verifier(), Map.of("resource", "https://other.example.test"))))
            .getPath()).isEqualTo("/signin/consent");
        // Unknown, malformed or several resources: invalid_target, sent to the verified redirect URI.
        for (var resource : List.of("https://unknown.example.test/mcp", "https://mcp.example.test/mcp#f", "mcp.example.test")) {
            assertThat(query(location(session, publicAuthorize(clientId, callback, verifier(), Map.of("resource", resource)))))
                .containsEntry("error", "invalid_target").doesNotContainKey("code");
        }
        var both = publicAuthorize(clientId, callback, verifier(), Map.of("resource", mcp)) + "&resource=https%3A%2F%2Fother.example.test";
        assertThat(query(location(session, both))).containsEntry("error", "invalid_target");
    }

    // Grants without resource support refuse the parameter instead of issuing a token for another audience.
    @Test void grantsWithoutResourceSupportRefuseTheParameter() throws Exception {
        var clientId = "resource-device-" + UUID.randomUUID();
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId)
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).authorizationGrantType(AuthorizationGrantType.DEVICE_CODE)
            .scope("openid").clientSettings(ClientSettings.builder().requireAuthorizationConsent(true).build()).build());
        mvc.perform(post("/oauth2/device_authorization").with(https()).param("client_id", clientId).param("scope", "openid")
                .param("resource", "https://mcp.example.test/mcp"))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_target"));
        var machine = "resource-machine-" + UUID.randomUUID();
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(machine).clientSecret("{noop}machine-secret")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).scope("api").build());
        mvc.perform(post("/oauth2/token").with(https()).with(httpBasic(machine, "machine-secret"))
                .param("grant_type", "client_credentials").param("scope", "api")).andExpect(status().isOk());
        mvc.perform(post("/oauth2/token").with(https()).with(httpBasic(machine, "machine-secret"))
                .param("grant_type", "client_credentials").param("scope", "api").param("resource", "https://mcp.example.test/mcp"))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_target"));
    }

    // RFC 8707 clients may name only the resource, with no scope: "allow" approves that resource, "deny" refuses it.
    @Test void aRequestForAResourceAloneIsDecidedByTheUser() throws Exception {
        var clientId = confidentialClient(true, "openid");
        var mcp = "https://mcp.example.test/mcp";
        var session = login(); secondFactor(session);
        var approved = decide(session, clientId, CONFIDENTIAL_CALLBACK, "", true, Map.of("resource", mcp));
        assertThat(query(approved)).containsKey("code");
        var tokens = json(mvc.perform(post("/oauth2/token").with(https()).with(httpBasic(clientId, clientId))
                .param("grant_type", "authorization_code").param("code", query(approved).get("code"))
                .param("redirect_uri", CONFIDENTIAL_CALLBACK).param("resource", mcp))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(audience((String) tokens.get("access_token"))).containsExactly(mcp);
        assertThat(query(location(session, authorizeUri(clientId, CONFIDENTIAL_CALLBACK, "", Map.of("resource", mcp)))))
            .as("remembered").containsKey("code");
        var denied = decide(session, clientId, CONFIDENTIAL_CALLBACK, "", false, Map.of("resource", "https://other.example.test"));
        assertThat(query(denied)).containsEntry("error", "access_denied").doesNotContainKey("code");
    }

    // Only "allow" approves: a decision that does not say so is a denial, whatever scopes it carries.
    @Test void scopesSubmittedWithoutAllowAreADenial() throws Exception {
        var clientId = confidentialClient(true, "openid", "groups");
        var session = login(); secondFactor(session);
        var consentPage = location(session, authorizeUri(clientId, CONFIDENTIAL_CALLBACK, "openid groups", Map.of()));
        var redirect = mvc.perform(post("/oauth2/authorize").with(https()).session(session).param("client_id", clientId)
                .param("state", URLDecoder.decode(query(consentPage).get("state"), StandardCharsets.UTF_8))
                .param("scope", "openid", "groups"))
            .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        assertThat(query(redirect)).containsEntry("error", "access_denied").doesNotContainKey("code");
    }

    // Consent pairs each scope with the resource it was given for, not with every resource consented to.
    @Test void aScopeConsentedForOneResourceIsAskedForAnother() throws Exception {
        var clientId = confidentialClient(true, "openid", "groups", "profile");
        var mcp = "https://mcp.example.test/mcp";
        var other = "https://other.example.test";
        var session = login(); secondFactor(session);
        assertThat(query(decide(session, clientId, CONFIDENTIAL_CALLBACK, "openid groups", true, Map.of("resource", mcp)))).containsKey("code");
        assertThat(query(decide(session, clientId, CONFIDENTIAL_CALLBACK, "openid profile", true, Map.of("resource", other)))).containsKey("code");
        assertThat(query(location(session, authorizeUri(clientId, CONFIDENTIAL_CALLBACK, "openid groups", Map.of("resource", mcp)))))
            .containsKey("code");
        assertThat(URI.create(location(session, authorizeUri(clientId, CONFIDENTIAL_CALLBACK, "openid profile", Map.of("resource", mcp))))
            .getPath()).isEqualTo("/signin/consent");
    }

    // OIDC Core 11: a refresh token only with offline_access granted, for the code and the device grant alike.
    @Test void aRefreshTokenComesOnlyWithOfflineAccess() throws Exception {
        var clientId = confidentialClient(false, "openid", "offline_access");
        var session = login(); secondFactor(session);
        for (var scope : List.of("openid", "openid offline_access")) {
            var redirect = location(session, authorizeUri(clientId, CONFIDENTIAL_CALLBACK, scope, Map.of()));
            var tokens = json(mvc.perform(post("/oauth2/token").with(https()).with(httpBasic(clientId, clientId))
                    .param("grant_type", "authorization_code").param("code", query(redirect).get("code"))
                    .param("redirect_uri", CONFIDENTIAL_CALLBACK))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
            assertThat(tokens.containsKey("refresh_token")).as(scope).isEqualTo(scope.contains("offline_access"));
        }
        var device = RegisteredClient.withId(UUID.randomUUID().toString()).clientId("device-offline-" + UUID.randomUUID())
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).authorizationGrantType(AuthorizationGrantType.DEVICE_CODE)
            .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN).scope("openid").scope("offline_access")
            .clientSettings(ClientSettings.builder().requireAuthorizationConsent(true).build())
            .tokenSettings(TokenSettings.builder().reuseRefreshTokens(false).build()).build();
        clients.save(device);
        for (var scope : List.of("openid", "openid offline_access")) {
            var code = deviceCode(device, scope);
            assertThat(deviceDecision(session, device, code, scope, true)).isEqualTo("/signin/device?result=done");
            var tokens = json(deviceToken(device, code).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
            assertThat(tokens.containsKey("refresh_token")).as("device " + scope).isEqualTo(scope.contains("offline_access"));
        }
    }

    // RFC 8414 metadata is what MCP and CIMD clients read; it describes the same server as OIDC discovery.
    @Test void bothDiscoveryDocumentsAdvertisePublicClientsAndTheScopes() throws Exception {
        for (var path : List.of("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")) {
            mvc.perform(get(path).with(https()))
                .andExpect(jsonPath("token_endpoint_auth_methods_supported", Matchers.hasItem("none")))
                .andExpect(jsonPath("scopes_supported", Matchers.containsInAnyOrder("openid", "profile", "email", "groups", "offline_access")));
        }
    }

    private static final String CONFIDENTIAL_CALLBACK = "https://confidential.example/cb";

    /** A client whose secret is its client_id, no PKCE, the code grant and refresh, and the scopes given. */
    private String confidentialClient(boolean consent, String... scopes) {
        var clientId = "confidential-" + UUID.randomUUID();
        var client = RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId).clientName("Confidential")
            .clientSecret("{noop}" + clientId).clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
            .redirectUri(CONFIDENTIAL_CALLBACK).scopes(all -> all.addAll(List.of(scopes)))
            .clientSettings(ClientSettings.builder().requireProofKey(false).requireAuthorizationConsent(consent).build())
            .tokenSettings(TokenSettings.builder().reuseRefreshTokens(false).build()).build();
        clients.save(client);
        return clientId;
    }

    /** aud as a list: a single audience may be written as a plain string. */
    private static List<Object> audience(String jwt) {
        var aud = claims(jwt).get("aud");
        return aud instanceof List<?> list ? List.copyOf(list) : List.of(aud);
    }

    // An MCP client known only by its Client ID Metadata Document: fetched once, shown with its host on the consent
    // page, a public client with PKCE that gets tokens for the resource it names.
    @Test void anAllowlistedClientIdMetadataDocumentIsAClient() throws Exception {
        WEBSITES.put(AGENT, serves("""
            {"client_id":"%s","client_name":"Agent","redirect_uris":["http://127.0.0.1/cb"],
             "grant_types":["authorization_code","refresh_token"],"token_endpoint_auth_method":"none"}
            """.formatted(AGENT)));
        for (var path : List.of("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")) {
            mvc.perform(get(path).with(https())).andExpect(jsonPath("client_id_metadata_document_supported").value(true));
        }
        var session = login(); secondFactor(session);
        assertThat(query(location(session, authorizeUri(AGENT, "http://127.0.0.1/cb", "openid", Map.of()))))
            .as("PKCE is required").containsEntry("error", "invalid_request").doesNotContainKey("code");
        var verifier = verifier();
        var consentPage = location(session, publicAuthorize(AGENT, verifier, Map.of("resource", "https://mcp.example.test/mcp")));
        assertThat(URI.create(consentPage).getPath()).isEqualTo("/signin/consent");
        mvc.perform(get(URI.create(consentPage)).with(https()).session(session)).andExpect(status().isOk())
            .andExpect(content().string(Matchers.containsString("\"clientHost\":\"agent.example.test\"")))
            .andExpect(content().string(Matchers.containsString("\"clientName\":\"Agent\"")));
        var callback = mvc.perform(post("/oauth2/authorize").with(https()).session(session).param("client_id", AGENT)
                .param("state", URLDecoder.decode(query(consentPage).get("state"), StandardCharsets.UTF_8))
                .param("decision", "allow").param("scope", "openid", "offline_access"))
            .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        assertThat(query(callback)).containsKey("code").containsEntry("iss", ISSUER);
        var tokens = json(publicToken(AGENT, query(callback).get("code"), verifier, "https://mcp.example.test/mcp")
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(audience((String) tokens.get("access_token"))).containsExactly("https://mcp.example.test/mcp");
        assertThat(claims((String) tokens.get("access_token"))).containsEntry("client_id", AGENT);
        var refreshed = json(mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "refresh_token")
                .param("client_id", AGENT).param("refresh_token", (String) tokens.get("refresh_token")))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(refreshed.get("refresh_token")).isNotNull().isNotEqualTo(tokens.get("refresh_token"));
        assertThat(FETCHES.get(AGENT)).as("cached between requests").isEqualTo(1);

        // Once expired, a website that is down keeps the stored document (6.1) and is not asked again at once; one
        // serving a bad document does not.
        expire(AGENT);
        WEBSITES.put(AGENT, url -> { throw new ClientIdMetadataDocuments.Unavailable("down"); });
        for (var attempt = 0; attempt < 2; attempt++) {
            assertThat(URI.create(location(session, publicAuthorize(AGENT, verifier(), Map.of("resource", "https://mcp.example.test/mcp"))))
                .getPath()).isEqualTo("/signin/consent");
        }
        assertThat(FETCHES.get(AGENT)).isEqualTo(2);
        expire(AGENT);
        WEBSITES.put(AGENT, serves("{\"client_id\":\"https://agent.example.test/other.json\",\"redirect_uris\":[\"http://127.0.0.1/cb\"]}"));
        mvc.perform(get(URI.create(publicAuthorize(AGENT, verifier(), Map.of()))).with(https()).session(session).accept(MediaType.TEXT_HTML))
            .andExpect(status().isBadRequest());
        mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "refresh_token")
                .param("client_id", AGENT).param("refresh_token", (String) refreshed.get("refresh_token")))
            .andExpect(status().isUnauthorized()).andExpect(jsonPath("error").value("invalid_client"));
    }

    /**
     * Administrators allow Client ID Metadata Documents through the API, with what each may be granted; the
     * document only describes the client. Narrowing or disabling takes effect at once, without fetching again.
     */
    @Test void metadataDocumentClientsAreRegisteredThroughTheApi() throws Exception {
        var url = "https://registered.example.test/client.json";
        var admin = token(List.of("iam-login"), List.of("gitea-admins"));
        WEBSITES.put(url, serves("""
            {"client_id":"%s","client_name":"Registered","redirect_uris":["http://127.0.0.1/cb"],
             "grant_types":["authorization_code","refresh_token"],"scope":"openid email offline_access iam.users.read"}
            """.formatted(url)));
        var session = login(); secondFactor(session);
        mvc.perform(get(URI.create(publicAuthorize(url, verifier(), Map.of()))).with(https()).session(session).accept(MediaType.TEXT_HTML))
            .andExpect(status().isBadRequest());
        assertThat(FETCHES).as("not registered: never fetched").doesNotContainKey(url);

        var body = json(Map.of("url", url, "scopes", List.of("openid", "email", "offline_access"), "permissions", List.of("iam.users.read"),
            "enabled", true));
        mvc.perform(post("/api/iam/metadata-document-clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isCreated()).andExpect(jsonPath("url").value(url));
        mvc.perform(post("/api/iam/metadata-document-clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isConflict());
        // Not a Client Identifier URL, the issuer's own identity or a resource (10.1), or a permission among the scopes.
        for (var invalid : List.of(
                Map.of("url", "http://insecure.example.test/client.json", "enabled", true),
                Map.of("url", "https://localhost/", "enabled", true),
                Map.of("url", "https://mcp.example.test/mcp", "enabled", true),
                Map.of("url", "https://other.example.test/client.json", "scopes", List.of("iam.users.read"), "enabled", true),
                Map.of("url", "https://other.example.test/client.json"))) {
            mvc.perform(post("/api/iam/metadata-document-clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON)
                .content(json(invalid))).andExpect(status().isBadRequest());
        }
        mvc.perform(get("/api/iam/metadata-document-clients").param("url", url).with(https()).with(admin))
            .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1))
            .andExpect(jsonPath("$[0].scopes", Matchers.containsInAnyOrder("openid", "email", "offline_access")))
            .andExpect(jsonPath("$[0].permissions", Matchers.contains("iam.users.read")));
        // What the deployment listed before the API existed was imported, with the scopes it had then.
        mvc.perform(get("/api/iam/metadata-document-clients").param("url", AGENT).with(https()).with(admin))
            .andExpect(jsonPath("$[0].scopes", Matchers.containsInAnyOrder("openid", "profile", "email", "groups", "offline_access")))
            .andExpect(jsonPath("$[0].enabled").value(true));
        mvc.perform(get("/api/iam/metadata-document-clients").with(https()).with(token(List.of("iam-login"), List.of("staff"))))
            .andExpect(status().isForbidden());

        // Exactly that URL, however the database compares text (MySQL ignores case): a variant is not fetched.
        var variant = "https://registered.example.test/CLIENT.json";
        WEBSITES.put(variant, serves("{\"client_id\":\"" + variant + "\",\"redirect_uris\":[\"http://127.0.0.1/cb\"]}"));
        mvc.perform(get(URI.create(publicAuthorize(variant, verifier(), Map.of()))).with(https()).session(session).accept(MediaType.TEXT_HTML))
            .andExpect(status().isBadRequest());
        assertThat(FETCHES).doesNotContainKey(variant);

        // Granted: what the registration allows and the document asks for.
        assertThat(clients.findByClientId(url).getScopes()).containsExactlyInAnyOrder("openid", "email", "offline_access", "iam.users.read");
        assertThat(URI.create(location(session, publicAuthorize(url, verifier(), Map.of()))).getPath()).isEqualTo("/signin/consent");
        assertThat(FETCHES.get(url)).isEqualTo(1);

        replaceRegistration(url, Map.of("url", url, "scopes", List.of("openid"), "enabled", true)).andExpect(status().isOk());
        assertThat(clients.findByClientId(url).getScopes()).containsExactly("openid");
        replaceRegistration(url, Map.of("url", url, "scopes", List.of("openid", "email", "profile"), "enabled", true)).andExpect(status().isOk());
        assertThat(clients.findByClientId(url).getScopes()).as("the document never asked for profile").containsExactlyInAnyOrder("openid", "email");
        replaceRegistration(url, Map.of("url", url, "scopes", List.of("openid"), "enabled", false)).andExpect(status().isOk());
        assertThat(clients.findByClientId(url)).isNull();
        replaceRegistration(url, Map.of("url", url, "scopes", List.of("openid"), "enabled", true)).andExpect(status().isOk());
        assertThat(clients.findByClientId(url)).isNotNull();
        assertThat(FETCHES.get(url)).as("none of this fetched the document again").isEqualTo(1);
        replaceRegistration("https://unknown.example.test/client.json", Map.of("url", "https://unknown.example.test/client.json", "enabled", true))
            .andExpect(status().isNotFound());
        replaceRegistration(url, Map.of("url", AGENT, "enabled", true)).andExpect(status().isBadRequest());

        mvc.perform(delete("/api/iam/metadata-document-clients").param("url", url).with(https()).with(admin)).andExpect(status().isNoContent());
        assertThat(clients.findByClientId(url)).isNull();
        assertThat(db.fetchCount(OAUTH2_REGISTERED_CLIENT, OAUTH2_REGISTERED_CLIENT.CLIENT_ID.eq(url))).as("the stored document goes too").isZero();
        mvc.perform(get("/api/iam/metadata-document-clients").param("url", url).with(https()).with(admin))
            .andExpect(jsonPath("$.length()").value(0));
        mvc.perform(delete("/api/iam/metadata-document-clients").param("url", url).with(https()).with(admin)).andExpect(status().isNotFound());
    }

    private ResultActions replaceRegistration(String url, Map<String, ?> registration) throws Exception {
        return mvc.perform(put("/api/iam/metadata-document-clients").param("url", url).with(https())
            .with(token(List.of("iam-login"), List.of("gitea-admins"))).contentType(MediaType.APPLICATION_JSON).content(json(registration)));
    }

    /** Makes the stored document due for fetching again, as if its cache lifetime (or a pause after a failure) were over. */
    private void expire(String clientId) {
        var stored = clients.findByClientId(clientId);
        clients.save(RegisteredClient.from(stored).clientSettings(ClientSettings.withSettings(stored.getClientSettings().getSettings())
            .setting("settings.client.iam.client-id-metadata-expires-at", Instant.now().minusSeconds(1).toString()).build()).build());
    }

    // RFC 9700 2.1: only the port of a localhost redirect URI may vary. Claude Code registers
    // http://localhost/callback in its document (as served 2026-12-03) and listens on an ephemeral port.
    @Test void aLocalhostRedirectUriMayUseAnyPort() throws Exception {
        WEBSITES.put(CLAUDE_CODE, serves("""
            {"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code",
             "client_uri":"https://claude.ai","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],
             "grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}
            """));
        var session = login(); secondFactor(session);
        var verifier = verifier();
        var redirectUri = "http://localhost:54321/callback";
        var consentPage = location(session, publicAuthorize(CLAUDE_CODE, redirectUri, verifier,
            Map.of("resource", "https://mcp.example.test/mcp")));
        assertThat(URI.create(consentPage).getPath()).isEqualTo("/signin/consent");
        var callback = mvc.perform(post("/oauth2/authorize").with(https()).session(session).param("client_id", CLAUDE_CODE)
                .param("state", URLDecoder.decode(query(consentPage).get("state"), StandardCharsets.UTF_8))
                .param("decision", "allow").param("scope", "openid", "offline_access"))
            .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        assertThat(callback).startsWith(redirectUri + "?");
        var tokens = json(publicToken(CLAUDE_CODE, redirectUri, query(callback).get("code"), verifier, "https://mcp.example.test/mcp")
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(audience((String) tokens.get("access_token"))).containsExactly("https://mcp.example.test/mcp");

        for (var other : List.of("http://localhost:54321/other", "http://localhost.example.test:54321/callback",
                "https://localhost:54321/callback", "http://localhost:54321/callback?x=1")) {
            mvc.perform(get(URI.create(publicAuthorize(CLAUDE_CODE, other, verifier(), Map.of()))).with(https()).session(session)
                .accept(MediaType.TEXT_HTML)).andExpect(status().isBadRequest());
        }
        // A registered port is exact.
        var clientId = "fixed-port-" + UUID.randomUUID();
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId)
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("http://localhost:8080/cb").scope("openid").scope("offline_access")
            .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build()).build());
        assertThat(query(location(session, publicAuthorize(clientId, "http://localhost:8080/cb", verifier(), Map.of()))))
            .containsKey("code");
        mvc.perform(get(URI.create(publicAuthorize(clientId, "http://localhost:9090/cb", verifier(), Map.of()))).with(https())
            .session(session).accept(MediaType.TEXT_HTML)).andExpect(status().isBadRequest());
    }

    // RFC 8252 8.6: a public client whose callback is not https cannot prove it is the application the user approved
    // before, so every authorization asks the user (openid alone included), and prompt=none gets consent_required.
    @Test void publicClientsWithALoopbackCallbackAreAskedEveryTime() throws Exception {
        WEBSITES.put(CLAUDE_CODE, serves("""
            {"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code",
             "redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}
            """));
        var session = login(); secondFactor(session);
        var loopback = "http://localhost:54321/callback";
        for (var round = 0; round < 2; round++) {
            assertThat(query(decide(session, CLAUDE_CODE, loopback, "openid offline_access", true, pkce(verifier()))))
                .containsKey("code");
        }
        var openidOnly = UriComponentsBuilder.fromUriString(publicAuthorize(CLAUDE_CODE, loopback, verifier(), Map.of()))
            .replaceQueryParam("scope", "openid").build().toUriString();
        assertThat(URI.create(location(session, openidOnly)).getPath()).isEqualTo("/signin/consent");
        var none = location(session, publicAuthorize(CLAUDE_CODE, loopback, verifier(), Map.of("prompt", "none")));
        assertThat(none).startsWith(loopback + "?");
        assertThat(query(none)).containsEntry("error", "consent_required").containsEntry("iss", ISSUER).doesNotContainKey("code");
        // PKCE is what binds the code to the client that asked for it.
        var withoutPkce = UriComponentsBuilder.fromUriString(publicAuthorize(CLAUDE_CODE, loopback, verifier(), Map.of()))
            .replaceQueryParam("code_challenge").replaceQueryParam("code_challenge_method").build().toUriString();
        assertThat(query(location(session, withoutPkce))).containsEntry("error", "invalid_request").doesNotContainKey("code");

        // The same public client returning to an https callback: an earlier approval stands.
        var clientId = "native-app-" + UUID.randomUUID();
        clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId)
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("https://native.example/cb").redirectUri("http://127.0.0.1/cb").scope("openid").scope("offline_access")
            .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(true).build()).build());
        assertThat(query(decide(session, clientId, "https://native.example/cb", "openid offline_access", true, pkce(verifier()))))
            .containsKey("code");
        assertThat(query(location(session, publicAuthorize(clientId, "https://native.example/cb", verifier(), Map.of()))))
            .containsKey("code");
        assertThat(URI.create(location(session, publicAuthorize(clientId, verifier(), Map.of()))).getPath())
            .isEqualTo("/signin/consent");
    }

    private static Map<String, String> pkce(String verifier) throws Exception {
        return Map.of("code_challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII))), "code_challenge_method", "S256");
    }

    // Unlisted URLs are never fetched; a listed one serving a document that cannot be a public client is no client.
    // Neither gets a redirect: the client is unknown, so nothing is sent to its redirect URI (6.1).
    @Test void otherClientIdMetadataDocumentsAreUnknownClients() throws Exception {
        var unlisted = "https://elsewhere.example.test/client.json";
        WEBSITES.put(unlisted, serves("{\"client_id\":\"" + unlisted + "\",\"redirect_uris\":[\"http://127.0.0.1/cb\"]}"));
        WEBSITES.put(BROKEN_AGENT, serves("{\"client_id\":\"" + BROKEN_AGENT + "\",\"redirect_uris\":[\"http://127.0.0.1/cb\"],"
            + "\"token_endpoint_auth_method\":\"client_secret_basic\"}"));
        var session = login(); secondFactor(session);
        for (var clientId : List.of(unlisted, BROKEN_AGENT)) {
            mvc.perform(get(URI.create(publicAuthorize(clientId, verifier(), Map.of()))).with(https()).session(session)
                .accept(MediaType.TEXT_HTML)).andExpect(status().isBadRequest());
        }
        assertThat(FETCHES).doesNotContainKey(unlisted);
        assertThat(clients.findByClientId(BROKEN_AGENT)).isNull();
    }

    @Test void noCodeIsIssuedUntilBothFactorsAreFresh() throws Exception {
        var verifier = verifier();
        mvc.perform(get(URI.create(authorize(verifier))).with(https()).accept(MediaType.TEXT_HTML))
            .andExpect(status().is3xxRedirection()).andExpect(redirectedUrl("/signin"));
        var session = login();
        var passwordOnly = mvc.perform(get(URI.create(authorize(verifier))).with(https()).session(session).accept(MediaType.TEXT_HTML))
            .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        assertThat(passwordOnly).startsWith("/signin/mfa").doesNotContain("code=");
        secondFactor(session);
        // The interrupted request is resumed after the passkey step.
        var resumed = mvc.perform(get("/signin/complete").with(https()).session(session))
            .andExpect(status().isSeeOther()).andReturn().getResponse().getHeader("Location");
        assertThat(resumed).contains("/oauth2/authorize").contains("client_id=spike-rp");
        assertThat(code(session, verifier)).isNotBlank();
    }

    @Test void oneSignInOpensApplicationsForTheSsoLifetimeButNotTheAccountPage() throws Exception {
        var session = login(); secondFactor(session, Instant.now().minusSeconds(3600));
        assertThat(query(location(session, authorize(verifier())))).containsKey("code");
        assertThat(location(session, "/account")).startsWith("/signin");

        var expired = login(); secondFactor(expired, Instant.now().minusSeconds(13 * 3600));
        assertThat(location(expired, authorize(verifier()))).startsWith("/signin").doesNotContain("code=");
    }

    @Test void aSessionSignedInWithAPasskeyAloneOpensApplications() throws Exception {
        var session = login();
        var context = (SecurityContext) session.getAttribute("SPRING_SECURITY_CONTEXT");
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(context.getAuthentication().getPrincipal(), null,
            List.of(FactorGrantedAuthority.withAuthority("FACTOR_WEBAUTHN").issuedAt(Instant.now().minusSeconds(3600)).build())));
        assertThat(query(location(session, authorize(verifier())))).containsKey("code");
    }

    @Test void aPasswordChangedAfterSignInSendsTheBrowserToSignInAgainAndThenResumes() throws Exception {
        var session = login(); secondFactor(session, Instant.now().minusSeconds(3600));
        try {
            Fixtures.DIRECTORY.passwordChanged(Instant.now().minusSeconds(600));
            var request = authorize(verifier());
            // The framework's missing-factor redirect; the page reads only "error".
            assertThat(location(session, request)).startsWith("/signin?factor.type=password");
            // Signing in again with the (new) password is enough: the second factor is still within the lifetime.
            password(session);
            assertThat(query(location(session, request))).containsKey("code");
        } finally {
            Fixtures.DIRECTORY.passwordChanged(Instant.EPOCH);
        }
    }

    @Test void refreshStopsOnceThePasswordChangesAfterTheSignIn() throws Exception {
        var session = login(); secondFactor(session, Instant.now().minusSeconds(3600));
        var tokens = offlineTokens(session);
        try {
            Fixtures.DIRECTORY.passwordChanged(Instant.now().minusSeconds(7200));
            var refreshed = json(refresh(tokens).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
            Fixtures.DIRECTORY.passwordChanged(Instant.now().minusSeconds(600));
            refresh(refreshed).andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_grant"));
        } finally {
            Fixtures.DIRECTORY.passwordChanged(Instant.EPOCH);
        }
    }

    @Test void refreshStopsOnceAnAdministratorResetsTheSecondFactors() throws Exception {
        var session = login(); secondFactor(session);
        var tokens = offlineTokens(session);
        mvc.perform(delete("/api/iam/users/alice/second-factors").with(https()).with(token(List.of("iam-login"), List.of("gitea-admins"))))
            .andExpect(status().isNoContent());
        refresh(tokens).andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_grant"));
    }

    @Test void signingOutOfAnApplicationWhoseGrantWasRevokedEndsAtSignIn() throws Exception {
        var session = login(); secondFactor(session);
        var idToken = (String) offlineTokens(session).get("id_token");
        mvc.perform(delete("/api/iam/users/alice/second-factors").with(https()).with(token(List.of("iam-login"), List.of("gitea-admins"))))
            .andExpect(status().isNoContent());
        mvc.perform(get("/connect/logout?id_token_hint=" + idToken).with(https()))
            .andExpect(status().is3xxRedirection()).andExpect(redirectedUrl("/signin"));
        var signedIn = login(); secondFactor(signedIn);
        mvc.perform(get("/connect/logout?id_token_hint=" + idToken).with(https()).session(signedIn))
            .andExpect(status().isBadRequest());
    }

    @Test void refreshStopsOnceTheAccountRemovesASecondFactor(@Autowired PublicKeyCredentialUserEntityRepository users,
            @Autowired UserCredentialRepository credentials) throws Exception {
        var session = login(); secondFactor(session);
        var tokens = offlineTokens(session);
        mvc.perform(post("/webauthn/register/options").session(session).with(https()).with(csrf())).andExpect(status().isOk());
        var owner = ((SecurityContext) session.getAttribute("SPRING_SECURITY_CONTEXT")).getAuthentication().getName();
        var passkey = passkey(credentials, users.findByUsername(owner).getId());
        db.insertInto(TOTP_CREDENTIALS).set(TOTP_CREDENTIALS.OWNER, owner).set(TOTP_CREDENTIALS.SECRET, new byte[]{1})
            .set(TOTP_CREDENTIALS.LAST_STEP, 0L).execute();
        try {
            mvc.perform(delete("/account/passkeys/" + passkey).session(session).with(https()).with(csrf()))
                .andExpect(status().isNoContent());
            refresh(tokens).andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_grant"));
        } finally {
            db.deleteFrom(TOTP_CREDENTIALS).where(TOTP_CREDENTIALS.OWNER.eq(owner)).execute();
            db.deleteFrom(USER_CREDENTIALS).execute();
        }
    }

    @Test void replacingTheAuthenticatorAppEndsTheAccountsOtherSignIns() throws Exception {
        var session = login(); secondFactor(session);
        var tokens = offlineTokens(session);
        var owner = ((SecurityContext) session.getAttribute("SPRING_SECURITY_CONTEXT")).getAuthentication().getName();
        db.insertInto(TOTP_CREDENTIALS).set(TOTP_CREDENTIALS.OWNER, owner).set(TOTP_CREDENTIALS.SECRET, new byte[]{1})
            .set(TOTP_CREDENTIALS.LAST_STEP, 0L).execute();
        var current = storedSession(session.getId(), owner);
        var elsewhere = storedSession(UUID.randomUUID().toString(), owner);
        try {
            mvc.perform(get("/signin/totp/setup").session(session).with(https())).andExpect(status().isOk());
            var key = Base64.getDecoder().decode((String) session.getAttribute(TotpCode.PENDING));
            mvc.perform(post("/signin/totp/setup").session(session).with(https()).with(csrf())
                    .param("code", Totp.code(key, Instant.now().getEpochSecond() / 30)))
                .andExpect(redirectedUrl("/signin/complete"));
            // session_id is CHAR(36): a short test id comes back space-padded.
            assertThat(db.select(SPRING_SESSION.SESSION_ID).from(SPRING_SESSION).where(SPRING_SESSION.PRINCIPAL_NAME.eq(owner))
                .fetch(r -> r.value1().strip())).contains(current).doesNotContain(elsewhere);
            refresh(tokens).andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_grant"));
        } finally {
            db.deleteFrom(TOTP_CREDENTIALS).where(TOTP_CREDENTIALS.OWNER.eq(owner)).execute();
            db.deleteFrom(SPRING_SESSION).where(SPRING_SESSION.PRINCIPAL_NAME.eq(owner)).execute();
        }
    }

    @Test void codeExchangeKeepsExistingSubjectReleasesGroupsAndRefreshes() throws Exception {
        var verifier = verifier();
        var session = login(); secondFactor(session);
        var tokens = json(mvc.perform(post("/oauth2/token").with(https()).with(httpBasic("spike-rp", "spike-secret"))
                .param("grant_type", "authorization_code").param("code", code(session, verifier))
                .param("redirect_uri", CALLBACK).param("code_verifier", verifier))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        var idToken = claims((String) tokens.get("id_token"));
        assertThat(idToken).containsEntry("sub", "human:existing-subject").containsEntry("preferred_username", "alice");
        assertThat(idToken.get("groups")).asInstanceOf(InstanceOfAssertFactories.LIST).contains("gitea-admins");
        assertThat(claims((String) tokens.get("access_token"))).containsEntry("sub", "human:existing-subject")
            .containsEntry("client_id", "spike-rp");
        assertThat(tokens.get("refresh_token")).as("offline_access was granted").isNotNull();
        // UserInfo releases the same scope claims (OIDC Core 5.4), groups included; email was not requested.
        var userInfo = json(mvc.perform(get("/userinfo").with(https()).header("Authorization", "Bearer " + tokens.get("access_token")))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(userInfo).containsEntry("sub", "human:existing-subject").containsEntry("preferred_username", "alice")
            .doesNotContainKey("email");
        assertThat(userInfo.get("groups")).asInstanceOf(InstanceOfAssertFactories.LIST).contains("gitea-admins");
        // Refresh reloads the stored principal from the database (Jackson allowlist round trip).
        var refreshed = json(mvc.perform(post("/oauth2/token").with(https()).with(httpBasic("spike-rp", "spike-secret"))
                .param("grant_type", "refresh_token").param("refresh_token", (String) tokens.get("refresh_token")))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(claims((String) refreshed.get("access_token"))).containsEntry("sub", "human:existing-subject");
        assertThat(refreshed.get("refresh_token")).isNotEqualTo(tokens.get("refresh_token"));
        mvc.perform(post("/oauth2/token").with(https()).with(httpBasic("spike-rp", "spike-secret"))
                .param("grant_type", "refresh_token").param("refresh_token", (String) tokens.get("refresh_token")))
            .andExpect(status().isBadRequest());
    }

    // More requests at once than the pool (3) has connections: none of them waits on a connection another holds.
    @Test void requestsBeyondThePoolSizeAllComplete() throws Exception {
        var accessToken = (String) tokens().get("access_token");
        var statuses = concurrently(10, () -> mvc.perform(get("/userinfo").with(https())
            .header("Authorization", "Bearer " + accessToken)).andReturn().getResponse().getStatus());
        assertThat(statuses).containsOnly(200);
    }

    // Exchanged by several requests at once, a code yields tokens once; using it again revokes them (RFC 6749 4.1.2).
    @Test void anAuthorizationCodeIsExchangedOnce() throws Exception {
        var verifier = verifier();
        var session = login(); secondFactor(session);
        var code = code(session, verifier);
        var responses = concurrently(10, () -> exchangeCode(code, verifier).andReturn().getResponse());
        assertThat(responses).filteredOn(response -> response.getStatus() == 200).hasSize(1);
        assertThat(responses).filteredOn(response -> response.getStatus() != 200)
            .allSatisfy(response -> assertThat(json(response.getContentAsString())).containsEntry("error", "invalid_grant"));
        var tokens = json(responses.stream().filter(response -> response.getStatus() == 200).findFirst().orElseThrow().getContentAsString());
        mvc.perform(get("/userinfo").with(https()).header("Authorization", "Bearer " + tokens.get("access_token")))
            .andExpect(status().isUnauthorized());
        refresh((String) tokens.get("refresh_token")).andExpect(status().isBadRequest());
    }

    // Used by several requests at once, a rotating refresh token yields new tokens once.
    @Test void aRefreshTokenIsUsedOnce() throws Exception {
        var refreshToken = (String) tokens().get("refresh_token");
        var responses = concurrently(10, () -> refresh(refreshToken).andReturn().getResponse());
        assertThat(responses).filteredOn(response -> response.getStatus() == 200).hasSize(1);
        assertThat(responses).filteredOn(response -> response.getStatus() != 200)
            .allSatisfy(response -> assertThat(json(response.getContentAsString())).containsEntry("error", "invalid_grant"));
        var rotated = json(responses.stream().filter(response -> response.getStatus() == 200).findFirst().orElseThrow().getContentAsString());
        refresh((String) rotated.get("refresh_token")).andExpect(status().isOk());
    }

    // Parallel processes sharing one token cache present the refresh token another of them has just replaced.
    @Test void aJustReplacedRefreshTokenIsRefusedAndTheAuthorizationContinues() throws Exception {
        var tokens = tokens();
        var rotated = json(refresh(tokens).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        refresh(tokens).andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_grant"));
        refresh(rotated).andExpect(status().isOk());
    }

    // RFC 9700 4.14.2: a refresh token replaced longer ago than the grace period ends the authorization it belonged to.
    @Test void aRefreshTokenReplacedEarlierEndsItsAuthorization(CapturedOutput output) throws Exception {
        var tokens = tokens();
        var rotated = json(refresh(tokens).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        var authorization = db.select(OAUTH2_AUTHORIZATION.ID).from(OAUTH2_AUTHORIZATION)
            .where(OAUTH2_AUTHORIZATION.REFRESH_TOKEN_VALUE.eq((String) rotated.get("refresh_token"))).fetchSingle().value1();
        assertThat(db.update(RETIRED_REFRESH_TOKENS)
            .set(RETIRED_REFRESH_TOKENS.RETIRED_AT, Instant.now().minusSeconds(3600).atOffset(ZoneOffset.UTC))
            .where(RETIRED_REFRESH_TOKENS.AUTHORIZATION_ID.eq(authorization)).execute()).as("replaced tokens kept").isOne();

        refresh(tokens).andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_grant"));
        refresh(rotated).andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_grant"));
        mvc.perform(get("/userinfo").with(https()).header("Authorization", "Bearer " + rotated.get("access_token")))
            .andExpect(status().isUnauthorized());
        mvc.perform(post("/oauth2/introspect").with(https()).with(httpBasic("spike-rp", "spike-secret"))
                .param("token", (String) rotated.get("access_token")))
            .andExpect(status().isOk()).andExpect(jsonPath("active").value(false));
        assertThat(db.fetchCount(RETIRED_REFRESH_TOKENS, RETIRED_REFRESH_TOKENS.AUTHORIZATION_ID.eq(authorization)))
            .as("removed with their authorization").isZero();
        assertThat(output.getOut().lines().filter(line -> line.contains("iam.audit.tokens")))
            .singleElement().satisfies(line -> assertThat(line)
                .contains("refresh-reuse action=revoke authorization=" + authorization + " client=spike-rp presenter=spike-rp account=")
                .doesNotContain((String) tokens.get("refresh_token"), (String) rotated.get("refresh_token")));
    }

    // Holding a replaced refresh token is what reuse detection is about, not which client presents it: a leak noticed
    // only when the owner presents it would go unnoticed when its holder lacks the owner's credentials.
    @Test void aReplacedRefreshTokenEndsItsAuthorizationWhicheverClientPresentsIt(CapturedOutput output) throws Exception {
        var tokens = tokens();
        var rotated = json(refresh(tokens).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        var authorization = db.select(OAUTH2_AUTHORIZATION.ID).from(OAUTH2_AUTHORIZATION)
            .where(OAUTH2_AUTHORIZATION.REFRESH_TOKEN_VALUE.eq((String) rotated.get("refresh_token"))).fetchSingle().value1();
        db.update(RETIRED_REFRESH_TOKENS).set(RETIRED_REFRESH_TOKENS.RETIRED_AT, Instant.now().minusSeconds(3600).atOffset(ZoneOffset.UTC))
            .where(RETIRED_REFRESH_TOKENS.AUTHORIZATION_ID.eq(authorization)).execute();
        var other = confidentialClient(false, "openid");

        mvc.perform(post("/oauth2/token").with(https()).with(httpBasic(other, other))
                .param("grant_type", "refresh_token").param("refresh_token", (String) tokens.get("refresh_token")))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_grant"));

        refresh(rotated).andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_grant"));
        assertThat(output.getOut().lines().filter(line -> line.contains("iam.audit.tokens")))
            .singleElement().asString().contains("client=spike-rp presenter=" + other + " ");
    }

    @Test void accountsWithoutASubjectAreIssuedOneThatNeverChanges() {
        var account = new User.UserId("local", UUID.randomUUID().toString());
        assertThat(subjects.find(account)).isEmpty();
        var issued = subjects.issue(account);
        assertThat(UUID.fromString(issued)).hasToString(issued);
        assertThat(subjects.issue(account)).isEqualTo(issued);
        assertThat(subjects.issue(new User.UserId("local", UUID.randomUUID().toString()))).isNotEqualTo(issued);
        assertThat(subjects.issue(new User.UserId("example.test", "00112233-4455-6677-8899-aabbccddeeff")))
            .as("carried over").isEqualTo("human:existing-subject");
    }

    @Test void promptNoneAnswersTheClientInsteadOfShowingLogin() throws Exception {
        var none = authorize(verifier(), Map.of("prompt", "none"));
        // No session, and a password-only session: the client gets login_required, never a page or a code.
        var anonymous = location(null, none);
        assertThat(anonymous).startsWith(CALLBACK);
        assertThat(query(anonymous)).containsEntry("error", "login_required").containsEntry("state", "spike-state").doesNotContainKey("code")
            .as("RFC 9207, errors included").containsEntry("iss", ISSUER);
        var session = login();
        assertThat(query(location(session, none))).containsEntry("error", "login_required").doesNotContainKey("code");
        secondFactor(session);
        assertThat(query(location(session, none))).containsKey("code").containsEntry("iss", ISSUER);
        // The error goes to the client only once its redirect URI is verified.
        var foreign = none.replace("redirect_uri=" + CALLBACK, "redirect_uri=https://attacker.example/cb");
        assertThat(foreign).isNotEqualTo(none);
        mvc.perform(get(URI.create(foreign)).with(https()).accept(MediaType.TEXT_HTML)).andExpect(status().isBadRequest());
    }

    @Test void promptLoginAndMaxAgeDemandAFreshAuthentication() throws Exception {
        var session = login(); secondFactor(session);
        var login = authorize(verifier(), Map.of("prompt", "login"));
        assertThat(location(session, login)).isEqualTo("/signin");
        // Signing in again (password + passkey) satisfies the same request, which then yields a code.
        password(session); secondFactor(session);
        assertThat(query(location(session, login))).containsKey("code");

        // Five minutes old: still within the MFA policy's own freshness window, but beyond max_age=60.
        var old = login(); secondFactor(old, Instant.now().minusSeconds(300));
        assertThat(query(location(old, authorize(verifier(), Map.of("max_age", "86400"))))).containsKey("code");
        var recent = authorize(verifier(), Map.of("max_age", "60"));
        assertThat(location(old, recent)).isEqualTo("/signin");
        password(old); secondFactor(old);
        assertThat(query(location(old, recent))).containsKey("code");
    }

    @Test void requestObjectsAreRejectedRatherThanIgnored() throws Exception {
        var session = login(); secondFactor(session);
        assertThat(query(location(session, authorize(verifier(), Map.of("request", "eyJhbGciOiJub25lIn0.e30.")))))
            .containsEntry("error", "request_not_supported").doesNotContainKey("code");
        // request_uri is read as a pushed authorization request reference; an unknown one is refused without
        // redirecting anywhere.
        mvc.perform(get(URI.create(authorize(verifier(), Map.of("request_uri", "urn:ietf:params:oauth:request_uri:unknown"))))
            .with(https()).session(session).accept(MediaType.TEXT_HTML)).andExpect(status().isBadRequest());
    }

    @Test void discoveryDescribesWhatIsSupported() throws Exception {
        var metadata = json(mvc.perform(get("/.well-known/openid-configuration").with(https()))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(metadata.get("scopes_supported")).asInstanceOf(InstanceOfAssertFactories.LIST)
            .contains("openid", "profile", "email", "groups", "offline_access").doesNotHaveDuplicates();
        assertThat(metadata).containsEntry("request_parameter_supported", false)
            .containsEntry("request_uri_parameter_supported", false).containsEntry("claims_parameter_supported", false);
        assertThat(metadata.get("claims_supported")).asInstanceOf(InstanceOfAssertFactories.LIST).contains("groups", "auth_time");
        for (var path : List.of("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")) {
            mvc.perform(get(path).with(https())).andExpect(jsonPath("authorization_response_iss_parameter_supported").value(true));
        }
    }

    @Test void tokensAreSignedByTheFirstKeyAndAllKeysArePublished() throws Exception {
        var jwks = json(mvc.perform(get("/oauth2/jwks").with(https())).andExpect(status().isOk())
            .andReturn().getResponse().getContentAsString());
        @SuppressWarnings("unchecked") var keys = (List<Map<String, Object>>) jwks.get("keys");
        assertThat(keys).hasSize(2).allSatisfy(key -> assertThat(key).doesNotContainKeys("d", "p", "q"));
        var active = thumbprint(Fixtures.ACTIVE_KEY);
        assertThat(keys).extracting(key -> key.get("kid")).containsExactly(active, thumbprint(Fixtures.PREVIOUS_KEY));
        var session = login(); secondFactor(session);
        var verifier = verifier();
        var tokens = json(mvc.perform(post("/oauth2/token").with(https()).with(httpBasic("spike-rp", "spike-secret"))
                .param("grant_type", "authorization_code").param("code", code(session, verifier))
                .param("redirect_uri", CALLBACK).param("code_verifier", verifier))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        var header = json(new String(Base64.getUrlDecoder().decode(((String) tokens.get("id_token")).split("\\.", -1)[0]), StandardCharsets.UTF_8));
        assertThat(header).containsEntry("kid", active);
    }

    @Test void expiredAuthorizationsArePurged(@Autowired OAuth2AuthorizationService authorizations,
            @Autowired ExpiredAuthorizations expired) {
        var client = clients.findByClientId("spike-rp");
        var now = Instant.now();
        var stale = authorization(client, now.minusSeconds(7200), now.minusSeconds(3600));
        var live = authorization(client, now.minusSeconds(60), now.plusSeconds(3600));
        authorizations.save(stale); authorizations.save(live);
        expired.purge();
        assertThat(authorizations.findById(stale.getId())).isNull();
        assertThat(authorizations.findById(live.getId())).isNotNull();
    }

    // A refresh token still valid keeps the authorization, however long ago its access token expired.
    @Test void anAuthorizationWithAValidRefreshTokenSurvivesThePurge(@Autowired OAuth2AuthorizationService authorizations,
            @Autowired ExpiredAuthorizations expired) {
        var now = Instant.now();
        var refreshable = OAuth2Authorization.from(authorization(clients.findByClientId("spike-rp"), now.minusSeconds(7200), now.minusSeconds(3600)))
            .refreshToken(new OAuth2RefreshToken(UUID.randomUUID().toString(), now.minusSeconds(7200), now.plusSeconds(3600)))
            .build();
        authorizations.save(refreshable);
        expired.purge();
        assertThat(authorizations.findById(refreshable.getId())).isNotNull();
    }

    // A replaced refresh token is remembered until it would have expired, not for as long as its authorization rotates.
    @Test void replacedRefreshTokensArePurgedOnceTheyWouldHaveExpired(@Autowired ExpiredAuthorizations expired) throws Exception {
        var first = tokens();
        var second = json(refresh(first).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        var third = json(refresh(second).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        var authorization = db.select(OAUTH2_AUTHORIZATION.ID).from(OAUTH2_AUTHORIZATION)
            .where(OAUTH2_AUTHORIZATION.REFRESH_TOKEN_VALUE.eq((String) third.get("refresh_token"))).fetchSingle().value1();
        var retired = RETIRED_REFRESH_TOKENS.AUTHORIZATION_ID.eq(authorization);
        assertThat(db.fetchCount(RETIRED_REFRESH_TOKENS, retired)).isEqualTo(2);
        assertThat(db.fetch(RETIRED_REFRESH_TOKENS, retired)).allSatisfy(row -> assertThat(row.getExpiresAt())
            .as("the replaced token's own expiry").isAfter(Instant.now().atOffset(ZoneOffset.UTC)));
        var oldest = db.select(RETIRED_REFRESH_TOKENS.TOKEN_HASH).from(RETIRED_REFRESH_TOKENS).where(retired)
            .orderBy(RETIRED_REFRESH_TOKENS.RETIRED_AT).limit(1).fetchSingle().value1();
        db.update(RETIRED_REFRESH_TOKENS).set(RETIRED_REFRESH_TOKENS.EXPIRES_AT, Instant.now().minusSeconds(60).atOffset(ZoneOffset.UTC))
            .where(RETIRED_REFRESH_TOKENS.TOKEN_HASH.eq(oldest)).execute();

        expired.purge();

        assertThat(db.fetch(RETIRED_REFRESH_TOKENS, retired)).extracting(row -> row.getTokenHash()).doesNotContain(oldest).hasSize(1);
        refresh(third).andExpect(status().isOk());
    }

    private static OAuth2Authorization authorization(
            RegisteredClient client, Instant issued, Instant expires) {
        return OAuth2Authorization.withRegisteredClient(client)
            .principalName("purge-test").authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .token(new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER, UUID.randomUUID().toString(), issued, expires))
            .build();
    }

    private static String thumbprint(Path pem) throws Exception {
        var der = Base64.getMimeDecoder().decode(Files.readString(pem).replaceAll("-----(BEGIN|END) PRIVATE KEY-----", ""));
        var key = (RSAPrivateCrtKey) KeyFactory.getInstance("RSA")
            .generatePrivate(new PKCS8EncodedKeySpec(der));
        return new RSAKey.Builder((RSAPublicKey) KeyFactory.getInstance("RSA")
            .generatePublic(new RSAPublicKeySpec(key.getModulus(), key.getPublicExponent())))
            .build().computeThumbprint().toString();
    }

    @Test void clientApiRequiresATokenForItsAudienceWhoseSubjectIsAnAdministrator() throws Exception {
        mvc.perform(get("/api/iam/clients").with(https())).andExpect(status().isUnauthorized());
        // A fully authenticated administrator's browser session is not an API credential.
        var session = login(); secondFactor(session);
        mvc.perform(get("/api/iam/clients").session(session).with(https())).andExpect(status().isUnauthorized());
        // An administrator's token issued to another application must not work here (audience).
        mvc.perform(get("/api/iam/clients").with(https()).with(token(List.of("spike-rp"), List.of("gitea-admins")))).andExpect(status().isForbidden());
        mvc.perform(get("/api/iam/clients").with(https()).with(token(List.of("iam-login"), List.of("MixedCase")))).andExpect(status().isForbidden());
        mvc.perform(get("/api/iam/clients").with(https()).with(token(List.of("iam-login"), List.of("gitea-admins")))).andExpect(status().isOk());
    }

    @Test void administratorsResetAnAccountsSecondFactorsAndEndItsSessions() throws Exception {
        var owner = "example.test:00000000-0000-0000-0000-000000000000";   // bob
        db.insertInto(TOTP_CREDENTIALS).set(TOTP_CREDENTIALS.OWNER, owner).set(TOTP_CREDENTIALS.SECRET, new byte[]{1})
            .set(TOTP_CREDENTIALS.LAST_STEP, 0L).onConflictDoNothing().execute();
        db.insertInto(SPRING_SESSION).set(SPRING_SESSION.PRIMARY_ID, UUID.randomUUID().toString())
            .set(SPRING_SESSION.SESSION_ID, UUID.randomUUID().toString()).set(SPRING_SESSION.CREATION_TIME, 0L)
            .set(SPRING_SESSION.LAST_ACCESS_TIME, 0L).set(SPRING_SESSION.MAX_INACTIVE_INTERVAL, 1800)
            .set(SPRING_SESSION.EXPIRY_TIME, Long.MAX_VALUE).set(SPRING_SESSION.PRINCIPAL_NAME, owner).execute();
        var admin = token(List.of("iam-login"), List.of("gitea-admins"));

        mvc.perform(get("/api/iam/users/bob").with(https()).with(token(List.of("iam-login"), List.of("staff"))))
            .andExpect(status().isForbidden());
        mvc.perform(get("/api/iam/users/bob").with(https()).with(admin)).andExpect(status().isOk())
            .andExpect(jsonPath("$.username").value("bob")).andExpect(jsonPath("$.passkeys").isEmpty())
            .andExpect(jsonPath("$.authenticator.created").isNotEmpty());
        // Disabled, unknown, and a filter rather than a name.
        for (var name : List.of("carol", "nobody", "*")) {
            mvc.perform(get("/api/iam/users/{name}", name).with(https()).with(admin)).andExpect(status().isNotFound());
        }

        mvc.perform(delete("/api/iam/users/bob/second-factors").with(https()).with(admin)).andExpect(status().isNoContent());
        assertThat(db.fetchCount(TOTP_CREDENTIALS, TOTP_CREDENTIALS.OWNER.eq(owner))).isZero();
        assertThat(db.fetchCount(SPRING_SESSION, SPRING_SESSION.PRINCIPAL_NAME.eq(owner))).isZero();
        mvc.perform(get("/api/iam/users/bob").with(https()).with(admin)).andExpect(jsonPath("$.authenticator").isEmpty());
        mvc.perform(delete("/api/iam/users/nobody/second-factors").with(https()).with(admin)).andExpect(status().isNotFound());
    }

    /** Applications resolve a username to its subject with their own identity and the iam.users.read permission. */
    @Test void applicationsWithThePermissionLookUpAnAccountsSubjectByUsername() throws Exception {
        var reader = readerToken("user-reader", "spiffe://example.test/apps/user-reader", List.of("iam.users.read"));
        var bearer = "Bearer " + reader;
        assertThat(claims(reader)).containsEntry("scope", "iam.users.read").containsEntry("client_id", "user-reader")
            .extractingByKey("aud").asInstanceOf(InstanceOfAssertFactories.LIST).contains("iam-login");

        mvc.perform(get("/api/iam/users").param("username", "alice").with(https()).header("Authorization", bearer))
            .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1))
            .andExpect(jsonPath("$[0].sub").value("human:existing-subject")).andExpect(jsonPath("$[0].username").value("alice"))
            .andExpect(jsonPath("$[0].directory").value("example.test")).andExpect(jsonPath("$[0].displayName").isNotEmpty())
            .andExpect(jsonPath("$[0].passkeys").doesNotExist());
        // Disabled, unknown, and a filter rather than a name.
        for (var name : List.of("carol", "nobody", "*")) {
            mvc.perform(get("/api/iam/users").param("username", name).with(https()).header("Authorization", bearer))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(0));
        }
        for (var blank : List.of("", " ")) {
            mvc.perform(get("/api/iam/users").param("username", blank).with(https()).header("Authorization", bearer))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("username"));
        }
        mvc.perform(get("/api/iam/users").with(https()).header("Authorization", bearer))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("username"));

        // An account that never signed in is issued its subject by the lookup, and signing in keeps it.
        var bob = new User.UserId("example.test", "00000000-0000-0000-0000-000000000000");
        db.deleteFrom(SUBJECTS).where(SUBJECTS.AUTHORITY.eq(bob.authority()), SUBJECTS.DIRECTORY_ID.eq(bob.value())).execute();
        String sub = JsonPath.read(mvc.perform(get("/api/iam/users").param("username", "bob").with(https()).header("Authorization", bearer))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString(), "$[0].sub");
        assertThat(subjects.find(bob)).contains(sub);
        var session = login("bob"); secondFactor(session);
        var verifier = verifier();
        var tokens = json(exchangeCode(code(session, verifier), verifier).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(claims((String) tokens.get("id_token"))).containsEntry("sub", sub);

        // Reading users is all the permission allows.
        mvc.perform(get("/api/iam/users/bob").with(https()).header("Authorization", bearer)).andExpect(status().isForbidden());
        mvc.perform(delete("/api/iam/users/bob/second-factors").with(https()).header("Authorization", bearer)).andExpect(status().isForbidden());
        mvc.perform(get("/api/iam/clients").with(https()).header("Authorization", bearer)).andExpect(status().isForbidden());
        mvc.perform(get("/api/iam/machine-clients").with(https()).header("Authorization", bearer)).andExpect(status().isForbidden());

        // Administrators keep using the API as before, and their view of an account now carries its subject.
        var admin = token(List.of("iam-login"), List.of("gitea-admins"));
        mvc.perform(get("/api/iam/users").param("username", "alice").with(https()).with(admin))
            .andExpect(status().isOk()).andExpect(jsonPath("$[0].sub").value("human:existing-subject"));
        mvc.perform(get("/api/iam/users/alice").with(https()).with(admin))
            .andExpect(status().isOk()).andExpect(jsonPath("$.sub").value("human:existing-subject"));
        db.deleteFrom(SUBJECTS).where(SUBJECTS.AUTHORITY.eq(bob.authority()), SUBJECTS.DIRECTORY_ID.eq(bob.value())).execute();
        String issued = JsonPath.read(mvc.perform(get("/api/iam/users/bob").with(https()).with(admin)).andExpect(status().isOk())
            .andReturn().getResponse().getContentAsString(), "$.sub");
        assertThat(subjects.find(bob)).contains(issued);
    }

    /** iam.* scopes are permissions: obtained only through the permissions field, and checked by the API. */
    @Test void permissionsAreGrantedOnlyThroughTheClientsRegistration() throws Exception {
        var admin = token(List.of("iam-login"), List.of("gitea-admins"));
        for (var body : List.of("""
                {"id":"sneaky","name":"Sneaky","spiffeId":"spiffe://example.test/apps/sneaky","scopes":["iam.users.read"],"enabled":true}
                """, """
                {"id":"sneaky","name":"Sneaky","spiffeId":"spiffe://example.test/apps/sneaky","permissions":["iam.clients.write"],"enabled":true}
                """)) {
            mvc.perform(post("/api/iam/machine-clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest());
        }
        mvc.perform(post("/api/iam/clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON).content("""
                {"id":"sneaky","name":"Sneaky","redirectUris":["https://sneaky.example/cb"],"scopes":["openid","iam.users.read"],
                 "postLogoutRedirectUris":[],"loginEnabled":true,"pkceRequired":true}
                """))
            .andExpect(status().isBadRequest());

        // Registered without the permission: the framework refuses the scope, as any scope the client lacks.
        var machine = "spiffe://example.test/apps/no-permission";
        register("no-permission", machine, List.of());
        mvc.perform(get("/api/iam/machine-clients/no-permission").with(https()).with(admin))
            .andExpect(jsonPath("permissions").isEmpty()).andExpect(jsonPath("scopes").isEmpty());
        mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "client_credentials").param("client_id", "no-permission")
                .param("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe")
                .param("client_assertion", Fixtures.SPIRE.svid(machine, List.of("https://localhost"), SpiffeFixture.ISSUER, Instant.now().plusSeconds(300)))
                .param("scope", "iam.users.read"))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_scope"));

        // The API needs both the scope and its own audience.
        mvc.perform(get("/api/iam/users").param("username", "alice").with(https())
            .with(jwt().jwt(jwt -> jwt.audience(List.of("iam-login")).claim("client_id", "no-permission")))).andExpect(status().isForbidden());
        mvc.perform(get("/api/iam/users").param("username", "alice").with(https())
            .with(jwt().jwt(jwt -> jwt.audience(List.of("elsewhere")).claim("client_id", "no-permission").claim("scope", "iam.users.read"))))
            .andExpect(status().isForbidden());
        mvc.perform(get("/api/iam/users").param("username", "alice").with(https())).andExpect(status().isUnauthorized());
    }

    /** Any kind of client may hold a permission; a login client's user sees it on the consent page and grants it. */
    @Test void aLoginClientWithThePermissionLooksUpUsersWithTheUsersConsent() throws Exception {
        var callback = "https://directory-app.example/cb";
        var created = json(mvc.perform(post("/api/iam/clients").with(https()).with(token(List.of("iam-login"), List.of("gitea-admins")))
                .contentType(MediaType.APPLICATION_JSON).content("""
                    {"id":"directory-app","name":"Directory","redirectUris":["%s"],"scopes":["openid"],"permissions":["iam.users.read"],
                     "postLogoutRedirectUris":[],"loginEnabled":true,"pkceRequired":false,"audiences":["iam-login"]}
                    """.formatted(callback)))
            .andExpect(status().isCreated()).andExpect(jsonPath("client.permissions[0]").value("iam.users.read"))
            .andExpect(jsonPath("client.scopes", Matchers.contains("openid"))).andReturn().getResponse().getContentAsString());
        var session = login(); secondFactor(session);
        var code = query(decide(session, "directory-app", callback, "openid iam.users.read", true)).get("code");
        var tokens = json(mvc.perform(post("/oauth2/token").with(https())
                .with(httpBasic("directory-app", (String) created.get("secret")))
                .param("grant_type", "authorization_code").param("code", code).param("redirect_uri", callback))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        mvc.perform(get("/api/iam/users").param("username", "bob").with(https()).header("Authorization", "Bearer " + tokens.get("access_token")))
            .andExpect(status().isOk()).andExpect(jsonPath("$[0].username").value("bob"));
    }

    /** A machine client registered through the API, as an administrator would. */
    private void register(String id, String spiffeId, List<String> permissions) throws Exception {
        if (clients.findByClientId(id) != null) return;
        mvc.perform(post("/api/iam/machine-clients").with(https()).with(token(List.of("iam-login"), List.of("gitea-admins")))
                .contentType(MediaType.APPLICATION_JSON).content(json(Map.of("id", id, "name", id, "spiffeId", spiffeId,
                    "permissions", permissions, "audiences", List.of("iam-login"), "enabled", true))))
            .andExpect(status().isCreated());
    }

    /** An access token from the token endpoint, for a machine client with the given permissions. */
    private String readerToken(String id, String spiffeId, List<String> permissions) throws Exception {
        register(id, spiffeId, permissions);
        var svid = Fixtures.SPIRE.svid(spiffeId, List.of("https://localhost"), SpiffeFixture.ISSUER, Instant.now().plusSeconds(300));
        return (String) json(mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "client_credentials")
                .param("client_id", id).param("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe")
                .param("client_assertion", svid).param("scope", String.join(" ", permissions)))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("access_token");
    }

    /** docs/openapi.yaml is hand-written: it must list exactly the management routes the code maps. */
    @Test void apiDefinitionListsExactlyTheMappedManagementRoutes(
            @Autowired @Qualifier("requestMappingHandlerMapping") RequestMappingHandlerMapping mappings) throws Exception {
        var mapped = new TreeSet<String>();
        mappings.getHandlerMethods().keySet().forEach(info -> info.getPatternValues().stream()
            .filter(path -> path.startsWith("/api/iam/"))
            .forEach(path -> info.getMethodsCondition().getMethods().forEach(method -> mapped.add(method + " " + path))));
        var defined = new TreeSet<String>();
        Map<String, Map<String, Object>> paths = new Yaml().<Map<String, Map<String, Map<String, Object>>>>load(
            Files.readString(Path.of("docs/openapi.yaml"))).get("paths");
        paths.forEach((path, operations) -> operations.keySet().stream().filter(key -> !key.equals("parameters"))
            .forEach(method -> defined.add(method.toUpperCase(Locale.ROOT) + " " + path)));
        assertThat(defined).isNotEmpty().isEqualTo(mapped);
    }

    /** draft-ietf-oauth-spiffe-client-auth-02: a machine authenticates with its JWT-SVID, no secret. */
    @Test void machinesAuthenticateWithAJwtSvidAtTheTokenEndpoint() throws Exception {
        var machine = "spiffe://example.test/ci/machine";
        if (clients.findByClientId(machine) == null) {
            clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(machine)
                .clientAuthenticationMethod(new ClientAuthenticationMethod("spiffe_jwt"))
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).scope("machine.read").build());
        }
        var svid = Fixtures.SPIRE.svid(machine, List.of("https://localhost"), SpiffeFixture.ISSUER, Instant.now().plusSeconds(300));
        var tokens = json(mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "client_credentials")
                .param("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe")
                .param("client_assertion", svid).param("scope", "machine.read"))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(claims((String) tokens.get("access_token"))).containsEntry("sub", machine).containsEntry("scope", "machine.read")
            .containsEntry("client_id", machine);
        assertThat(tokens).doesNotContainKey("refresh_token");
        // An SVID for another audience (here: what the management API accepts directly) is not a client credential.
        mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "client_credentials")
                .param("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe")
                .param("client_assertion", Fixtures.SPIRE.svid(machine)))
            .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("invalid_client"));
        // Section 4: advertised in both metadata documents, for every endpoint that authenticates clients.
        for (var metadata : List.of("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration")) {
            mvc.perform(get(metadata).with(https())).andExpect(status().isOk())
                .andExpect(jsonPath("$.token_endpoint_auth_methods_supported", Matchers.hasItem("spiffe_jwt")))
                .andExpect(jsonPath("$.revocation_endpoint_auth_methods_supported", Matchers.hasItem("spiffe_jwt")))
                .andExpect(jsonPath("$.introspection_endpoint_auth_methods_supported", Matchers.hasItem("spiffe_jwt")));
        }
    }

    /** RFC 8693: the JWT-SVID as subject_token, for clients that speak token exchange rather than the draft. */
    @Test void machinesExchangeTheirJwtSvidForAnAccessToken() throws Exception {
        var machine = "spiffe://example.test/ci/exchanger";
        if (clients.findByClientId("exchanger") == null) {
            clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId("exchanger")
                .clientAuthenticationMethod(new ClientAuthenticationMethod("spiffe_jwt"))
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).scope("artifacts.write")
                .clientSettings(ClientSettings.builder().setting(RegisteredClients.SPIFFE_ID, machine)
                    .setting(RegisteredClients.AUDIENCES, "artifact-keeper").build()).build());
        }
        var svid = Fixtures.SPIRE.svid(machine, List.of("https://localhost"), SpiffeFixture.ISSUER, Instant.now().plusSeconds(300));
        var tokens = json(exchange(svid, "audience", "artifact-keeper").andExpect(status().isOk())
            .andReturn().getResponse().getContentAsString());
        assertThat(tokens).containsEntry("issued_token_type", "urn:ietf:params:oauth:token-type:access_token")
            .containsEntry("token_type", "Bearer").doesNotContainKey("refresh_token");
        assertThat(claims((String) tokens.get("access_token"))).containsEntry("sub", "exchanger").containsEntry("client_id", "exchanger")
            .containsEntry("scope", "artifacts.write").containsEntry("aud", List.of("exchanger", "artifact-keeper"));
        // Only audiences the client is registered for, and no delegation.
        exchange(svid, "audience", "elsewhere").andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_target"));
        exchange(svid, "actor_token", svid, "actor_token_type", "urn:ietf:params:oauth:token-type:jwt")
            .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_request"));
        // The SVID is checked as for client authentication: one for another audience is not accepted.
        exchange(Fixtures.SPIRE.svid(machine)).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("invalid_client"));
    }

    private ResultActions exchange(String svid, String... parameters) throws Exception {
        // client_id names the client registered for the SPIFFE ID, as for client_credentials.
        var request = post("/oauth2/token").with(https()).param("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
            .param("client_id", "exchanger").param("subject_token", svid).param("subject_token_type", "urn:ietf:params:oauth:token-type:jwt")
            .param("scope", "artifacts.write");
        for (int i = 0; i < parameters.length; i += 2) request.param(parameters[i], parameters[i + 1]);
        return mvc.perform(request);
    }

    /** Machine clients: registered through their own API, then authenticated by any SVID their spiffeId covers. */
    @Test void machineClientsAreManagedThroughTheirOwnApi() throws Exception {
        var admin = token(List.of("iam-login"), List.of("gitea-admins"));
        var body = """
            {"id":"ci-publisher","name":"CI","spiffeId":"spiffe://example.test/ci/*","scopes":["artifacts.write"],
             "audiences":["artifact-keeper"],"enabled":true}
            """;
        mvc.perform(post("/api/iam/machine-clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isCreated()).andExpect(jsonPath("spiffeId").value("spiffe://example.test/ci/*"));
        mvc.perform(post("/api/iam/machine-clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isConflict());
        // A wildcard only on a whole segment; enabled is required, not defaulted.
        for (var invalid : List.of(body.replace("ci/*", "ci*"), body.replace(",\"enabled\":true", ""))) {
            mvc.perform(post("/api/iam/machine-clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON)
                    .content(invalid.replace("ci-publisher", "invalid"))).andExpect(status().isBadRequest());
        }
        // Each API sees only its own kind.
        mvc.perform(get("/api/iam/machine-clients").with(https()).with(admin)).andExpect(status().isOk())
            .andExpect(jsonPath("$[?(@.id=='ci-publisher')]").exists()).andExpect(jsonPath("$[?(@.id=='spike-rp')]").doesNotExist());
        mvc.perform(get("/api/iam/clients").with(https()).with(admin)).andExpect(status().isOk())
            .andExpect(jsonPath("$[?(@.id=='ci-publisher')]").doesNotExist());
        mvc.perform(get("/api/iam/clients/ci-publisher").with(https()).with(admin)).andExpect(status().isConflict());
        mvc.perform(delete("/api/iam/machine-clients/iam-console").with(https()).with(admin)).andExpect(status().isConflict());

        var svid = Fixtures.SPIRE.svid("spiffe://example.test/ci/publisher", List.of("https://localhost"), SpiffeFixture.ISSUER,
            Instant.now().plusSeconds(300));
        var tokens = json(machineToken("ci-publisher", svid).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(claims((String) tokens.get("access_token"))).containsEntry("sub", "ci-publisher")
            .containsEntry("scope", "artifacts.write").containsEntry("aud", List.of("ci-publisher", "artifact-keeper"));
        var outside = Fixtures.SPIRE.svid("spiffe://example.test/cicd", List.of("https://localhost"), SpiffeFixture.ISSUER,
            Instant.now().plusSeconds(300));
        machineToken("ci-publisher", outside).andExpect(status().isUnauthorized());

        // Disabled: no more tokens.
        mvc.perform(put("/api/iam/machine-clients/ci-publisher").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON)
                .content(body.replace("\"enabled\":true", "\"enabled\":false"))).andExpect(status().isOk())
            .andExpect(jsonPath("enabled").value(false));
        machineToken("ci-publisher", svid).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("invalid_client"));

        mvc.perform(delete("/api/iam/machine-clients/ci-publisher").with(https()).with(admin)).andExpect(status().isNoContent());
        mvc.perform(get("/api/iam/machine-clients/ci-publisher").with(https()).with(admin)).andExpect(status().isNotFound());
    }

    private ResultActions machineToken(String clientId, String svid) throws Exception {
        return mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "client_credentials").param("client_id", clientId)
            .param("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe").param("client_assertion", svid)
            .param("scope", "artifacts.write"));
    }

    /**
     * Errors a browser lands on get the page shell, by status only. MockMvc does not perform the container's error
     * dispatch, so the page itself is checked through the resolver here and end to end in the browser tests.
     */
    @Test void browsersGetAnErrorPage(@Autowired ErrorPages pages) throws Exception {
        var request = new MockHttpServletRequest();
        var response = new MockHttpServletResponse();
        pages.resolveErrorView(request, HttpStatus.BAD_REQUEST, Map.of("message", "secret detail")).getView()
            .render(Map.of(), request, response);
        assertThat(response.getContentType()).startsWith("text/html");
        assertThat(response.getContentAsString()).contains("\"step\":\"error\"", "\"status\":400").doesNotContain("secret detail");
        // Unknown routes are not found, for anyone.
        mvc.perform(get("/no-such-page").with(https()).accept(MediaType.TEXT_HTML)).andExpect(status().isNotFound());
    }

    // The audience says whom a token is for; it is not what lets a person administer. An administrator signing in to
    // another application gets nothing here, even when that application was given the API's audience.
    @Test void anAdministratorsTokenFromAnotherApplicationIsRefusedWhateverItsAudience() throws Exception {
        var callback = "https://borrowed.example/cb";
        var created = json(mvc.perform(post("/api/iam/clients").with(https()).with(token(List.of("iam-login"), List.of("gitea-admins")))
                .contentType(MediaType.APPLICATION_JSON).content("""
                    {"id":"borrowed-audience","name":"Borrowed","redirectUris":["%s"],"scopes":["openid","groups"],
                     "postLogoutRedirectUris":[],"loginEnabled":true,"pkceRequired":false,"audiences":["iam-login"]}
                    """.formatted(callback)))
            .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString());
        var session = login(); secondFactor(session);
        var code = query(decide(session, "borrowed-audience", callback, "openid groups", true)).get("code");
        var tokens = json(mvc.perform(post("/oauth2/token").with(https()).with(httpBasic("borrowed-audience", (String) created.get("secret")))
                .param("grant_type", "authorization_code").param("code", code).param("redirect_uri", callback))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        var access = claims((String) tokens.get("access_token"));
        assertThat(access.get("aud")).asInstanceOf(InstanceOfAssertFactories.LIST).contains("iam-login");
        assertThat(access.get("groups")).asInstanceOf(InstanceOfAssertFactories.LIST).contains("gitea-admins");

        mvc.perform(get("/api/iam/clients").with(https()).header("Authorization", "Bearer " + tokens.get("access_token")))
            .andExpect(status().isForbidden());
    }

    // Besides the console, the deployment may name other clients people administer through (iam.clients.admin-clients).
    @Test void configuredAdministrationClientsAreTrustedLikeTheConsole() throws Exception {
        mvc.perform(get("/api/iam/clients").with(https()).with(token("admin-cli", List.of("iam-login"), List.of("gitea-admins"))))
            .andExpect(status().isOk());
        mvc.perform(get("/api/iam/clients").with(https()).with(token("admin-cli", List.of("iam-login"), List.of("MixedCase"))))
            .andExpect(status().isForbidden());
        mvc.perform(get("/api/iam/clients").with(https()).with(token("spike-rp", List.of("iam-login"), List.of("gitea-admins"))))
            .andExpect(status().isForbidden());
    }

    @Test void consoleIsAPublicClientWhoseTokensCarryTheApiAudience() throws Exception {
        var console = clients.findByClientId("iam-console");
        assertThat(console.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.NONE);
        assertThat(console.getRedirectUris()).containsExactly("https://localhost/console/callback");
        assertThat(console.getPostLogoutRedirectUris()).containsExactly("https://localhost/signin");
        // Every console path is the page shell, so a reload or a shared link stays on its view; it holds the API's
        // bearer token, under the same content security policy as the other pages.
        for (var path : List.of("/console", "/console/users", "/console/clients/spike-rp/edit")) {
            mvc.perform(get(path).with(https())).andExpect(status().isOk())
                .andExpect(header().string("Content-Security-Policy", PageRenderer.CONTENT_SECURITY_POLICY))
                .andExpect(content().string(Matchers.containsString("\"clientId\":\"iam-console\"")));
        }
        // The bare host name leads to the account page (which asks to sign in first).
        mvc.perform(get("/").with(https())).andExpect(status().isFound()).andExpect(redirectedUrl("/account"));
        // The real flow: password + passkey, PKCE, no secret, no consent page.
        var session = login(); secondFactor(session);
        var verifier = verifier();
        var challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        var authorize = UriComponentsBuilder.fromPath("/oauth2/authorize").queryParam("response_type", "code")
            .queryParam("client_id", "iam-console").queryParam("redirect_uri", "https://localhost/console/callback")
            .queryParam("scope", "openid profile groups").queryParam("state", "console-state")
            .queryParam("code_challenge", challenge).queryParam("code_challenge_method", "S256").encode().build().toUriString();
        var withoutPkce = UriComponentsBuilder.fromPath("/oauth2/authorize").queryParam("response_type", "code")
            .queryParam("client_id", "iam-console").queryParam("redirect_uri", "https://localhost/console/callback")
            .queryParam("scope", "openid profile groups").queryParam("state", "console-state").encode().build().toUriString();
        assertThat(query(location(session, withoutPkce))).containsEntry("error", "invalid_request").doesNotContainKey("code");
        var callback = location(session, authorize);
        assertThat(callback).startsWith("https://localhost/console/callback");
        var tokens = json(mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "authorization_code")
                .param("client_id", "iam-console").param("code", query(callback).get("code"))
                .param("redirect_uri", "https://localhost/console/callback").param("code_verifier", verifier))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        var access = claims((String) tokens.get("access_token"));
        assertThat(access.get("aud")).asInstanceOf(InstanceOfAssertFactories.LIST).contains("iam-console", "iam-login");
        mvc.perform(get("/api/iam/clients").with(https()).header("Authorization", "Bearer " + tokens.get("access_token")))
            .andExpect(status().isOk());
    }

    // Machines (IaC) present a SPIFFE JWT-SVID: allowed only for listed SPIFFE IDs, for audience iam-login,
    // from the SPIRE issuer, and still valid. Groups play no part.
    @Test void spiffeIdentitiesOnTheAllowlistManageClients() throws Exception {
        var spire = Fixtures.SPIRE;
        mvc.perform(get("/api/iam/clients").with(https()).header("Authorization", "Bearer " + spire.svid("spiffe://example.test/ci/terraform")))
            .andExpect(status().isOk());
        mvc.perform(get("/api/iam/clients").with(https()).header("Authorization", "Bearer " + spire.svid("spiffe://example.test/ci/other")))
            .andExpect(status().isForbidden());
        for (var rejected : List.of(
                spire.svid("spiffe://example.test/ci/terraform", List.of("zot"), SpiffeFixture.ISSUER, Instant.now().plusSeconds(600)),
                spire.svid("spiffe://example.test/ci/terraform", List.of("iam-login"), SpiffeFixture.ISSUER, Instant.now().minusSeconds(600)),
                spire.svid("spiffe://example.test/ci/terraform", List.of("iam-login"), "https://elsewhere.example", Instant.now().plusSeconds(600)))) {
            mvc.perform(get("/api/iam/clients").with(https()).header("Authorization", "Bearer " + rejected))
                .andExpect(status().isUnauthorized());
        }
    }

    @Test void clientsAreManagedThroughTheApi(@Autowired OAuth2AuthorizationService authorizations) throws Exception {
        var admin = token(List.of("iam-login"), List.of("gitea-admins"));
        var body = """
            {"id":"managed-app","name":"Managed","redirectUris":["https://rp.example/managed"],
             "scopes":["openid","profile","offline_access"],"postLogoutRedirectUris":[],"loginEnabled":true,"pkceRequired":true}
            """;
        var created = json(mvc.perform(post("/api/iam/clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isCreated()).andExpect(header().string("Cache-Control", "no-store"))
            .andReturn().getResponse().getContentAsString());
        var secret = (String) created.get("secret");
        assertThat(tokenError("managed-app", secret)).isEqualTo("invalid_grant");
        mvc.perform(post("/api/iam/clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isConflict());
        // offline_access brings the refresh_token grant (OIDC Core 11); the secret is stored encoded.
        var registered = clients.findByClientId("managed-app");
        assertThat(registered.getAuthorizationGrantTypes()).contains(AuthorizationGrantType.REFRESH_TOKEN);
        assertThat(registered.getClientSecret()).startsWith("{bcrypt}").doesNotContain(secret);
        mvc.perform(get("/api/iam/clients").with(https()).with(admin)).andExpect(status().isOk())
            .andExpect(jsonPath("$[?(@.id=='managed-app')]").exists()).andExpect(jsonPath("$[?(@.id=='iam-console')]").doesNotExist());
        assertThat(registered.getClientSettings().isRequireProofKey()).isTrue();
        // Missing loginEnabled or pkceRequired is rejected rather than defaulted.
        for (var flag : List.of(",\"loginEnabled\":true", ",\"pkceRequired\":true")) {
            mvc.perform(post("/api/iam/clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON)
                    .content(body.replace("managed-app", "no-flag").replace(flag, "")))
                .andExpect(status().isBadRequest());
        }

        var rotated = (String) json(mvc.perform(post("/api/iam/clients/managed-app/secret").with(https()).with(admin))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("secret");
        assertThat(tokenError("managed-app", secret)).isEqualTo("invalid_client");
        assertThat(tokenError("managed-app", rotated)).isEqualTo("invalid_grant");

        // Disabled: the client is refused authorization (after redirect URI verification).
        mvc.perform(put("/api/iam/clients/managed-app").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON)
                .content(body.replace("\"loginEnabled\":true", "\"loginEnabled\":false"))).andExpect(status().isOk())
            .andExpect(jsonPath("loginEnabled").value(false));
        var session = login(); secondFactor(session);
        var disabled = UriComponentsBuilder.fromPath("/oauth2/authorize").queryParam("response_type", "code")
            .queryParam("client_id", "managed-app").queryParam("redirect_uri", "https://rp.example/managed")
            .queryParam("scope", "openid").queryParam("state", "s").queryParam("code_challenge", "x".repeat(43))
            .queryParam("code_challenge_method", "S256").encode().build().toUriString();
        assertThat(query(location(session, disabled))).containsEntry("error", "unauthorized_client").doesNotContainKey("code");

        // PKCE can be turned off for a confidential client that cannot send it (Gitea).
        mvc.perform(put("/api/iam/clients/managed-app").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON)
                .content(body.replace("\"pkceRequired\":true", "\"pkceRequired\":false"))).andExpect(status().isOk())
            .andExpect(jsonPath("pkceRequired").value(false));
        assertThat(clients.findByClientId("managed-app").getClientSettings().isRequireProofKey()).isFalse();

        // Deleting removes the client's authorizations with it.
        var authorization = authorization(clients.findByClientId("managed-app"), Instant.now(), Instant.now().plusSeconds(600));
        authorizations.save(authorization);
        mvc.perform(delete("/api/iam/clients/managed-app").with(https()).with(admin)).andExpect(status().isNoContent());
        mvc.perform(get("/api/iam/clients/managed-app").with(https()).with(admin)).andExpect(status().isNotFound());
        assertThat(authorizations.findById(authorization.getId())).isNull();
        // The console client is not managed through the API.
        mvc.perform(delete("/api/iam/clients/iam-console").with(https()).with(admin)).andExpect(status().isConflict());
    }

    /** A client that can send its secret only in the form (Artifact Keeper) gets client_secret_post, and only that. */
    @Test void aClientCanSendItsSecretInTheForm() throws Exception {
        var admin = token(List.of("iam-login"), List.of("gitea-admins"));
        var body = """
            {"id":"post-app","name":"Post","redirectUris":["https://rp.example/managed"],"scopes":["openid"],
             "loginEnabled":true,"pkceRequired":true,"tokenEndpointAuthMethod":"client_secret_post"}
            """;
        var created = json(mvc.perform(post("/api/iam/clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isCreated()).andExpect(jsonPath("client.tokenEndpointAuthMethod").value("client_secret_post"))
            .andReturn().getResponse().getContentAsString());
        var secret = (String) created.get("secret");
        assertThat(postTokenError("post-app", secret)).isEqualTo("invalid_grant");
        assertThat(tokenError("post-app", secret)).isEqualTo("invalid_client");
        // Absent on an update means the default again; a public client cannot have a secret method.
        mvc.perform(put("/api/iam/clients/post-app").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON)
                .content(body.replace(",\"tokenEndpointAuthMethod\":\"client_secret_post\"", ""))).andExpect(status().isOk())
            .andExpect(jsonPath("tokenEndpointAuthMethod").value("client_secret_basic"));
        assertThat(tokenError("post-app", secret)).isEqualTo("invalid_grant");
        mvc.perform(post("/api/iam/clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON)
                .content(body.replace("post-app", "public-post").replace("\"loginEnabled\"", "\"publicClient\":true,\"loginEnabled\"")))
            .andExpect(status().isBadRequest());
        mvc.perform(delete("/api/iam/clients/post-app").with(https()).with(admin)).andExpect(status().isNoContent());
    }

    private String postTokenError(String client, String secret) throws Exception {
        return (String) json(mvc.perform(post("/oauth2/token").with(https()).param("client_id", client).param("client_secret", secret)
                .param("grant_type", "authorization_code").param("code", "invalid-code")
                .param("redirect_uri", "https://rp.example/managed").param("code_verifier", verifier()))
            .andReturn().getResponse().getContentAsString()).get("error");
    }

    // A CLI or browser app: no secret, PKCE for the code, then refreshes with client_id alone. The framework
    // covers only the PKCE exchange; refresh tokens and client_id-only requests are PublicClients.
    @Test void publicClientsRefreshWithClientIdAloneAndRotate() throws Exception {
        var admin = token(List.of("iam-login"), List.of("gitea-admins"));
        var body = """
            {"id":"public-app","name":"Public","redirectUris":["http://127.0.0.1/cb"],"scopes":["openid","offline_access"],
             "postLogoutRedirectUris":[],"loginEnabled":true,"pkceRequired":true,"publicClient":true,
             "audiences":["https://resource.example"]}
            """;
        var created = json(mvc.perform(post("/api/iam/clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString());
        assertThat(created.get("secret")).isNull();
        assertThat(created.get("client")).asInstanceOf(InstanceOfAssertFactories.MAP).containsEntry("publicClient", true)
            .containsEntry("audiences", List.of("https://resource.example"));
        mvc.perform(post("/api/iam/clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON)
                .content(body.replace("public-app", "public-no-pkce").replace("\"pkceRequired\":true", "\"pkceRequired\":false")))
            .andExpect(status().isBadRequest());
        // A public client has no secret to rotate, and cannot be turned into a confidential one.
        mvc.perform(post("/api/iam/clients/public-app/secret").with(https()).with(admin)).andExpect(status().isConflict());
        mvc.perform(put("/api/iam/clients/public-app").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON)
                .content(body.replace("\"publicClient\":true", "\"publicClient\":false"))).andExpect(status().isBadRequest());
        // Consent is the framework's page here; this test is about the token endpoint.
        clients.save(RegisteredClient.from(clients.findByClientId("public-app")).clientSettings(ClientSettings.withSettings(
            clients.findByClientId("public-app").getClientSettings().getSettings()).requireAuthorizationConsent(false).build()).build());

        var session = login(); secondFactor(session);
        var verifier = verifier();
        var challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        var callback = location(session, UriComponentsBuilder.fromPath("/oauth2/authorize").queryParam("response_type", "code")
            .queryParam("client_id", "public-app").queryParam("redirect_uri", "http://127.0.0.1/cb")
            .queryParam("scope", "openid offline_access").queryParam("state", "s")
            .queryParam("code_challenge", challenge).queryParam("code_challenge_method", "S256").encode().build().toUriString());
        var tokens = json(mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "authorization_code")
                .param("client_id", "public-app").param("code", query(callback).get("code"))
                .param("redirect_uri", "http://127.0.0.1/cb").param("code_verifier", verifier))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(claims((String) tokens.get("access_token")).get("aud")).asInstanceOf(InstanceOfAssertFactories.LIST)
            .contains("public-app", "https://resource.example");
        assertThat(claims((String) tokens.get("access_token")).get("scope")).as("RFC 9068: space-delimited string")
            .isInstanceOf(String.class);
        var refresh = (String) tokens.get("refresh_token");
        assertThat(refresh).as("refresh token for a public client").isNotNull();

        var refreshed = json(mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "refresh_token")
                .param("client_id", "public-app").param("refresh_token", refresh))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(refreshed.get("refresh_token")).isNotNull().isNotEqualTo(refresh);
        mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "refresh_token")
                .param("client_id", "public-app").param("refresh_token", refresh))
            .andExpect(status().isBadRequest()).andExpect(jsonPath("error").value("invalid_grant"));
        // A confidential client is not let in for leaving out its secret.
        mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "refresh_token")
                .param("client_id", "spike-rp").param("refresh_token", (String) refreshed.get("refresh_token")))
            .andExpect(status().isUnauthorized()).andExpect(jsonPath("error").value("invalid_client"));
        mvc.perform(get("/.well-known/openid-configuration").with(https()))
            .andExpect(jsonPath("token_endpoint_auth_methods_supported").value(Matchers.hasItem("none")));
    }

    // RFC 8628 with a public client (the Incus CLI): the user enters the code on our page after signing in,
    // consents, and the device polls the token endpoint with client_id alone.
    @Test void deviceGrantGoesThroughSignInAndConsent(CapturedOutput output) throws Exception {
        var admin = token(List.of("iam-login"), List.of("gitea-admins"));
        mvc.perform(post("/api/iam/clients").with(https()).with(admin).contentType(MediaType.APPLICATION_JSON).content("""
                {"id":"device-app","name":"Device","redirectUris":["http://127.0.0.1/cb"],"scopes":["openid","offline_access"],
                 "postLogoutRedirectUris":[],"loginEnabled":true,"pkceRequired":true,"publicClient":true,"deviceAuthorization":true}
                """)).andExpect(status().isCreated());
        mvc.perform(get("/.well-known/openid-configuration").with(https()))
            .andExpect(jsonPath("device_authorization_endpoint").value("https://localhost/oauth2/device_authorization"));
        var device = json(mvc.perform(post("/oauth2/device_authorization").with(https())
                .param("client_id", "device-app").param("scope", "openid offline_access"))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        var userCode = (String) device.get("user_code");
        assertThat(device.get("verification_uri")).isEqualTo("https://localhost/signin/device");

        // Not signed in: sent to sign in, and brought back (with the code) by /signin/complete afterwards.
        var session = new MockHttpSession();
        mvc.perform(get("/signin/device").param("user_code", userCode).with(https()).session(session))
            .andExpect(status().isSeeOther()).andExpect(header().string("Location", "/signin"));
        assertThat(session.getAttribute("SPRING_SECURITY_SAVED_REQUEST")).isNotNull();
        password(session); secondFactor(session);
        mvc.perform(get("/signin/device").param("user_code", userCode).with(https()).session(session))
            .andExpect(status().isOk()).andExpect(content().string(Matchers.containsString("\"userCode\":\"" + userCode + "\"")));

        // The endpoint reads a GET's user_code from the query string, as a browser's form submission sends it.
        var consent = mvc.perform(get("/oauth2/device_verification?user_code=" + userCode).with(https()).session(session))
            .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        assertThat(consent).contains("/signin/consent");
        var parameters = query(consent);
        mvc.perform(get(URI.create(consent)).with(https()).session(session)).andExpect(status().isOk())
            .andExpect(content().string(Matchers.containsString("\"action\":\"/oauth2/device_verification\"")));
        mvc.perform(post("/oauth2/device_verification").with(https()).session(session)
                .param("client_id", "device-app").param("state", URLDecoder.decode(parameters.get("state"), StandardCharsets.UTF_8))
                .param("user_code", userCode).param("decision", "allow")
                .param("scope", "openid").param("scope", "offline_access"))
            .andExpect(redirectedUrl("/signin/device?result=done"));

        // Polled by several requests at once, the device code is still exchanged only once.
        var polls = concurrently(5, () -> mvc.perform(post("/oauth2/token").with(https())
                .param("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
                .param("device_code", (String) device.get("device_code")).param("client_id", "device-app"))
            .andReturn().getResponse());
        assertThat(polls).extracting(MockHttpServletResponse::getStatus).containsOnly(200, 400).filteredOn(status -> status == 200).hasSize(1);
        var tokens = json(polls.stream().filter(poll -> poll.getStatus() == 200).findFirst().orElseThrow().getContentAsString());
        assertThat(tokens).containsKeys("access_token", "refresh_token", "id_token");
        assertThat(output.getOut()).contains("consent action=approve-device client=device-app user=alice address=127.0.0.1");
        assertThat(output.getOut().lines().filter(line -> line.contains("iam.audit."))).isNotEmpty()
            .noneMatch(line -> line.contains(userCode) || line.contains((String) device.get("device_code"))
                || line.contains((String) tokens.get("refresh_token")));
        // OIDC clients (kubelogin) need the ID token; the framework's device grant leaves it out (DeviceIdToken).
        var idToken = claims((String) tokens.get("id_token"));
        assertThat(idToken.get("aud")).isEqualTo("device-app");
        assertThat(idToken.get("sub")).isEqualTo(claims((String) tokens.get("access_token")).get("sub"));
        // The framework's refresh issues a new ID token for openid and requires the stored one.
        mvc.perform(post("/oauth2/token").with(https()).param("grant_type", "refresh_token")
                .param("client_id", "device-app").param("refresh_token", (String) tokens.get("refresh_token")))
            .andExpect(status().isOk()).andExpect(jsonPath("id_token").isString());

        mvc.perform(get("/oauth2/device_verification?user_code=BCDF-GHJK").with(https()).session(session))
            .andExpect(redirectedUrl("/signin/device?result=invalid"));
    }

    private String tokenError(String client, String secret) throws Exception {
        return (String) json(mvc.perform(post("/oauth2/token").with(https()).with(httpBasic(client, secret))
                .param("grant_type", "authorization_code").param("code", "invalid-code")
                .param("redirect_uri", "https://rp.example/managed").param("code_verifier", verifier()))
            .andReturn().getResponse().getContentAsString()).get("error");
    }

    /** An access token the console obtained. */
    private static RequestPostProcessor token(List<String> audience, List<String> groups) {
        return token("iam-console", audience, groups);
    }
    private static RequestPostProcessor token(String client, List<String> audience, List<String> groups) {
        return jwt().jwt(jwt -> jwt.audience(audience).claim("client_id", client).claim("groups", groups));
    }

    private Map<String, Object> tokens() throws Exception {
        var verifier = verifier();
        var session = login(); secondFactor(session);
        return json(exchangeCode(code(session, verifier), verifier).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }
    private ResultActions exchangeCode(String code, String verifier) throws Exception {
        return mvc.perform(post("/oauth2/token").with(https()).with(httpBasic("spike-rp", "spike-secret"))
            .param("grant_type", "authorization_code").param("code", code)
            .param("redirect_uri", CALLBACK).param("code_verifier", verifier));
    }
    private ResultActions refresh(String refreshToken) throws Exception {
        return mvc.perform(post("/oauth2/token").with(https()).with(httpBasic("spike-rp", "spike-secret"))
            .param("grant_type", "refresh_token").param("refresh_token", refreshToken));
    }
    /** Runs {@code count} copies of the request at once; all must answer well within the pool's 30 s wait. */
    private static <T> List<T> concurrently(int count, Callable<T> request) throws Exception {
        var ready = new CountDownLatch(count);
        var start = new CountDownLatch(1);
        var threads = Executors.newFixedThreadPool(count);
        try {
            var futures = new ArrayList<Future<T>>();
            for (int i = 0; i < count; i++) {
                futures.add(threads.submit(() -> { ready.countDown(); start.await(); return request.call(); }));
            }
            ready.await();
            start.countDown();
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            var results = new ArrayList<T>();
            for (var future : futures) results.add(future.get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS));
            return results;
        } finally {
            threads.shutdownNow();
        }
    }
    private String code(MockHttpSession session, String verifier) throws Exception {
        var location = mvc.perform(get(URI.create(authorize(verifier))).with(https()).session(session).accept(MediaType.TEXT_HTML))
            .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        assertThat(location).startsWith(CALLBACK);
        return UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
    }
    private Map<String, Object> offlineTokens(MockHttpSession session) throws Exception {
        var verifier = verifier();
        return json(mvc.perform(post("/oauth2/token").with(https()).with(httpBasic("spike-rp", "spike-secret"))
                .param("grant_type", "authorization_code").param("code", code(session, verifier))
                .param("redirect_uri", CALLBACK).param("code_verifier", verifier))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }
    private ResultActions refresh(Map<String, Object> tokens) throws Exception {
        return mvc.perform(post("/oauth2/token").with(https()).with(httpBasic("spike-rp", "spike-secret"))
            .param("grant_type", "refresh_token").param("refresh_token", (String) tokens.get("refresh_token")));
    }
    private String storedSession(String id, String owner) {
        db.insertInto(SPRING_SESSION).set(SPRING_SESSION.PRIMARY_ID, UUID.randomUUID().toString())
            .set(SPRING_SESSION.SESSION_ID, id).set(SPRING_SESSION.CREATION_TIME, 0L)
            .set(SPRING_SESSION.LAST_ACCESS_TIME, 0L).set(SPRING_SESSION.MAX_INACTIVE_INTERVAL, 1800)
            .set(SPRING_SESSION.EXPIRY_TIME, Long.MAX_VALUE).set(SPRING_SESSION.PRINCIPAL_NAME, owner).execute();
        return id;
    }
    private static String passkey(UserCredentialRepository credentials, Bytes owner) {
        var id = Bytes.random();
        credentials.save(ImmutableCredentialRecord.builder().credentialType(PublicKeyCredentialType.PUBLIC_KEY)
            .credentialId(id).userEntityUserId(owner).publicKey(new ImmutablePublicKeyCose(Bytes.random().getBytes()))
            .signatureCount(0).uvInitialized(true).backupEligible(false).backupState(false)
            .created(Instant.now()).lastUsed(Instant.now()).label("laptop").build());
        return id.toBase64UrlString();
    }
    private static String authorize(String verifier) throws Exception { return authorize(verifier, Map.of()); }
    private static String authorize(String verifier, Map<String, String> extra) throws Exception {
        var challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        var builder = UriComponentsBuilder.fromPath("/oauth2/authorize");
        extra.forEach(builder::queryParam);
        return builder.queryParam("response_type", "code")
            .queryParam("client_id", "spike-rp").queryParam("redirect_uri", CALLBACK)
            .queryParam("scope", "openid profile groups offline_access").queryParam("state", "spike-state")
            .queryParam("nonce", "spike-nonce").queryParam("code_challenge", challenge)
            .queryParam("code_challenge_method", "S256").encode().build().toUriString();
    }
    private static String verifier() { return UUID.randomUUID() + "-" + UUID.randomUUID(); }
    private static String json(Map<String, ?> value) { return JsonMapper.builder().build().writeValueAsString(value); }
    private static Map<String, Object> json(String body) { return JsonMapper.builder().build().readValue(body, new TypeReference<Map<String, Object>>() { }); }
    private static Map<String, Object> claims(String jwt) {
        return json(new String(Base64.getUrlDecoder().decode(jwt.split("\\.", -1)[1]), StandardCharsets.UTF_8));
    }
    private MockHttpSession login() throws Exception { return password(new MockHttpSession()); }
    private MockHttpSession login(String username) throws Exception { return password(new MockHttpSession(), username); }
    private MockHttpSession password(MockHttpSession session) throws Exception { return password(session, "alice"); }
    private MockHttpSession password(MockHttpSession session, String username) throws Exception {
        mvc.perform(post("/signin/password").session(session).with(https()).with(csrf())
            .param("username", username).param("password", "fixture-password"))
            .andExpect(redirectedUrl("/signin/mfa"));
        return session;
    }
    private static void secondFactor(MockHttpSession session) { secondFactor(session, Instant.now()); }
    /** Adds the passkey factor and backdates every factor to {@code at}. */
    private static void secondFactor(MockHttpSession session, Instant at) {
        var context = (SecurityContext) session.getAttribute("SPRING_SECURITY_CONTEXT");
        var previous = context.getAuthentication();
        var factors = new ArrayList<GrantedAuthority>();
        for (var authority : previous.getAuthorities()) {
            factors.add(authority instanceof FactorGrantedAuthority factor
                ? FactorGrantedAuthority.withAuthority(factor.getAuthority()).issuedAt(at).build() : authority);
        }
        factors.add(FactorGrantedAuthority.withAuthority("FACTOR_WEBAUTHN").issuedAt(at).build());
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(previous.getPrincipal(), null, factors));
    }
    private String location(MockHttpSession session, String url) throws Exception {
        var request = get(URI.create(url)).with(https()).accept(MediaType.TEXT_HTML);
        if (session != null) request.session(session);
        return mvc.perform(request).andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
    }
    private static Map<String, String> query(String location) {
        return UriComponentsBuilder.fromUriString(location).build().getQueryParams().toSingleValueMap();
    }
    private static RequestPostProcessor https() {
        return request -> { request.setScheme("https"); request.setSecure(true); request.setServerPort(443); return request; };
    }
}
