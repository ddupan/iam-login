package top.ddupan.iam.login.configuration;

import java.net.URI;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import org.jooq.DSLContext;
import org.springframework.aot.hint.annotation.RegisterReflectionForBinding;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtIssuerAuthenticationManagerResolver;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import top.ddupan.iam.login.authentication.interfaces.web.PageRenderer;
import top.ddupan.iam.login.clients.domain.ClientRepository;
import top.ddupan.iam.login.clients.domain.MachineClient;
import top.ddupan.iam.login.clients.domain.MetadataDocumentClient;
import top.ddupan.iam.login.clients.domain.OidcClient;
import top.ddupan.iam.login.clients.domain.Permissions;
import top.ddupan.iam.login.clients.infrastructure.RegisteredClients;

@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "iam.authorization-server", name = "enabled", havingValue = "true")
@EnableConfigurationProperties(ClientManagementConfiguration.Access.class)
@RegisterReflectionForBinding({OidcClient.class, ClientRepository.Created.class, MachineClient.class, MetadataDocumentClient.class})
class ClientManagementConfiguration {
    /** The audience the client-management API accepts; only clients registered for it receive it. */
    static final String AUDIENCE = "iam-login";

    /**
     * The API is an ordinary resource server: the token must be issued for it (audience), by a client people
     * administer through (the console, and {@code adminClients} from the deployment), and its subject must be in
     * an administrator group, taken from the token's groups claim. The audience alone proves nothing: any client
     * can be registered with it, and an administrator signing in there must not carry that right along
     * (docs/adr-management-api-callers.md). The trusted clients come from configuration, never from data this API
     * manages. Matching groups is by name,
     * the same value every downstream application sees. A user with two same-named direct groups cannot
     * log in at all; a look-alike group elsewhere needs AD rights to create.
     *
     * Machines (IaC) call it with a SPIFFE JWT-SVID instead: issued by the SPIRE OIDC provider for audience
     * iam-login, and allowed only for SPIFFE IDs listed explicitly; groups mean nothing for them.
     *
     * Applications that resolve usernames to subjects (GET /api/iam/users) need no administrator: an access token
     * from this server for audience iam-login with the {@link Permissions#USERS_READ} scope, which only clients
     * registered with that permission obtain.
     */
    @ConfigurationProperties("iam.clients")
    record Access(Set<String> adminGroups, String consoleClientId, Set<String> adminClients, Spiffe spiffe) {
        Access {
            adminGroups = adminGroups == null ? Set.of() : Set.copyOf(adminGroups);
            consoleClientId = consoleClientId == null || consoleClientId.isBlank() ? "iam-console" : consoleClientId;
            var trusted = new HashSet<String>(adminClients == null ? Set.of() : adminClients);
            trusted.add(consoleClientId);
            adminClients = Set.copyOf(trusted);
        }
        /** Off unless an issuer is configured. */
        record Spiffe(String issuer, String jwkSetUri, Set<String> adminIds) {
            Spiffe {
                adminIds = adminIds == null ? Set.of() : Set.copyOf(adminIds);
                if (issuer != null && (jwkSetUri == null || jwkSetUri.isBlank())) {
                    throw new IllegalArgumentException("iam.clients.spiffe.jwk-set-uri is required with an issuer");
                }
            }
            boolean enabled() { return issuer != null && !issuer.isBlank(); }
        }
        boolean allowed(JwtAuthenticationToken token) {
            var jwt = token.getToken();
            if (machine(jwt)) return spiffe.adminIds().contains(jwt.getSubject());
            return adminClients.contains(jwt.getClaimAsString(OAuth2ParameterNames.CLIENT_ID))
                && jwt.getAudience() != null && jwt.getAudience().contains(AUDIENCE)
                && jwt.getClaims().get("groups") instanceof Collection<?> groups
                && groups.stream().anyMatch(adminGroups::contains);
        }
        boolean readsUsers(JwtAuthenticationToken token) {
            var jwt = token.getToken();
            return !machine(jwt) && jwt.getAudience() != null && jwt.getAudience().contains(AUDIENCE)
                && token.getAuthorities().stream().anyMatch(authority -> ("SCOPE_" + Permissions.USERS_READ).equals(authority.getAuthority()));
        }
        boolean machine(Jwt jwt) {
            return spiffe != null && spiffe.enabled() && jwt.getIssuer() != null && spiffe.issuer().equals(jwt.getIssuer().toString());
        }
    }

    // Client secrets are stored encoded ({bcrypt} for new ones); the framework matches with the same encoder.
    @Bean PasswordEncoder clientSecrets() { return PasswordEncoderFactories.createDelegatingPasswordEncoder(); }

    // One store for both kinds of client; each API sees only its own (RegisteredClients).
    @Bean RegisteredClients clientRepository(RegisteredClientRepository clients, DSLContext db,
            PlatformTransactionManager transactions, PasswordEncoder clientSecrets) {
        return new RegisteredClients(clients, db, new TransactionTemplate(transactions), clientSecrets);
    }

    // Bearer only, verified against this server's own signing keys (or the SPIRE issuer's); Access decides.
    @Bean @Order(2) SecurityFilterChain clientManagement(HttpSecurity http, JwtDecoder tokens, Access access,
            AuthorizationServerConfiguration.Properties server) throws Exception {
        // One decoder per trusted issuer, chosen by the token's iss; anything else is rejected unread.
        var issuers = new HashMap<String, AuthenticationManager>();
        issuers.put(server.issuer().toString(), new ProviderManager(new JwtAuthenticationProvider(tokens)));
        if (access.spiffe() != null && access.spiffe().enabled()) {
            issuers.put(access.spiffe().issuer(), new ProviderManager(new JwtAuthenticationProvider(spiffeTokens(access.spiffe()))));
        }
        return http.securityMatcher("/api/iam/**").redirectToHttps(Customizer.withDefaults())
            .authorizeHttpRequests(auth -> auth
                .requestMatchers(HttpMethod.GET, "/api/iam/users").access((authentication, request) -> new AuthorizationDecision(
                    authentication.get() instanceof JwtAuthenticationToken token && (access.allowed(token) || access.readsUsers(token))))
                .anyRequest().access((authentication, request) -> new AuthorizationDecision(
                    authentication.get() instanceof JwtAuthenticationToken token && access.allowed(token))))
            .oauth2ResourceServer(resource -> resource.authenticationManagerResolver(
                new JwtIssuerAuthenticationManagerResolver(issuers::get)))
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .requestCache(cache -> cache.disable()).logout(logout -> logout.disable()).build();
    }

    /** JWT-SVIDs: signature from the SPIRE OIDC provider's JWKS, its issuer, expiry, and our audience. */
    private static JwtDecoder spiffeTokens(Access.Spiffe spiffe) {
        var decoder = NimbusJwtDecoder.withJwkSetUri(spiffe.jwkSetUri()).build();
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(spiffe.issuer()),
            jwt -> jwt.getAudience() != null && jwt.getAudience().contains(AUDIENCE) ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "audience is not " + AUDIENCE, null))));
        return decoder;
    }

    // The page shell carries no data; everything it shows comes from the bearer API above. Its OIDC endpoints are
    // this same origin (ConsolePageController), so the pages' policy covers its requests.
    @Bean @Order(2) SecurityFilterChain consolePage(HttpSecurity http) throws Exception {
        return http.securityMatcher("/console", "/console/**").redirectToHttps(Customizer.withDefaults())
            .headers(headers -> headers.contentSecurityPolicy(csp -> csp.policyDirectives(PageRenderer.CONTENT_SECURITY_POLICY)))
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .requestCache(cache -> cache.disable()).logout(logout -> logout.disable()).build();
    }

    /**
     * The console is a public client of this same server (same origin, PKCE, no secret). It is kept in step
     * with configuration at every start, so it never needs out-of-band registration. No consent page:
     * it is first-party, and the full MFA is still required to authorize it.
     */
    @Bean ApplicationRunner consoleClient(RegisteredClientRepository clients, Access access,
            AuthorizationServerConfiguration.Properties server) {
        return arguments -> {
            var existing = clients.findByClientId(access.consoleClientId());
            var builder = existing == null ? RegisteredClient.withId(UUID.randomUUID().toString()) : RegisteredClient.from(existing);
            clients.save(builder.clientId(access.consoleClientId()).clientName("IAM 管理")
                .clientAuthenticationMethods(methods -> { methods.clear(); methods.add(ClientAuthenticationMethod.NONE); })
                .authorizationGrantTypes(grants -> { grants.clear(); grants.add(AuthorizationGrantType.AUTHORIZATION_CODE); })
                .redirectUris(uris -> { uris.clear(); uris.add(URI.create(server.issuer() + "/").resolve("console/callback").toString()); })
                // After signing out at the issuer, the sign-in page.
                .postLogoutRedirectUris(uris -> { uris.clear(); uris.add(URI.create(server.issuer() + "/").resolve("signin").toString()); })
                // profile for the name in the top bar.
                .scopes(scopes -> { scopes.clear(); scopes.add("openid"); scopes.add("profile"); scopes.add("groups"); })
                .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false)
                    .setting(RegisteredClients.AUDIENCES, AUDIENCE).setting(RegisteredClients.LOGIN_ENABLED, true).build())
                .build());
        };
    }
}
