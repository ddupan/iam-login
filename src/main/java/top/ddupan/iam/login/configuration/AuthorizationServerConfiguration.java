package top.ddupan.iam.login.configuration;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.Principal;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.jooq.DSLContext;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.ImportRuntimeHints;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.Resource;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.authentication.InternalAuthenticationServiceException;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.authorization.FactorAuthorizationDecision;
import org.springframework.security.authorization.RequiredFactor;
import org.springframework.security.authorization.RequiredFactorError;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationServerMetadataClaimNames;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceCodeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationConsentAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationConsentAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceVerificationAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceVerificationAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2AccessTokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2AuthorizationCodeRequestAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import top.ddupan.iam.login.authentication.domain.User;
import top.ddupan.iam.login.authentication.domain.UserRepository;
import top.ddupan.iam.login.authentication.infrastructure.security.DirectoryPrincipal;
import top.ddupan.iam.login.authentication.infrastructure.webauthn.MfaPolicy;
import top.ddupan.iam.login.authorization.infrastructure.persistence.Subjects;
import top.ddupan.iam.login.clients.domain.ClientRepositoryException;
import top.ddupan.iam.login.clients.domain.MetadataDocumentClient;
import top.ddupan.iam.login.clients.domain.MetadataDocumentClientRepository;
import top.ddupan.iam.login.clients.infrastructure.MetadataDocumentRegistrations;
import top.ddupan.iam.login.clients.infrastructure.RegisteredClients;

/**
 * Spring Security's own authorization server, in process: the token issuer of this IAM. Signing keys come
 * from configuration (see {@link SigningKeys}).
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "iam.authorization-server", name = "enabled", havingValue = "true")
@EnableConfigurationProperties({AuthorizationServerConfiguration.Properties.class, SpiffeClients.Properties.class})
@ImportRuntimeHints(SecurityJacksonHints.class)
@EnableScheduling
class AuthorizationServerConfiguration {
    private static final Logger LOG = LoggerFactory.getLogger(AuthorizationServerConfiguration.class);

    @ConfigurationProperties("iam.authorization-server")
    record Properties(boolean enabled, URI issuer, List<Resource> signingKeys, List<String> resources,
            List<String> clientIdMetadataDocuments, @DefaultValue("30s") Duration retiredRefreshTokenGrace) {
        Properties {
            resources = resources == null ? List.of() : List.copyOf(resources);
            clientIdMetadataDocuments = clientIdMetadataDocuments == null ? List.of() : List.copyOf(clientIdMetadataDocuments);
            for (var url : clientIdMetadataDocuments) {
                MetadataDocumentClient.requireUrl(url);
                // draft-ietf-oauth-client-id-metadata-document-03 10.1: never the identifier of a party it trusts.
                if (url.equals(String.valueOf(issuer)) || resources.contains(url)) {
                    throw new IllegalArgumentException("A client_id must not equal the issuer or a resource: " + url);
                }
            }
        }
    }

    @Bean @Order(2)
    SecurityFilterChain authorizationServer(HttpSecurity http, MfaPolicy mfa,
            Subjects subjects, OAuth2AuthorizationService authorizations, RegisteredClientRepository clients,
            AuthorizationServerSettings settings, ObjectProvider<UserRepository> users, SpiffeClients.Properties spiffe,
            MetadataDocumentClientRepository documents,
            OAuth2TokenGenerator<? extends OAuth2Token> tokens, ResourceIndicators resources, Properties properties,
            DSLContext db, PlatformTransactionManager transactions) throws Exception {
        var requiredFactors = new ActiveAccount(mfa.session, users.getIfAvailable(() -> UserRepository.NONE));
        Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> redirectUri = AuthorizationServerConfiguration::redirectUri;
        // One decision for both consent pages, authorization code and device.
        Consumer<OAuth2AuthorizationConsentAuthenticationContext> denialRevokes = ConsentDecision::denialRevokes;
        var consentDecision = denialRevokes.andThen(resources::remember).andThen(SecurityAudit::consent);
        // Registered at the authorization endpoint's position before the endpoint itself (added later, while
        // building); filters of equal order keep insertion order, so this runs first.
        http.addFilterBefore(new Reauthentication(Clock.systemUTC()),
            AbstractPreAuthenticatedProcessingFilter.class);
        http.oauth2AuthorizationServer(as -> {
            http.securityMatcher(as.getEndpointsMatcher());
            // Public clients outside the authorization-code exchange (PublicClients). Custom converters and providers
            // go ahead of the framework's, whose public-client provider would reject these requests (no code_verifier).
            as.clientAuthentication(authentication -> authentication
                .authenticationConverter(new PublicClients.Converter(settings.getDeviceAuthorizationEndpoint()))
                .authenticationProvider(new PublicClients.Provider(clients))
                // Machines with a JWT-SVID (SpiffeClients); without configured trust domains every assertion fails.
                .authenticationConverter(new SpiffeClients.Converter())
                .authenticationProvider(new SpiffeClients.Provider(clients, settings.getIssuer(),
                    new SpiffeClients.Bundles(spiffe, Clock.systemUTC()), Clock.systemUTC())));
            // RFC 8414 metadata (what MCP and CIMD clients read) and OIDC discovery describe the same server.
            // Built for each request, so registering or disabling a document shows at once.
            Consumer<Map<String, Object>> shared = claims -> metadata(claims, documents.anyEnabled(), spiffe.enabled());
            as.authorizationServerMetadataEndpoint(metadata -> metadata.authorizationServerMetadataCustomizer(builder -> builder.claims(shared)));
            as.oidc(oidc -> oidc.providerConfigurationEndpoint(discovery -> discovery.providerConfigurationCustomizer(metadata -> {
                    metadata.claims(shared);
                    metadata.claim("claims_supported", CLAIMS);
                    // Request objects are rejected (requestPolicy); request_uri defaults to true if absent.
                    metadata.claim("request_parameter_supported", false);
                    metadata.claim("request_uri_parameter_supported", false);
                    metadata.claim("claims_parameter_supported", false);
                }))
                // OIDC Core 5.4: with an access token issued, scope claims belong in UserInfo. The default mapper
                // knows only the standard scopes and would drop groups.
                .userInfoEndpoint(userInfo -> userInfo.userInfoMapper(AuthorizationServerConfiguration::userInfo))
                .logoutEndpoint(logout -> logout.errorResponseHandler(AuthorizationServerConfiguration::logoutRefused)))
                // The endpoint only asks "is the principal authenticated?". A password-only session is,
                // so both steps that can yield a code must also demand the full MFA, or a stolen
                // password alone would be enough to obtain tokens.
                // Gates go first and defer (null) once MFA is satisfied; the framework's own providers
                // must stay in the list unchanged, as the endpoint configurer looks them up by type.
                .authorizationEndpoint(endpoint -> endpoint
                    // Our page (ConsentController) instead of the framework's default one.
                    .consentPage("/signin/consent")
                    .authorizationResponseHandler(new IssuerIdentification(settings.getIssuer()))
                    .errorResponseHandler(new IssuerIdentification(settings.getIssuer()))
                    // prompt=none without full MFA is converted as anonymous, so every later step (pre-validation,
                    // the gates, the framework provider) sees no user and the framework answers login_required.
                    .authorizationRequestConverters(converters -> converters.replaceAll(converter ->
                        converter instanceof OAuth2AuthorizationCodeRequestAuthenticationConverter
                            ? new PromptNoneWithoutMfa(converter, requiredFactors) : converter))
                    // Since Security 7.2 the configurer sets the validator on the provider (and pre-validation
                    // filter) itself, overwriting one set through authenticationProviders.
                    .authorizationCodeRequestAuthenticationValidator(redirectUri
                        .andThen(OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_SCOPE_VALIDATOR)
                        .andThen(AuthorizationServerConfiguration::requestPolicy).andThen(resources::validate))
                    .authenticationProviders(providers -> {
                        providers.forEach(provider -> {
                            if (provider instanceof OAuth2AuthorizationCodeRequestAuthenticationProvider request) {
                                request.setAuthorizationConsentRequired(context ->
                                    PublicClients.identityUnproven(context) || resources.consentRequired(context));
                            }
                            if (provider instanceof OAuth2AuthorizationConsentAuthenticationProvider consent) {
                                consent.setAuthorizationConsentCustomizer(consentDecision);
                            }
                        });
                        providers.addFirst(new MfaGate(OAuth2AuthorizationConsentAuthenticationToken.class, requiredFactors));
                        providers.addFirst(new MfaGate(OAuth2AuthorizationCodeRequestAuthenticationToken.class, requiredFactors));
                    }))
                // Device grant (RFC 8628). The user enters the code on our page; the outcome comes back to it.
                // Checks wrap the framework's providers (Guarded) rather than run ahead of them.
                .deviceAuthorizationEndpoint(endpoint -> endpoint.verificationUri("/signin/device")
                    .authenticationProviders(providers -> providers.replaceAll(provider ->
                        provider instanceof OAuth2DeviceAuthorizationRequestAuthenticationProvider
                            ? new Guarded(new DeviceOpenIdScope(provider, authorizations),
                                List.<AuthenticationProvider>of(new DeviceLoginEnabled(), new ResourceIndicators.DeviceAuthorizations())) : provider)))
                .deviceVerificationEndpoint(endpoint -> endpoint.consentPage("/signin/consent")
                    .deviceVerificationResponseHandler((request, response, authentication) ->
                        response.sendRedirect(request.getContextPath() + "/signin/device?result=done"))
                    .errorResponseHandler((request, response, exception) -> response.sendRedirect(request.getContextPath()
                        + "/signin/device?result=" + (exception instanceof OAuth2AuthenticationException oauth
                            && OAuth2ErrorCodes.ACCESS_DENIED.equals(oauth.getError().getErrorCode()) ? "denied" : "invalid")))
                    .authenticationProviders(providers -> {
                        providers.forEach(provider -> {
                            // RFC 8628 5.4: the user confirms every device, whatever was consented before. Entering
                            // the code is a GET outside CSRF protection (the framework exempts its endpoints), so it
                            // only leads to the consent page, whose decision is bound to the user's own state.
                            if (provider instanceof OAuth2DeviceVerificationAuthenticationProvider verification) {
                                verification.setAuthorizationConsentRequired(context -> true);
                            }
                            if (provider instanceof OAuth2DeviceAuthorizationConsentAuthenticationProvider consent) {
                                consent.setAuthorizationConsentCustomizer(consentDecision);
                            }
                        });
                        providers.replaceAll(provider ->
                            provider instanceof OAuth2DeviceVerificationAuthenticationProvider
                                || provider instanceof OAuth2DeviceAuthorizationConsentAuthenticationProvider
                                ? new Guarded(provider, List.of(new DeviceMfaGate(requiredFactors))) : provider);
                    }))
                .tokenEndpoint(endpoint -> endpoint.authenticationProviders(providers -> {
                    // Without AD nothing can vouch for a directory account any more.
                    var refreshPolicy = new RefreshPolicy(authorizations, subjects, users.getIfAvailable(() -> UserRepository.NONE));
                    // RFC 8693 with a JWT-SVID as subject_token: issued as client_credentials would.
                    providers.stream().filter(OAuth2ClientCredentialsAuthenticationProvider.class::isInstance).findFirst()
                        .ifPresent(clientCredentials -> providers.replaceAll(provider ->
                            provider instanceof OAuth2TokenExchangeAuthenticationProvider
                                ? new SpiffeClients.Exchange(clientCredentials, provider) : provider));
                    providers.replaceAll(provider -> provider instanceof OAuth2DeviceCodeAuthenticationProvider
                        ? new DeviceIdToken(provider, authorizations, tokens) : provider);
                    providers.replaceAll(provider -> provider instanceof OAuth2AuthorizationCodeAuthenticationProvider
                        || provider instanceof DeviceIdToken ? new OfflineAccess(provider, authorizations) : provider);
                    List<AuthenticationProvider> checks = List.of(refreshPolicy, new ResourceIndicators.TokenRequests(resources, authorizations));
                    providers.replaceAll(provider -> new SingleUseGrants(new RetiredRefreshTokens(new Guarded(provider, checks), db,
                        Clock.systemUTC(), properties.retiredRefreshTokenGrace()), db, transactions));
                }));
        })
            // Only the user-facing endpoint needs a human with both factors; token, introspection and
            // revocation authenticate the client, and discovery/JWKS are public. The endpoint filter runs after
            // this rule, so without the exemption prompt=none would be sent to the login page instead of
            // being answered; for those requests the MfaGate above is what withholds the code.
            .authorizeHttpRequests(auth -> auth.requestMatchers(AuthorizationServerConfiguration::promptNone).permitAll()
                .requestMatchers("/oauth2/authorize").access(requiredFactors)
                .anyRequest().authenticated())
            // userinfo is called with the access tokens this server issued.
            .oauth2ResourceServer(resource -> resource.jwt(Customizer.withDefaults()))
            .requestCache(cache -> cache.requestCache(new HttpSessionRequestCache()))
            .exceptionHandling(exceptions -> exceptions
                .defaultAuthenticationEntryPointFor(new LoginUrlAuthenticationEntryPoint("/signin"),
                    new MediaTypeRequestMatcher(MediaType.TEXT_HTML))
                .defaultDeniedHandlerForMissingAuthority(new LoginUrlAuthenticationEntryPoint("/signin/mfa"),
                    FactorGrantedAuthority.WEBAUTHN_AUTHORITY)
                .defaultDeniedHandlerForMissingAuthority(new LoginUrlAuthenticationEntryPoint("/signin/mfa"),
                    MfaPolicy.TOTP_AUTHORITY)
                .defaultDeniedHandlerForMissingAuthority(new LoginUrlAuthenticationEntryPoint("/signin"),
                    FactorGrantedAuthority.PASSWORD_AUTHORITY));
        return http.build();
    }

    /**
     * The SSO lifetime is hours, so holding the factors is not enough. The directory is asked on every
     * authorization: an account disabled or deleted there, or whose password changed after this sign-in (by
     * password or by passkey, whichever came last: a passkey sign-in after the change proves the person anew,
     * while merging into the session keeps the old password factor), must not enter applications any more. The answer is "the password factor is missing", so the browser goes through
     * the same path as any missing or stale factor (the denied handler for FACTOR_PASSWORD): sign in again (which a disabled account cannot), then the interrupted
     * request resumes. Like refresh (RefreshPolicy), an unreachable directory refuses rather than assumes; a
     * password sign-in could not succeed then either.
     */
    record ActiveAccount(AuthorizationManager<Object> factors, UserRepository users) implements AuthorizationManager<Object> {
        /** The DC's clock against ours: a sign-in right after changing the password must not loop. */
        private static final Duration CLOCK_SKEW = Duration.ofMinutes(1);
        private static final Set<String> SIGN_IN_FACTORS =
            Set.of(FactorGrantedAuthority.PASSWORD_AUTHORITY, FactorGrantedAuthority.WEBAUTHN_AUTHORITY);
        static final AuthorizationResult SIGN_IN_AGAIN = new FactorAuthorizationDecision(List.of(RequiredFactorError.createMissing(
            RequiredFactor.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY).build())));

        @Override public @Nullable AuthorizationResult authorize(Supplier<? extends @Nullable Authentication> authentication, Object object) {
            var decision = factors.authorize(authentication, object);
            if (decision == null || !decision.isGranted()) return decision;
            var current = authentication.get();
            return current != null && current.getPrincipal() instanceof DirectoryPrincipal principal
                && stillValid(principal, current) ? decision : SIGN_IN_AGAIN;
        }

        private boolean stillValid(DirectoryPrincipal principal, Authentication signIn) {
            try {
                return users.findActive(principal.user().id()).filter(user -> passwordUnchangedSince(user, signIn)).isPresent();
            } catch (UserRepository.AccessFailure ex) {
                return false;
            }
        }

        /** The directory's password is not newer than this sign-in's latest password or passkey factor. */
        static boolean passwordUnchangedSince(User user, Authentication signIn) {
            var changed = user.passwordChangedAt();
            var signedIn = lastSignIn(signIn);
            return changed.isEmpty() || (signedIn != null && signedIn.plus(CLOCK_SKEW).isAfter(changed.get()));
        }

        /** The latest password or passkey factor; an authenticator app code never stands alone. */
        private static @Nullable Instant lastSignIn(Authentication authentication) {
            return authentication.getAuthorities().stream()
                .filter(a -> a instanceof FactorGrantedAuthority f && SIGN_IN_FACTORS.contains(f.getAuthority()))
                .map(a -> ((FactorGrantedAuthority) a).getIssuedAt()).max(Instant::compareTo).orElse(null);
        }
    }

    /**
     * Second line behind the access rule on /oauth2/authorize (which runs before the endpoint): a principal
     * without both fresh factors is treated as not yet authenticated. Returning the unauthenticated request
     * makes the endpoint fall through to the login pages; with MFA satisfied it returns null, so the next
     * (framework) provider runs.
     * <p>
     * prompt=none requests are exempt from the access rule, so for them this gate is the only check. They
     * arrive anonymous when MFA is incomplete (PromptNoneWithoutMfa) and are deferred to the framework, which
     * answers login_required. An authenticated principal here would mean that conversion did not happen;
     * rather than defer (the framework would issue a code) it fails closed. It must not throw an ordinary
     * AuthenticationException: ProviderManager would then try the next provider with the same request.
     */
    record MfaGate(Class<? extends Authentication> type, AuthorizationManager<Object> requiredFactors) implements AuthenticationProvider {
        @Override public Authentication authenticate(Authentication request) throws AuthenticationException {
            var principal = (Authentication) request.getPrincipal();
            var decision = requiredFactors.authorize(() -> principal, null);
            if (decision != null && decision.isGranted()) return null;
            if (request instanceof OAuth2AuthorizationCodeRequestAuthenticationToken code && prompts(code).contains("none")) {
                if (principal instanceof AnonymousAuthenticationToken) return null;
                throw new InternalAuthenticationServiceException(
                    "prompt=none reached the MFA gate with an authenticated principal lacking factors");
            }
            return request;
        }
        @Override public boolean supports(Class<?> candidate) { return type.isAssignableFrom(candidate); }
    }

    /**
     * MfaGate for the device grant. Unlike the authorization endpoint, the verification endpoint does not hand an
     * unauthenticated result on to the login pages (it would report success), so missing factors are a denial.
     * Users reach it from /signin/device, which has them sign in first; this only stops a direct request, or a
     * consent submitted after the factors went stale.
     */
    record DeviceMfaGate(AuthorizationManager<Object> requiredFactors) implements AuthenticationProvider {
        @Override public Authentication authenticate(Authentication request) throws AuthenticationException {
            var decision = requiredFactors.authorize(() -> (Authentication) request.getPrincipal(), null);
            if (decision != null && decision.isGranted()) return null;
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.ACCESS_DENIED);
        }
        @Override public boolean supports(Class<?> candidate) {
            return OAuth2DeviceVerificationAuthenticationToken.class.isAssignableFrom(candidate)
                || OAuth2DeviceAuthorizationConsentAuthenticationToken.class.isAssignableFrom(candidate);
        }
    }

    /**
     * The framework refuses openid in a device authorization request (the device grant issues no ID token), but OIDC
     * clients ask for it there too: Incus requests its configured scopes, openid included. Neither OIDC nor RFC 8628
     * forbids it. The request is validated and issued without openid, then openid is put back among the requested
     * scopes, so consent shows it and the access token carries it (userinfo needs it). The ID token comes from
     * DeviceIdToken at the token endpoint.
     */
    record DeviceOpenIdScope(AuthenticationProvider framework, OAuth2AuthorizationService authorizations) implements AuthenticationProvider {
        private static final OAuth2TokenType DEVICE_CODE = new OAuth2TokenType(OAuth2ParameterNames.DEVICE_CODE);

        @Override public Authentication authenticate(Authentication request) throws AuthenticationException {
            var device = (OAuth2DeviceAuthorizationRequestAuthenticationToken) request;
            if (!device.getScopes().contains(OidcScopes.OPENID)) return framework.authenticate(request);
            if (!(device.getPrincipal() instanceof OAuth2ClientAuthenticationToken client) || client.getRegisteredClient() == null
                    || !client.getRegisteredClient().getScopes().contains(OidcScopes.OPENID)) {
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);
            }
            var others = new HashSet<>(device.getScopes());
            others.remove(OidcScopes.OPENID);
            var result = (OAuth2DeviceAuthorizationRequestAuthenticationToken) framework.authenticate(
                new OAuth2DeviceAuthorizationRequestAuthenticationToken(client, device.getAuthorizationUri(), others,
                    device.getAdditionalParameters()));
            var stored = authorizations.findByToken(result.getDeviceCode().getTokenValue(), DEVICE_CODE);
            authorizations.save(OAuth2Authorization.from(stored).attribute(OAuth2ParameterNames.SCOPE, new HashSet<>(device.getScopes())).build());
            return result;
        }
        @Override public boolean supports(Class<?> candidate) {
            return OAuth2DeviceAuthorizationRequestAuthenticationToken.class.isAssignableFrom(candidate);
        }
    }

    /**
     * The framework's device grant issues no ID token even when openid was authorized, but OIDC clients need one:
     * kubelogin fails without it, and the framework's own refresh then asserts an ID token exists for openid. Like
     * the refresh grant, one is issued whenever the authorized scopes include openid, with the same generator and
     * claims, and stored with the authorization (userinfo reads its claims). No nonce: RFC 8628 has no parameter for it.
     */
    record DeviceIdToken(AuthenticationProvider framework, OAuth2AuthorizationService authorizations,
            OAuth2TokenGenerator<? extends OAuth2Token> tokens) implements AuthenticationProvider {
        private static final OAuth2TokenType ID_TOKEN = new OAuth2TokenType(OidcParameterNames.ID_TOKEN);

        @Override public @Nullable Authentication authenticate(Authentication request) throws AuthenticationException {
            var issued = (OAuth2AccessTokenAuthenticationToken) framework.authenticate(request);
            if (issued == null || !issued.getAccessToken().getScopes().contains(OidcScopes.OPENID)) return issued;
            var authorization = authorizations.findByToken(issued.getAccessToken().getTokenValue(), OAuth2TokenType.ACCESS_TOKEN);
            if (authorization == null) throw new OAuth2AuthenticationException(OAuth2ErrorCodes.SERVER_ERROR);
            var generated = tokens.generate(DefaultOAuth2TokenContext.builder()
                .registeredClient(issued.getRegisteredClient())
                .principal(authorization.getAttribute(Principal.class.getName()))
                .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                .authorization(authorization)
                .authorizedScopes(authorization.getAuthorizedScopes())
                .authorizationGrantType(AuthorizationGrantType.DEVICE_CODE)
                .authorizationGrant(request)
                .tokenType(ID_TOKEN)
                .build());
            if (!(generated instanceof Jwt jwt)) throw new OAuth2AuthenticationException(OAuth2ErrorCodes.SERVER_ERROR);
            var idToken = new OidcIdToken(jwt.getTokenValue(), jwt.getIssuedAt(), jwt.getExpiresAt(), jwt.getClaims());
            authorizations.save(OAuth2Authorization.from(authorization)
                .token(idToken, metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, idToken.getClaims()))
                .build());
            var parameters = new HashMap<>(issued.getAdditionalParameters());
            parameters.put(OidcParameterNames.ID_TOKEN, idToken.getTokenValue());
            return new OAuth2AccessTokenAuthenticationToken(issued.getRegisteredClient(), (Authentication) issued.getPrincipal(),
                issued.getAccessToken(), issued.getRefreshToken(), parameters);
        }
        @Override public boolean supports(Class<?> candidate) { return framework.supports(candidate); }
    }

    /**
     * OIDC Core 11: a refresh token only when offline_access was granted. The framework's code and device grants issue
     * one to every client registered for the refresh grant (and the device grant fails outright on a token generator
     * that declines), so without offline_access the exchange is made for the client as registered without that grant.
     */
    record OfflineAccess(AuthenticationProvider framework, OAuth2AuthorizationService authorizations) implements AuthenticationProvider {
        private static final String SCOPE = "offline_access";
        private static final OAuth2TokenType CODE = new OAuth2TokenType(OAuth2ParameterNames.CODE);
        private static final OAuth2TokenType DEVICE_CODE = new OAuth2TokenType(OAuth2ParameterNames.DEVICE_CODE);

        @Override public @Nullable Authentication authenticate(Authentication request) throws AuthenticationException {
            if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken client) || client.getRegisteredClient() == null
                    || !client.getRegisteredClient().getAuthorizationGrantTypes().contains(AuthorizationGrantType.REFRESH_TOKEN)) {
                return framework.authenticate(request);
            }
            var authorization = switch (request) {
                case OAuth2AuthorizationCodeAuthenticationToken code -> authorizations.findByToken(code.getCode(), CODE);
                case OAuth2DeviceCodeAuthenticationToken device -> authorizations.findByToken(device.getDeviceCode(), DEVICE_CODE);
                default -> null;
            };
            // Unknown or still pending: the framework's to answer.
            if (authorization == null || authorization.getAuthorizedScopes().isEmpty()
                    || authorization.getAuthorizedScopes().contains(SCOPE)) {
                return framework.authenticate(request);
            }
            var withoutRefresh = new OAuth2ClientAuthenticationToken(RegisteredClient.from(client.getRegisteredClient())
                .authorizationGrantTypes(types -> types.remove(AuthorizationGrantType.REFRESH_TOKEN)).build(),
                client.getClientAuthenticationMethod(), client.getCredentials());
            return framework.authenticate(switch (request) {
                case OAuth2AuthorizationCodeAuthenticationToken code -> new OAuth2AuthorizationCodeAuthenticationToken(
                    code.getCode(), withoutRefresh, code.getRedirectUri(), code.getAdditionalParameters());
                case OAuth2DeviceCodeAuthenticationToken device -> new OAuth2DeviceCodeAuthenticationToken(
                    device.getDeviceCode(), withoutRefresh, device.getAdditionalParameters());
                default -> request;
            });
        }
        @Override public boolean supports(Class<?> candidate) { return framework.supports(candidate); }
    }

    /**
     * A framework provider with checks ahead of it. ProviderManager answers an ordinary AuthenticationException by
     * trying the next provider that supports the request, so a check registered as a provider of its own, ahead of
     * the framework's, refuses in vain: the framework's provider still issues. Wrapped, a refusal is the answer.
     * A check returns null to let the request through.
     */
    record Guarded(AuthenticationProvider framework, List<AuthenticationProvider> checks) implements AuthenticationProvider {
        @Override public @Nullable Authentication authenticate(Authentication request) throws AuthenticationException {
            for (var check : checks) {
                if (!check.supports(request.getClass())) continue;
                var result = check.authenticate(request);
                if (result != null) return result;
            }
            return framework.authenticate(request);
        }
        @Override public boolean supports(Class<?> type) { return framework.supports(type); }
    }

    /** A client disabled for login gets no device code either (requestPolicy covers the authorization endpoint). */
    record DeviceLoginEnabled() implements AuthenticationProvider {
        @Override public Authentication authenticate(Authentication request) throws AuthenticationException {
            if (request.getPrincipal() instanceof OAuth2ClientAuthenticationToken client && client.getRegisteredClient() != null
                    && !RegisteredClients.loginEnabled(client.getRegisteredClient())) {
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
            }
            return null;
        }
        @Override public boolean supports(Class<?> candidate) {
            return OAuth2DeviceAuthorizationRequestAuthenticationToken.class.isAssignableFrom(candidate);
        }
    }

    /** See MfaGate: converts prompt=none requests as anonymous unless the principal already holds full MFA. */
    record PromptNoneWithoutMfa(AuthenticationConverter delegate,
            AuthorizationManager<Object> requiredFactors) implements AuthenticationConverter {
        private static final Authentication ANONYMOUS = new AnonymousAuthenticationToken("iam-login", "anonymousUser",
            AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
        @Override public Authentication convert(HttpServletRequest request) {
            var converted = delegate.convert(request);
            if (!(converted instanceof OAuth2AuthorizationCodeRequestAuthenticationToken code) || !prompts(code).contains("none")) {
                return converted;
            }
            var principal = (Authentication) code.getPrincipal();
            var decision = requiredFactors.authorize(() -> principal, null);
            if (decision != null && decision.isGranted()) return converted;
            return new OAuth2AuthorizationCodeRequestAuthenticationToken(code.getAuthorizationUri(), code.getClientId(),
                ANONYMOUS, code.getRedirectUri(), code.getState(), code.getScopes(), code.getAdditionalParameters());
        }
    }

    private static boolean promptNone(HttpServletRequest request) {
        var prompt = request.getParameter("prompt");
        return "/oauth2/authorize".equals(request.getRequestURI()) && request.getParameter("response_type") != null
            && prompt != null && Set.of(prompt.trim().split("\\s+")).contains("none");
    }

    static Set<String> prompts(OAuth2AuthorizationCodeRequestAuthenticationToken code) {
        return code.getAdditionalParameters().get("prompt") instanceof String prompt
            ? Set.of(prompt.trim().split("\\s+")) : Set.of();
    }

    /**
     * The framework's redirect URI check (exact match), except that a localhost redirect URI may use any port
     * (RFC 9700 2.1 and 4.1.3: native apps listen on an ephemeral port). The framework allows that only for
     * loopback IP literals, so a client registering http://localhost/callback, as Claude Code does in its Client
     * ID Metadata Document, could never match. A registered URI with a port stays exact.
     */
    static void redirectUri(OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        OAuth2AuthorizationCodeRequestAuthenticationToken request = context.getAuthentication();
        var registered = request.getRedirectUri() == null ? null : withoutLocalhostPort(request.getRedirectUri());
        if (registered != null && context.getRegisteredClient().getRedirectUris().contains(registered)) return;
        OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR.accept(context);
    }

    /** http://localhost:{port}{path}[?query] without the port; null for anything else. */
    private static @Nullable String withoutLocalhostPort(String redirectUri) {
        try {
            var uri = new URI(redirectUri);
            if (!"http".equals(uri.getScheme()) || !"localhost".equals(uri.getHost()) || uri.getPort() == -1
                    || uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
                return null;
            }
            return "http://localhost" + Objects.requireNonNullElse(uri.getRawPath(), "")
                + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
        } catch (URISyntaxException ex) {
            return null;
        }
    }

    /**
     * Runs after the framework's own validation, so the client and redirect URI an error is sent to are
     * already verified.
     * <ul>
     * <li>A client disabled for login (client management) gets unauthorized_client.</li>
     * <li>Request objects are not supported. Ignoring them (the framework's default) silently drops the state
     * and nonce they carry; OIDC Core 6.1 requires request_not_supported instead. (request_uri never gets
     * here: the framework reads it as a pushed authorization request and rejects unknown ones itself.)</li>
     * </ul>
     */
    static void requestPolicy(OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        OAuth2AuthorizationCodeRequestAuthenticationToken code = context.getAuthentication();
        if (!RegisteredClients.loginEnabled(context.getRegisteredClient())) {
            throw new OAuth2AuthorizationCodeRequestAuthenticationException(new OAuth2Error(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT), code);
        }
        if (code.getAdditionalParameters().containsKey("request")) {
            throw new OAuth2AuthorizationCodeRequestAuthenticationException(new OAuth2Error("request_not_supported"), code);
        }
    }

    /**
     * RP-initiated logout whose id_token_hint names no live grant: a factor reset or a password change revokes the
     * account's grants and ends its sessions, while its applications still hold their ID tokens. A browser without a
     * signed-in user then has nothing left to sign out, so it goes to sign in. With a user signed in, the request stays
     * refused (the framework's answer): an unverifiable hint must not end a session.
     */
    static void logoutRefused(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception)
            throws IOException {
        var error = ((OAuth2AuthenticationException) exception).getError();
        var current = SecurityContextHolder.getContext().getAuthentication();
        if (OAuth2ErrorCodes.INVALID_TOKEN.equals(error.getErrorCode()) && !SIGNED_IN.isAuthenticated(current)) {
            response.sendRedirect(request.getContextPath() + "/signin");
            return;
        }
        response.sendError(HttpServletResponse.SC_BAD_REQUEST, error.toString());
    }

    private static final AuthenticationTrustResolver SIGNED_IN = new AuthenticationTrustResolverImpl();

    /** The ID token's claims, limited to the scopes on the presented access token. */
    static OidcUserInfo userInfo(OidcUserInfoAuthenticationContext context) {
        var scopes = context.getAccessToken().getScopes();
        var released = new HashSet<>(Set.of("sub"));
        SCOPE_CLAIMS.forEach((scope, claims) -> { if (scopes.contains(scope)) released.addAll(claims); });
        var idToken = context.getAuthorization().getToken(OidcIdToken.class).getToken().getClaims();
        var claims = new HashMap<String, Object>();
        idToken.forEach((name, value) -> { if (released.contains(name)) claims.put(name, value); });
        return new OidcUserInfo(claims);
    }

    private static final Map<String, List<String>> SCOPE_CLAIMS = Map.of(
        "profile", List.of("name", "preferred_username"),
        "email", List.of("email", "email_verified"),
        "groups", List.of("groups"));
    /**
     * What both discovery documents advertise beyond the framework's defaults: the scopes consent actually releases
     * (clients and conformance tests rely on them), public clients (none), and the extensions in use.
     */
    static void metadata(Map<String, Object> claims, boolean documents, boolean spiffe) {
        claims.put(IssuerIdentification.SUPPORTED, true);
        if (documents) claims.put(ClientIdMetadataDocuments.SUPPORTED, true);
        claims.put(OAuth2AuthorizationServerMetadataClaimNames.SCOPES_SUPPORTED, new ArrayList<>(SCOPES));
        var authentication = List.of(OAuth2AuthorizationServerMetadataClaimNames.TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED,
            OAuth2AuthorizationServerMetadataClaimNames.REVOCATION_ENDPOINT_AUTH_METHODS_SUPPORTED,
            OAuth2AuthorizationServerMetadataClaimNames.INTROSPECTION_ENDPOINT_AUTH_METHODS_SUPPORTED);
        values(claims, authentication.getFirst()).add(ClientAuthenticationMethod.NONE.getValue());
        // draft-ietf-oauth-spiffe-client-auth 4: advertised wherever client authentication applies.
        if (spiffe) authentication.forEach(name -> values(claims, name).add(SpiffeClients.SPIFFE_JWT.getValue()));
    }

    @SuppressWarnings("unchecked")
    private static List<String> values(Map<String, Object> claims, String name) {
        return (List<String>) claims.computeIfAbsent(name, key -> new ArrayList<String>());
    }

    private static final List<String> SCOPES = List.of("openid", "profile", "email", "groups", "offline_access");
    private static final List<String> CLAIMS = List.of("sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "sid",
        "name", "preferred_username", "email", "email_verified", "groups");

    /**
     * Refresh does not pass through login, so policy that must still hold is re-checked here: the client must
     * still be enabled for login, and the account must still have its subject and still exist, enabled, in the
     * directory, with no password change after the sign-in the grant came from (as ActiveAccount judges it).
     * Any of these changes stops refresh immediately (Hydra could not do this).
     */
    record RefreshPolicy(OAuth2AuthorizationService authorizations, Subjects subjects, UserRepository users)
            implements AuthenticationProvider {
        @Override public Authentication authenticate(Authentication request) throws AuthenticationException {
            var refresh = (OAuth2RefreshTokenAuthenticationToken) request;
            if (refresh.getPrincipal() instanceof OAuth2ClientAuthenticationToken client && client.getRegisteredClient() != null
                    && !RegisteredClients.loginEnabled(client.getRegisteredClient())) {
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
            }
            var authorization = authorizations.findByToken(refresh.getRefreshToken(), OAuth2TokenType.REFRESH_TOKEN);
            var stored = authorization == null ? null : authorization.<Authentication>getAttribute(Principal.class.getName());
            if (stored != null && stored.getPrincipal() instanceof DirectoryPrincipal principal
                    && (subjects.find(principal.user().id()).isEmpty() || !stillValid(principal.user().id(), stored))) {
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
            }
            return null; // allowed: the framework's refresh provider does the actual work
        }
        @Override public boolean supports(Class<?> type) { return OAuth2RefreshTokenAuthenticationToken.class.isAssignableFrom(type); }

        private boolean stillValid(User.UserId id, Authentication signIn) {
            try {
                return users.findActive(id).filter(user -> ActiveAccount.passwordUnchangedSince(user, signIn)).isPresent();
            } catch (UserRepository.AccessFailure ex) {
                // Directory unreachable: no new tokens, but the grant stays valid for a retry.
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.SERVER_ERROR);
            }
        }
    }

    @Bean Subjects subjects(DSLContext db) {
        return new Subjects(db);
    }

    @Bean ResourceIndicators resourceIndicators(Properties properties) {
        return new ResourceIndicators(properties.resources());
    }

    @Bean OAuth2TokenCustomizer<JwtEncodingContext> claims(Subjects subjects, ResourceIndicators resources) {
        return context -> {
            var scopes = context.getAuthorizedScopes();
            // Every access token, a machine's (client_credentials) as much as a person's.
            if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                // RFC 9068 2.2: required; the framework leaves it out.
                context.getClaims().claim(OAuth2ParameterNames.CLIENT_ID, context.getRegisteredClient().getClientId());
            }
            if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType()) && !scopes.isEmpty()) {
                // RFC 9068 2.2.3: a space-delimited string. The framework writes an array, which strict
                // resource servers (Incus, via zitadel/oidc) fail to parse and treat as unauthenticated.
                context.getClaims().claim(OAuth2ParameterNames.SCOPE, String.join(" ", scopes));
            }
            if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                var resource = resource(context, resources);
                if (resource != null) {
                    context.getClaims().audience(List.of(resource));
                } else if (context.getRegisteredClient().getClientSettings().getSetting(RegisteredClients.AUDIENCES) != null) {
                    // Resource audiences registered for the client, when the request names no resource.
                    context.getClaims().audience(RegisteredClients.tokenAudiences(context.getRegisteredClient()));
                }
            }
            if (!(context.getPrincipal().getPrincipal() instanceof DirectoryPrincipal principal)) return;
            var user = principal.user();
            context.getClaims().subject(subjects.issue(user.id()));
            if (scopes.contains("groups")) {
                context.getClaims().claim("groups", user.memberships().stream().map(User.GroupMembership::name).toList());
            }
            if (OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue())) {
                if (scopes.contains("profile")) {
                    context.getClaims().claim("preferred_username", user.username()).claim("name", user.displayName());
                }
                if (scopes.contains("email") && !user.email().isBlank()) {
                    context.getClaims().claim("email", user.email()).claim("email_verified", false);
                }
            }
        };
    }

    /** The resource (ResourceIndicators) an authorization-code or refresh grant issues access tokens for, if any. */
    private static @Nullable String resource(JwtEncodingContext context, ResourceIndicators resources) {
        var grantType = context.getAuthorizationGrantType();
        if (!AuthorizationGrantType.AUTHORIZATION_CODE.equals(grantType) && !AuthorizationGrantType.REFRESH_TOKEN.equals(grantType)) return null;
        var authorization = context.getAuthorization();
        if (authorization == null || !(context.getAuthorizationGrant() instanceof OAuth2AuthorizationGrantAuthenticationToken grant)) return null;
        return resources.audience(authorization, grant.getAdditionalParameters());
    }

    @Bean RegisteredClientRepository registeredClients(JdbcOperations jdbc, MetadataDocumentClientRepository registrations,
            ClientIdMetadataDocuments.Fetcher documents) {
        return new ClientIdMetadataDocuments.Clients(new JdbcRegisteredClientRepository(jdbc), registrations, documents, Clock.systemUTC());
    }

    @Bean MetadataDocumentRegistrations metadataDocumentRegistrations(DSLContext db, JdbcOperations jdbc,
            PlatformTransactionManager transactions, Properties properties) {
        var reserved = new HashSet<>(properties.resources());
        reserved.add(String.valueOf(properties.issuer()));
        return new MetadataDocumentRegistrations(db, new TransactionTemplate(transactions), new JdbcRegisteredClientRepository(jdbc), reserved);
    }

    /**
     * Deprecated: documents allowed in configuration before the API existed are registered once, with the scopes they
     * were granted then. Register them through the API and remove the setting; removing only the setting keeps them.
     */
    @Bean ApplicationRunner configuredMetadataDocuments(MetadataDocumentClientRepository registrations, Properties properties) {
        return arguments -> {
            if (properties.clientIdMetadataDocuments().isEmpty()) return;
            LOG.warn("iam.authorization-server.client-id-metadata-documents is deprecated: register the documents through "
                + "/api/iam/metadata-document-clients and remove the setting");
            for (var url : properties.clientIdMetadataDocuments()) {
                if (registrations.find(url).isPresent()) continue;
                try {
                    registrations.create(new MetadataDocumentClient(url, Set.copyOf(SCOPES), Set.of(), true));
                } catch (ClientRepositoryException ex) {
                    // Another replica registered it first.
                }
            }
        };
    }

    @Bean ClientIdMetadataDocuments.Fetcher clientIdMetadataDocuments() {
        return ClientIdMetadataDocuments.Http.withoutSpecialUseAddresses();
    }

    // The stored authorization carries the authenticated principal for later refreshes; the directory
    // snapshot must be on Jackson's allowlist for that to deserialize.
    @Bean OAuth2AuthorizationService authorizations(JdbcOperations jdbc, RegisteredClientRepository clients,
            PlatformTransactionManager transactions) {
        var service = new JdbcOAuth2AuthorizationService(jdbc, clients);
        var json = PrincipalJson.mapper(getClass().getClassLoader());
        var rows = new JdbcOAuth2AuthorizationService.JsonMapperOAuth2AuthorizationRowMapper(clients, json);
        service.setAuthorizationRowMapper(rows);
        service.setAuthorizationParametersMapper(new JdbcOAuth2AuthorizationService.JsonMapperOAuth2AuthorizationParametersMapper(json));
        return new OneConnection.Authorizations(service, new TransactionTemplate(transactions));
    }

    @Bean ExpiredAuthorizations expiredAuthorizations(DSLContext db) {
        return new ExpiredAuthorizations(db, Clock.systemUTC());
    }

    @Bean OAuth2AuthorizationConsentService consents(JdbcOperations jdbc, RegisteredClientRepository clients,
            PlatformTransactionManager transactions) {
        return new OneConnection.Consents(new JdbcOAuth2AuthorizationConsentService(jdbc, clients), new TransactionTemplate(transactions));
    }

    // All configured keys: the JWKS endpoint publishes their public halves; userinfo verifies against them.
    @Bean JWKSource<SecurityContext> jwkSource(Properties properties) {
        return new ImmutableJWKSet<>(new JWKSet(List.copyOf(SigningKeys.load(properties.signingKeys()))));
    }

    // Signing uses the first key only; the framework takes a JwtEncoder bean over building one from all keys.
    /** The framework's generators, except that refresh tokens also go to public clients (PublicClients). */
    @Bean OAuth2TokenGenerator<?> tokenGenerator(JwtEncoder encoder, OAuth2TokenCustomizer<JwtEncodingContext> claims) {
        var jwt = new JwtGenerator(encoder);
        jwt.setJwtCustomizer(claims);
        return new DelegatingOAuth2TokenGenerator(jwt, new OAuth2AccessTokenGenerator(), new PublicClients.RefreshTokens());
    }

    @Bean JwtEncoder jwtEncoder(Properties properties) {
        return new NimbusJwtEncoder(
            new ImmutableJWKSet<>(new JWKSet(SigningKeys.load(properties.signingKeys()).getFirst())));
    }

    @Bean JwtDecoder jwtDecoder(JWKSource<SecurityContext> keys) {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(keys);
    }

    @Bean AuthorizationServerSettings authorizationServerSettings(Properties properties) {
        return AuthorizationServerSettings.builder().issuer(properties.issuer().toString()).build();
    }
}
