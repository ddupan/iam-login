package top.ddupan.iam.login.configuration;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;

/**
 * Resource Indicators (RFC 8707; section numbers below refer to it). A client names the resource server it wants a
 * token for, and the access token is audience-restricted to that resource (2) instead of carrying the client's own
 * audiences. MCP clients send the MCP server's URL this way, in the authorization request and again in the token
 * request.
 * <p>
 * Only configured resources are accepted, and at most one per request (3 encourages one, and lets an authorization
 * server refuse more); anything else is invalid_target. Scheme and host are compared case-insensitively, the rest as
 * written; the configured spelling becomes the audience. The token endpoint keeps a code or refresh token to the
 * resource it was granted for (2.2). Other requests that name a resource are refused rather than given a token for
 * a different audience. Consent covers a client, a resource and each scope together: a scope consented to for one
 * resource is asked for again for another.
 */
final class ResourceIndicators {
    static final String INVALID_TARGET = "invalid_target";
    private static final String AUTHORITY_PREFIX = "RESOURCE_";

    /** Comparison form to configured spelling. */
    private final Map<String, String> resources = new LinkedHashMap<>();

    ResourceIndicators(List<String> configured) {
        for (var resource : configured) {
            var key = key(resource);
            // Consent authorities are stored comma-separated.
            if (key == null || resource.contains(",")) {
                throw new IllegalArgumentException("iam.authorization-server.resources: not an absolute URI without fragment: " + resource);
            }
            if (resources.putIfAbsent(key, resource) != null) {
                throw new IllegalArgumentException("iam.authorization-server.resources: listed twice: " + resource);
            }
        }
    }

    /** The configured resource the request parameters name, or null when they name none. */
    @Nullable String requested(Map<String, Object> parameters) {
        var value = parameters.get(OAuth2ParameterNames.RESOURCE);
        if (value == null) return null;
        // Several values arrive as an array.
        if (!(value instanceof String single)) throw invalidTarget();
        var key = key(single);
        var resource = key == null ? null : resources.get(key);
        if (resource == null) throw invalidTarget();
        return resource;
    }

    /**
     * The resource the access tokens of an authorization-code or refresh grant are for: the one the token request
     * names, else the one granted. A token request may not name another (2.2); a resource no longer configured is
     * refused too.
     */
    @Nullable String audience(OAuth2Authorization authorization, Map<String, Object> tokenRequest) {
        OAuth2AuthorizationRequest request = authorization.getAttribute(OAuth2AuthorizationRequest.class.getName());
        var granted = request == null ? null : requested(request.getAdditionalParameters());
        var asked = requested(tokenRequest);
        if (asked != null && !asked.equals(granted)) throw invalidTarget();
        return granted;
    }

    /** Authorization request validation: runs after the framework's, so the error goes to a verified redirect URI. */
    void validate(OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        OAuth2AuthorizationCodeRequestAuthenticationToken request = context.getAuthentication();
        try {
            requested(request.getAdditionalParameters());
        } catch (OAuth2AuthenticationException ex) {
            throw new OAuth2AuthorizationCodeRequestAuthenticationException(ex.getError(), request);
        }
    }

    /**
     * Without a resource, the framework's rule (its own predicate is private: openid alone needs no consent, otherwise
     * every requested scope must have been consented to). With one, the resource and each requested scope for it.
     */
    boolean consentRequired(OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        if (!context.getRegisteredClient().getClientSettings().isRequireAuthorizationConsent()) return false;
        var request = context.getAuthorizationRequest();
        if (request == null) return true;
        var consent = context.getAuthorizationConsent();
        var resource = requested(request.getAdditionalParameters());
        var scopes = request.getScopes();
        if (resource != null) return consent == null || !consent.getAuthorities().containsAll(authorities(resource, scopes));
        if (scopes.equals(Set.of(OidcScopes.OPENID))) return false;
        return consent == null || !consent.getScopes().containsAll(scopes);
    }

    /** An approval also remembers the resource it was given for, and each scope approved with it. */
    void remember(OAuth2AuthorizationConsentAuthenticationContext context) {
        OAuth2AuthorizationConsentAuthenticationToken decision = context.getAuthentication();
        var request = context.getAuthorizationRequest();
        if (!ConsentDecision.approved(decision) || request == null) return;
        var resource = requested(request.getAdditionalParameters());
        if (resource == null) return;
        var approved = new LinkedHashSet<>(decision.getScopes());
        approved.retainAll(request.getScopes());
        // As the framework does: openid comes with any approval of a request for it.
        if (request.getScopes().contains(OidcScopes.OPENID)) approved.add(OidcScopes.OPENID);
        context.getAuthorizationConsent().authorities(granted -> granted.addAll(authorities(resource, approved)));
    }

    /** The resource itself, so that a request without scopes can be consented to, and each scope paired with it. */
    private static Set<GrantedAuthority> authorities(String resource, Set<String> scopes) {
        var authorities = new LinkedHashSet<GrantedAuthority>();
        authorities.add(new SimpleGrantedAuthority(AUTHORITY_PREFIX + resource));
        // Scope tokens contain no space (RFC 6749 3.3); configured resources contain no comma.
        scopes.forEach(scope -> authorities.add(new SimpleGrantedAuthority(AUTHORITY_PREFIX + resource + " " + scope)));
        return authorities;
    }

    private static OAuth2AuthenticationException invalidTarget() {
        return new OAuth2AuthenticationException(new OAuth2Error(INVALID_TARGET, "OAuth 2.0 Parameter: resource",
            "https://datatracker.ietf.org/doc/html/rfc8707#section-2"));
    }

    /** 2: an absolute URI without fragment, scheme and host lower-cased. Null when it is not one. */
    private static @Nullable String key(String value) {
        try {
            var uri = new URI(value);
            if (!uri.isAbsolute() || uri.getRawFragment() != null) return null;
            var scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            if (uri.isOpaque()) return scheme + ":" + uri.getRawSchemeSpecificPart();
            if (uri.getHost() == null || uri.getRawUserInfo() != null) return null;
            return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT) + (uri.getPort() == -1 ? "" : ":" + uri.getPort())
                + uri.getRawPath() + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
        } catch (URISyntaxException ex) {
            return null;
        }
    }

    /**
     * Token endpoint: an authorization-code or refresh request may name only the resource granted; other grants
     * support no resource at all. Token exchange keeps the framework's own handling of the parameter. Defers (null)
     * to the framework's providers, which issue the token.
     */
    record TokenRequests(ResourceIndicators resources, OAuth2AuthorizationService authorizations) implements AuthenticationProvider {
        private static final OAuth2TokenType CODE = new OAuth2TokenType(OAuth2ParameterNames.CODE);

        @Override public @Nullable Authentication authenticate(Authentication request) throws AuthenticationException {
            var grant = (OAuth2AuthorizationGrantAuthenticationToken) request;
            var parameters = grant.getAdditionalParameters();
            if (grant instanceof OAuth2TokenExchangeAuthenticationToken || !parameters.containsKey(OAuth2ParameterNames.RESOURCE)) return null;
            var authorization = switch (grant) {
                case OAuth2AuthorizationCodeAuthenticationToken code -> authorizations.findByToken(code.getCode(), CODE);
                case OAuth2RefreshTokenAuthenticationToken refresh ->
                    authorizations.findByToken(refresh.getRefreshToken(), OAuth2TokenType.REFRESH_TOKEN);
                default -> throw invalidTarget();
            };
            // An unknown code or refresh token is the framework's to reject (invalid_grant).
            if (authorization != null) resources.audience(authorization, parameters);
            return null;
        }
        @Override public boolean supports(Class<?> type) { return OAuth2AuthorizationGrantAuthenticationToken.class.isAssignableFrom(type); }
    }

    /** The device grant has no resource support: its device authorization request may not name one. */
    record DeviceAuthorizations() implements AuthenticationProvider {
        @Override public @Nullable Authentication authenticate(Authentication request) throws AuthenticationException {
            if (((OAuth2DeviceAuthorizationRequestAuthenticationToken) request).getAdditionalParameters()
                    .containsKey(OAuth2ParameterNames.RESOURCE)) throw invalidTarget();
            return null;
        }
        @Override public boolean supports(Class<?> type) {
            return OAuth2DeviceAuthorizationRequestAuthenticationToken.class.isAssignableFrom(type);
        }
    }
}
