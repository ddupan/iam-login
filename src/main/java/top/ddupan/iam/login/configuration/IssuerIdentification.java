package top.ddupan.iam.login.configuration;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.web.DefaultRedirectStrategy;
import org.springframework.security.web.RedirectStrategy;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

/**
 * RFC 9207: every authorization response, success or error, names this issuer in {@code iss}, so a client talking
 * to several authorization servers can tell which one answered (mix-up attacks). Client ID Metadata Documents
 * (draft-ietf-oauth-client-id-metadata-document-03, 7) require it. The framework's own handlers, which these
 * replace, send the same responses without {@code iss}.
 */
record IssuerIdentification(String issuer) implements AuthenticationSuccessHandler, AuthenticationFailureHandler {
    /** RFC 9207 3: the authorization server metadata parameter. */
    static final String SUPPORTED = "authorization_response_iss_parameter_supported";
    private static final RedirectStrategy REDIRECTS = new DefaultRedirectStrategy();

    @Override public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
            Authentication authentication) throws IOException {
        var authorization = (OAuth2AuthorizationCodeRequestAuthenticationToken) authentication;
        var code = authorization.getAuthorizationCode();
        if (authorization.getRedirectUri() == null || code == null) throw new IllegalStateException("No authorization code to send");
        var uri = UriComponentsBuilder.fromUriString(authorization.getRedirectUri())
            .queryParam(OAuth2ParameterNames.CODE, code.getTokenValue());
        redirect(request, response, uri, authorization.getState());
    }

    /** Without a verified redirect URI there is nobody to tell: the browser gets an error page. */
    @Override public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
            AuthenticationException exception) throws IOException {
        var oauth = (OAuth2AuthenticationException) exception;
        var authorization = exception instanceof OAuth2AuthorizationCodeRequestAuthenticationException failed
            ? failed.getAuthorizationCodeRequestAuthentication() : null;
        if (authorization == null || !StringUtils.hasText(authorization.getRedirectUri())) {
            response.sendError(HttpStatus.BAD_REQUEST.value(), oauth.getError().toString());
            return;
        }
        var error = oauth.getError();
        var uri = UriComponentsBuilder.fromUriString(authorization.getRedirectUri())
            .queryParam(OAuth2ParameterNames.ERROR, error.getErrorCode());
        if (StringUtils.hasText(error.getDescription())) {
            uri.queryParam(OAuth2ParameterNames.ERROR_DESCRIPTION, encode(error.getDescription()));
        }
        if (StringUtils.hasText(error.getUri())) uri.queryParam(OAuth2ParameterNames.ERROR_URI, encode(error.getUri()));
        redirect(request, response, uri, authorization.getState());
    }

    private void redirect(HttpServletRequest request, HttpServletResponse response, UriComponentsBuilder uri,
            @Nullable String state) throws IOException {
        if (StringUtils.hasText(state)) uri.queryParam(OAuth2ParameterNames.STATE, encode(state));
        uri.queryParam("iss", encode(issuer));
        // build(true): every component above is already encoded.
        REDIRECTS.sendRedirect(request, response, uri.build(true).toUriString());
    }

    private static String encode(String value) { return UriUtils.encode(value, StandardCharsets.UTF_8); }
}
