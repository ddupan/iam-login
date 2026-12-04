package top.ddupan.iam.login.configuration;

import java.util.Set;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationToken;

/**
 * The user's answer on the consent page (ConsentController). "Allow" submits decision=allow with the requested
 * scopes, "deny" submits neither. The answer cannot be read from the scopes alone: a request may name only a
 * resource (RFC 8707) and carry none.
 */
final class ConsentDecision {
    static final String PARAMETER = "decision";
    static final String ALLOW = "allow";

    private ConsentDecision() {
    }

    static boolean approved(OAuth2AuthorizationConsentAuthenticationToken decision) {
        return ALLOW.equals(decision.getAdditionalParameters().get(PARAMETER));
    }

    /**
     * Anything but "allow" approves nothing. The framework would still approve the requested scopes consented to
     * earlier and issue a code for them; with nothing approved it answers access_denied and withdraws the earlier
     * consent.
     */
    static void denialRevokes(OAuth2AuthorizationConsentAuthenticationContext context) {
        if (!approved(context.getAuthentication())) context.getAuthorizationConsent().authorities(Set::clear);
    }
}
