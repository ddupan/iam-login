package top.ddupan.iam.login.configuration;

import io.micrometer.core.instrument.MeterRegistry;
import java.util.Optional;
import java.util.TreeSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceVerificationAuthenticationToken;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationRequestToken;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import top.ddupan.iam.login.authentication.infrastructure.security.DirectoryPrincipal;
import top.ddupan.iam.login.authentication.infrastructure.security.SignInThrottledException;
import top.ddupan.iam.login.authentication.infrastructure.totp.TotpCode;
import top.ddupan.iam.login.authentication.infrastructure.webauthn.MfaPolicy;

/**
 * Sign-in factors, consent decisions and refresh token reuse on the iam.audit.* loggers, one line each; sign-ins
 * from Spring Security's authentication events (every authentication manager given the AuthenticationEventPublisher
 * bean). Sign-in attempts are also counted (iam.signin.attempts, by factor and outcome). Lines carry names, the
 * client and the client address; never what was submitted to prove them.
 */
final class SecurityAudit {
    private static final Logger SIGNIN = LoggerFactory.getLogger("iam.audit.signin");
    private static final Logger CONSENT = LoggerFactory.getLogger("iam.audit.consent");
    private static final Logger TOKENS = LoggerFactory.getLogger("iam.audit.tokens");
    private static final int MAX_NAME = 128;
    private final MeterRegistry meters;

    SecurityAudit(MeterRegistry meters) {
        this.meters = meters;
    }

    @EventListener
    void succeeded(AuthenticationSuccessEvent event) {
        var authentication = event.getAuthentication();
        if (authentication instanceof OAuth2DeviceVerificationAuthenticationToken device) {
            CONSENT.info("consent action=approve-device client={} user={} address={}", device.getClientId(),
                user(device.getPrincipal()), address());
            return;
        }
        if (!(authentication.getPrincipal() instanceof DirectoryPrincipal principal)) return;
        factor(authentication).ifPresent(factor -> signIn(factor, "success", principal.user().username()));
    }

    @EventListener
    void failed(AbstractAuthenticationFailureEvent event) {
        var factor = switch (event.getAuthentication()) {
            case UsernamePasswordAuthenticationToken password -> "password";
            case TotpCode code -> "totp";
            case WebAuthnAuthenticationRequestToken passkey -> "passkey";
            default -> null;
        };
        if (factor == null) return;
        var outcome = switch (event.getException()) {
            case SignInThrottledException throttled -> "throttled";
            case AuthenticationServiceException unavailable -> "unavailable";
            default -> "failure";
        };
        // A password attempt names its account; a second factor belongs to whoever holds the password step.
        var name = factor.equals("password") ? printable(event.getAuthentication().getName())
            : user(SecurityContextHolder.getContext().getAuthentication());
        signIn(factor, outcome, name);
    }

    /** The decision on the consent page: approved scopes (the remembered consent), or none for a denial. */
    static void consent(OAuth2AuthorizationConsentAuthenticationContext context) {
        var granted = new TreeSet<String>();
        context.getAuthorizationConsent().authorities(authorities ->
            authorities.stream().map(GrantedAuthority::getAuthority).forEach(granted::add));
        var scopes = granted.stream().filter(a -> a.startsWith("SCOPE_")).map(a -> a.substring("SCOPE_".length())).toList();
        // The framework answers access_denied when the consent ends up empty.
        CONSENT.info("consent action={} client={} user={} scopes={} address={}", granted.isEmpty() ? "deny" : "grant",
            context.getRegisteredClient().getClientId(), user(context.getAuthentication().getPrincipal()),
            String.join(",", scopes), address());
    }

    /**
     * A refresh token replaced longer ago than the grace period came back, and its authorization was revoked. The
     * one line at WARN: the token has leaked. {@code client} owns the authorization, {@code presenter} authenticated
     * the request; they differ when the token was presented with another client's credentials. {@code account} is the
     * authorization's principal name (directory and account id), not a username.
     */
    static void refreshTokenReuse(String authorization, String client, String presenter, String account) {
        TOKENS.warn("refresh-reuse action=revoke authorization={} client={} presenter={} account={} address={}",
            authorization, client, printable(presenter), printable(account), address());
    }

    private void signIn(String factor, String outcome, String user) {
        SIGNIN.info("signin factor={} outcome={} user={} address={}", factor, outcome, user, address());
        meters.counter("iam.signin.attempts", "factor", factor, "outcome", outcome).increment();
    }

    private static Optional<String> factor(Authentication authentication) {
        for (var authority : authentication.getAuthorities()) {
            if (!(authority instanceof FactorGrantedAuthority)) continue;
            switch (authority.getAuthority()) {
                case FactorGrantedAuthority.PASSWORD_AUTHORITY -> { return Optional.of("password"); }
                case FactorGrantedAuthority.WEBAUTHN_AUTHORITY -> { return Optional.of("passkey"); }
                case MfaPolicy.TOTP_AUTHORITY -> { return Optional.of("totp"); }
                default -> { }
            }
        }
        return Optional.empty();
    }

    private static String user(Object principal) {
        if (principal instanceof Authentication authentication) principal = authentication.getPrincipal();
        return principal instanceof DirectoryPrincipal directory ? directory.user().username() : "";
    }

    /** As typed into the form: one token on one line, whatever was entered. */
    private static String printable(String name) {
        if (name == null) return "";
        var value = name.length() > MAX_NAME ? name.substring(0, MAX_NAME) : name;
        return value.codePoints().map(c -> Character.isISOControl(c) || Character.isWhitespace(c) || c == '=' ? '_' : c)
            .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString();
    }

    static String address() {
        return RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes request
            ? request.getRequest().getRemoteAddr() : "";
    }
}
