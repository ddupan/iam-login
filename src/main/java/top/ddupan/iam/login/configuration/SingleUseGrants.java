package top.ddupan.iam.login.configuration;

import java.util.Objects;
import org.jooq.DSLContext;
import org.jooq.Field;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceCodeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import static top.ddupan.iam.login.persistence.schema.Tables.OAUTH2_AUTHORIZATION;

/**
 * An authorization code, refresh token or device code is exchanged once. The framework reads the authorization,
 * checks the grant in memory and writes the result back; here that runs in one transaction that first locks the
 * authorization holding the grant. A concurrent exchange waits, then finds the grant used (a code: refused, and the
 * framework revokes the tokens issued with it, RFC 6749 4.1.2) or gone (a rotated refresh token). A refusal commits,
 * so that revocation is kept. Read committed: after the wait the framework's own lookup must see the committed
 * exchange, which MySQL's default (repeatable read) would hide behind an earlier snapshot.
 */
record SingleUseGrants(AuthenticationProvider provider, DSLContext db, TransactionOperations transactions)
        implements AuthenticationProvider {

    SingleUseGrants(AuthenticationProvider provider, DSLContext db, PlatformTransactionManager transactions) {
        this(provider, db, readCommitted(transactions));
    }

    private static TransactionOperations readCommitted(PlatformTransactionManager transactions) {
        var template = new TransactionTemplate(transactions);
        template.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
        return template;
    }

    @Override public @Nullable Authentication authenticate(Authentication request) throws AuthenticationException {
        var grant = grant(request);
        if (grant == null) return provider.authenticate(request);
        var outcome = Objects.requireNonNull(transactions.execute(status -> {
            db.select(OAUTH2_AUTHORIZATION.ID).from(OAUTH2_AUTHORIZATION).where(grant.column().eq(grant.value())).forUpdate().fetch();
            try {
                return new Outcome(provider.authenticate(request), null);
            } catch (OAuth2AuthenticationException refused) {
                return new Outcome(null, refused);
            }
        }));
        if (outcome.refused() != null) throw outcome.refused();
        return outcome.issued();
    }

    @Override public boolean supports(Class<?> type) { return provider.supports(type); }

    private static @Nullable Grant grant(Authentication request) {
        return switch (request) {
            case OAuth2AuthorizationCodeAuthenticationToken code -> new Grant(OAUTH2_AUTHORIZATION.AUTHORIZATION_CODE_VALUE, code.getCode());
            case OAuth2RefreshTokenAuthenticationToken refresh -> new Grant(OAUTH2_AUTHORIZATION.REFRESH_TOKEN_VALUE, refresh.getRefreshToken());
            case OAuth2DeviceCodeAuthenticationToken device -> new Grant(OAUTH2_AUTHORIZATION.DEVICE_CODE_VALUE, device.getDeviceCode());
            default -> null;
        };
    }

    private record Grant(Field<String> column, String value) {}
    private record Outcome(@Nullable Authentication issued, @Nullable OAuth2AuthenticationException refused) {}
}
