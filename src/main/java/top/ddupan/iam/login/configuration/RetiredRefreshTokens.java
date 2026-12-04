package top.ddupan.iam.login.configuration;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.util.HexFormat;
import org.jooq.DSLContext;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;
import static top.ddupan.iam.login.persistence.schema.Tables.OAUTH2_AUTHORIZATION;
import static top.ddupan.iam.login.persistence.schema.Tables.OAUTH2_REGISTERED_CLIENT;
import static top.ddupan.iam.login.persistence.schema.Tables.RETIRED_REFRESH_TOKENS;

/**
 * Refresh token rotation with reuse detection (RFC 9700 4.14.2). A refresh token replaced by rotation is kept (as its
 * SHA-256) with its authorization until it would have expired, when {@link ExpiredAuthorizations} removes it;
 * presented again later than {@code grace} after it was replaced, it ends that authorization. Within {@code grace} it
 * is only refused: processes sharing one token cache refresh at the same time, and all but one present the token just
 * replaced. Either way the request gets the framework's invalid_grant. Runs inside {@link SingleUseGrants}'
 * transaction, which holds the authorization's lock while it rotates.
 */
record RetiredRefreshTokens(AuthenticationProvider provider, DSLContext db, Clock clock, Duration grace)
        implements AuthenticationProvider {
    private static final Logger LOG = LoggerFactory.getLogger(RetiredRefreshTokens.class);

    @Override public @Nullable Authentication authenticate(Authentication request) throws AuthenticationException {
        if (!(request instanceof OAuth2RefreshTokenAuthenticationToken refresh)) return provider.authenticate(request);
        var presented = refresh.getRefreshToken();
        var authorization = db.select(OAUTH2_AUTHORIZATION.ID, OAUTH2_AUTHORIZATION.REFRESH_TOKEN_EXPIRES_AT)
            .from(OAUTH2_AUTHORIZATION).where(OAUTH2_AUTHORIZATION.REFRESH_TOKEN_VALUE.eq(presented)).fetchOne();
        if (authorization == null) {
            revokeIfRetiredBeforeGrace(hash(presented));
            return provider.authenticate(request);
        }
        var issued = provider.authenticate(request);
        if (issued instanceof OAuth2AccessTokenAuthenticationToken tokens && tokens.getRefreshToken() != null
                && !presented.equals(tokens.getRefreshToken().getTokenValue())) {
            db.insertInto(RETIRED_REFRESH_TOKENS).set(RETIRED_REFRESH_TOKENS.TOKEN_HASH, hash(presented))
                .set(RETIRED_REFRESH_TOKENS.AUTHORIZATION_ID, authorization.value1())
                .set(RETIRED_REFRESH_TOKENS.RETIRED_AT, clock.instant().atOffset(ZoneOffset.UTC))
                .set(RETIRED_REFRESH_TOKENS.EXPIRES_AT, authorization.value2()).execute();
        }
        return issued;
    }

    @Override public boolean supports(Class<?> type) { return provider.supports(type); }

    private void revokeIfRetiredBeforeGrace(String hash) {
        var revoked = db.select(OAUTH2_AUTHORIZATION.ID, OAUTH2_REGISTERED_CLIENT.CLIENT_ID)
            .from(RETIRED_REFRESH_TOKENS)
            .join(OAUTH2_AUTHORIZATION).on(OAUTH2_AUTHORIZATION.ID.eq(RETIRED_REFRESH_TOKENS.AUTHORIZATION_ID))
            .join(OAUTH2_REGISTERED_CLIENT).on(OAUTH2_REGISTERED_CLIENT.ID.eq(OAUTH2_AUTHORIZATION.REGISTERED_CLIENT_ID))
            .where(RETIRED_REFRESH_TOKENS.TOKEN_HASH.eq(hash),
                RETIRED_REFRESH_TOKENS.RETIRED_AT.lt(clock.instant().minus(grace).atOffset(ZoneOffset.UTC)))
            .fetchOne();
        if (revoked == null) return;
        if (db.deleteFrom(OAUTH2_AUTHORIZATION).where(OAUTH2_AUTHORIZATION.ID.eq(revoked.value1())).execute() > 0) {
            LOG.warn("A replaced refresh token was presented again: revoked authorization {} of client {}",
                revoked.value1(), revoked.value2());
        }
    }

    private static String hash(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }
}
