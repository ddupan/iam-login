package top.ddupan.iam.login.authentication.infrastructure.persistence;

import java.util.function.Supplier;
import org.jooq.DSLContext;
import org.jspecify.annotations.Nullable;
import org.springframework.transaction.support.TransactionTemplate;
import static top.ddupan.iam.login.persistence.schema.Tables.OAUTH2_AUTHORIZATION;
import static top.ddupan.iam.login.persistence.schema.Tables.SECOND_FACTOR_LOCKS;
import static top.ddupan.iam.login.persistence.schema.Tables.SPRING_SESSION;

/**
 * Serializes changes to one account's second factors (passkeys and the authenticator app) across sessions and
 * processes: an upsert locks the account's row in second_factor_locks until the transaction ends, so adding and
 * removing see each other and the last factor cannot be removed twice. A table of its own: an account with only an
 * authenticator app has no WebAuthn user entity to lock, and an upsert locks the same way in PostgreSQL and MySQL.
 */
public final class CredentialRegistration {
    private final DSLContext db;
    private final TransactionTemplate transactions;

    public CredentialRegistration(DSLContext db, TransactionTemplate transactions) {
        this.db = db;
        this.transactions = transactions;
    }

    public <T> T register(String owner, Supplier<T> registration) {
        return transactions.execute(status -> {
            db.insertInto(SECOND_FACTOR_LOCKS).set(SECOND_FACTOR_LOCKS.OWNER, owner)
                .onConflict(SECOND_FACTOR_LOCKS.OWNER).doUpdate().set(SECOND_FACTOR_LOCKS.OWNER, owner).execute();
            return registration.get();
        });
    }

    /**
     * Within {@link #register}, once a factor is gone: the account's sessions end, all but {@code currentSession}
     * (null ends every one), and so do its authorizations, whose refresh tokens would otherwise outlive the factor
     * they were issued on. Remembered consents stay, so applications sign in again from the remaining session
     * without asking. Spring Session and the authorization server both record the authentication's name, which
     * is the owner.
     */
    public void endSignIns(String owner, @Nullable String currentSession) {
        var sessions = SPRING_SESSION.PRINCIPAL_NAME.eq(owner);
        db.deleteFrom(SPRING_SESSION)
            .where(currentSession == null ? sessions : sessions.and(SPRING_SESSION.SESSION_ID.ne(currentSession))).execute();
        db.deleteFrom(OAUTH2_AUTHORIZATION).where(OAUTH2_AUTHORIZATION.PRINCIPAL_NAME.eq(owner)).execute();
    }
}
