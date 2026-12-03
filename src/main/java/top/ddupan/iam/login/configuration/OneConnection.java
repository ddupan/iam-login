package top.ddupan.iam.login.configuration;

import org.jspecify.annotations.Nullable;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.transaction.support.TransactionOperations;

/**
 * The framework's JDBC stores look up the registered client while still reading the row that names it, from inside
 * the row mapper. A request must never need a second pooled connection while holding one: in a transaction, the
 * inner lookup uses the connection the transaction holds.
 */
final class OneConnection {
    private OneConnection() {}

    record Authorizations(OAuth2AuthorizationService store, TransactionOperations transactions) implements OAuth2AuthorizationService {
        @Override public void save(OAuth2Authorization authorization) {
            transactions.executeWithoutResult(status -> store.save(authorization));
        }
        @Override public void remove(OAuth2Authorization authorization) {
            transactions.executeWithoutResult(status -> store.remove(authorization));
        }
        @Override public @Nullable OAuth2Authorization findById(String id) {
            return transactions.execute(status -> store.findById(id));
        }
        @Override public @Nullable OAuth2Authorization findByToken(String token, @Nullable OAuth2TokenType tokenType) {
            return transactions.execute(status -> store.findByToken(token, tokenType));
        }
    }

    record Consents(OAuth2AuthorizationConsentService store, TransactionOperations transactions)
            implements OAuth2AuthorizationConsentService {
        @Override public void save(OAuth2AuthorizationConsent consent) {
            transactions.executeWithoutResult(status -> store.save(consent));
        }
        @Override public void remove(OAuth2AuthorizationConsent consent) {
            transactions.executeWithoutResult(status -> store.remove(consent));
        }
        @Override public @Nullable OAuth2AuthorizationConsent findById(String registeredClientId, String principalName) {
            return transactions.execute(status -> store.findById(registeredClientId, principalName));
        }
    }
}
