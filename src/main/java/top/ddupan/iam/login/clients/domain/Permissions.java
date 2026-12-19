package top.ddupan.iam.login.clients.domain;

import java.util.Set;

/**
 * What a client may do at this server's own API. Each permission is the scope a token carries for it; the {@code iam.}
 * scopes are reserved, so a client registered with free-form scopes cannot obtain one. Any kind of client may hold
 * them; only the API decides what each allows. Unlike administration (a deployment allowlist,
 * docs/adr-management-api-callers.md), none goes beyond what an administrator assigning it can already do.
 */
public final class Permissions {
    private Permissions() { }

    /** Look accounts up by username, with their subject (GET /api/iam/users). */
    public static final String USERS_READ = "iam.users.read";
    public static final Set<String> ALL = Set.of(USERS_READ);
    private static final String RESERVED = "iam.";

    public static boolean reserved(String scope) { return scope.startsWith(RESERVED); }

    /** Known permissions only; absent means none. */
    static Set<String> require(Set<String> permissions) {
        if (permissions == null) return Set.of();
        if (!ALL.containsAll(permissions)) throw new IllegalArgumentException("Invalid permissions");
        return Set.copyOf(permissions);
    }
}
