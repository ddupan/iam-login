package top.ddupan.iam.login.account.interfaces.web;

import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import top.ddupan.iam.login.authentication.domain.UserRepository;
import top.ddupan.iam.login.authorization.infrastructure.persistence.Subjects;

/**
 * Username to subject, for applications that refer to people by the {@code sub} of their tokens (role bindings).
 * Only what identifies the account: no factors, no groups. Administrators and the clients the deployment lists
 * for {@code iam.users.read} get here (ClientManagementConfiguration).
 *
 * A list, since each directory authority could hold an account of that name; empty when none does. An account
 * that never signed in is issued its subject here, the one its first sign-in will then carry: the subject is
 * linked to the immutable directory id, so issuing it early cannot hand it to anyone else.
 */
@RestController
@ConditionalOnProperty(prefix = "iam.authorization-server", name = "enabled", havingValue = "true")
@ConditionalOnProperty(prefix = "iam.ad", name = "enabled", havingValue = "true")
class UserLookupController {
    private final UserRepository users;
    private final Subjects subjects;

    UserLookupController(UserRepository users, Subjects subjects) {
        this.users = users;
        this.subjects = subjects;
    }

    @GetMapping("/api/iam/users")
    ResponseEntity<?> find(@RequestParam(required = false) @Nullable String username) {
        if (username == null || username.isBlank()) return ResponseEntity.badRequest().body(Map.of("error", "username"));
        return ResponseEntity.ok(users.findActive(username).stream().map(user -> Map.of("sub", subjects.issue(user.id()),
            "username", user.username(), "displayName", user.displayName(), "directory", user.id().authority())).toList());
    }

    @ExceptionHandler(UserRepository.AccessFailure.class) ResponseEntity<?> unavailable() {
        return ResponseEntity.status(502).body(Map.of("error", "unavailable"));
    }
}
