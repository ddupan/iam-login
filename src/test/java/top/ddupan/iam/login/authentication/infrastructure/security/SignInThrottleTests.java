package top.ddupan.iam.login.authentication.infrastructure.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.*;

class SignInThrottleTests {
    private Instant now = Instant.parse("2026-10-09T00:00:00Z");
    private final SignInThrottle.Properties limits = new SignInThrottle.Properties(5, 30, Duration.ofMinutes(15), 10_000);
    private final SignInThrottle throttle = new SignInThrottle(limits, new Clock() {
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    });

    @Test
    void accountIsBlockedAfterTheLimitUntilTheWindowEnds() {
        for (int i = 0; i < limits.accountLimit(); i++) assertThat(throttle.attempt("Alice", "a" + i)).isPresent();
        assertThat(throttle.attempt("alice@ad.ddupan.top", "elsewhere")).isEmpty();
        assertThat(throttle.attempt("bob", "elsewhere")).isPresent();
        now = now.plus(limits.window());
        assertThat(throttle.attempt("alice", "elsewhere")).isPresent();
    }

    @Test
    void successClearsTheAccountButNotTheAddress() {
        for (int i = 0; i < limits.addressLimit(); i++) throttle.attempt("user" + i, "198.51.100.7");
        throttle.attempt("alice", "198.51.100.8");
        throttle.attempt("alice", "198.51.100.8").orElseThrow().succeeded();
        assertThat(throttle.attempt("someone-else", "198.51.100.7")).isEmpty();
        for (int i = 0; i < limits.accountLimit(); i++) assertThat(throttle.attempt("alice", "198.51.100.8")).isPresent();
    }

    @Test
    void anUncheckedAttemptDoesNotCount() {
        for (int i = 0; i < 2 * limits.accountLimit(); i++) throttle.attempt("alice", "198.51.100.9").orElseThrow().unchecked();
        assertThat(throttle.attempt("alice", "198.51.100.9")).isPresent();
    }
}
