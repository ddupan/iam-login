package top.ddupan.iam.login.authentication.infrastructure.security;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Failed attempts per account and per client address, counted before the directory (or the code) is checked.
 * Without it the public sign-in page is an unthrottled password oracle against AD, and AD's own lockout (if enabled)
 * would let anyone lock any account. Rejecting here does not touch AD, so a throttled account is not locked in the
 * directory. Counters live in memory: a restart clears them, which is acceptable for one replica.
 */
public final class SignInThrottle {
    /** Longer names are not accounts (DirectoryAuthenticationProvider refuses them): they count only by address. */
    public static final int MAX_USERNAME = 256;
    /** How long an account that signed in from an address stays exempt from that address's limit. */
    static final Duration KNOWN_FOR = Duration.ofDays(30);
    private static final Logger LOG = LoggerFactory.getLogger(SignInThrottle.class);

    /**
     * A key with {@code accountLimit} (or {@code addressLimit}) failures inside {@code window} is refused until that
     * window ends. The address limit is higher: a household shares one address, and LAN clients may all appear as
     * the gateway. It holds back only accounts that have not signed in from that address within {@link #KNOWN_FOR},
     * so failures from a shared address do not lock out the people who regularly sign in there; their own account
     * limit still applies. An IPv6 address counts by its /64, which one client usually controls whole.
     * {@code maxEntries} bounds memory against attacker-chosen usernames: when that many counters are
     * live, attempts that would need a new one are refused until some expire.
     */
    @ConfigurationProperties("iam.signin.throttle")
    public record Properties(@DefaultValue("5") int accountLimit, @DefaultValue("30") int addressLimit,
            @DefaultValue("15m") Duration window, @DefaultValue("10000") int maxEntries) {
        public Properties {
            // A zero limit would refuse every sign-in; fail at startup instead.
            if (accountLimit < 1 || addressLimit < 1 || window.isNegative() || window.isZero() || maxEntries < 1) {
                throw new IllegalArgumentException("iam.signin.throttle limits and window must be positive");
            }
        }
    }

    private record Window(int failures, Instant start) {}

    private record Reservation(String key, Instant start) {}

    /**
     * One attempt, already counted as a failure of its account and its address. A success clears the account and
     * gives the address its count back; an attempt that could not be checked gives both back.
     */
    public final class Attempt {
        private final String pair;
        private final Reservation account, address;

        private Attempt(String pair, Reservation account, Reservation address) {
            this.pair = pair;
            this.account = account;
            this.address = address;
        }

        public void succeeded() {
            if (account != null) windows.remove(account.key());
            release(address);
            if (pair != null) remember(pair);
        }

        /** Not checked at all (the directory was unavailable): it does not count. */
        public void unchecked() {
            release(account);
            release(address);
        }
    }

    private final Map<String, Window> windows = new ConcurrentHashMap<>();
    private final Map<String, Instant> known = new ConcurrentHashMap<>();
    private final AtomicBoolean full = new AtomicBoolean();
    private final Properties properties;
    private final Clock clock;

    public SignInThrottle(Properties properties, Clock clock) {
        this.properties = properties;
        this.clock = clock;
    }

    /**
     * Counts the attempt before it is made, so concurrent attempts cannot get past a limit together; empty when the
     * account or the address has no attempts left. An attempt the caller does not report back stays a failure.
     */
    public Optional<Attempt> attempt(String username, String address) {
        var now = clock.instant();
        var name = account(username);
        Reservation account = null;
        if (name != null) {
            account = reserve("u:" + name, properties.accountLimit(), now);
            if (account == null) return Optional.empty();
        }
        var from = address(address);
        var pair = name == null ? null : from + " " + name;
        var seen = pair == null ? null : known.get(pair);
        var limit = seen != null && now.isBefore(seen.plus(KNOWN_FOR)) ? Integer.MAX_VALUE : properties.addressLimit();
        var client = reserve("a:" + from, limit, now);
        if (client == null) {
            release(account);
            return Optional.empty();
        }
        return Optional.of(new Attempt(pair, account, client));
    }

    /**
     * One look-up of how a named account signs in, counted against the address and never given back; false once
     * the address has made {@code addressLimit} of them inside the window. Separate from failed attempts.
     */
    public boolean lookup(String address) {
        return reserve("l:" + address(address), properties.addressLimit(), clock.instant()) != null;
    }

    private Reservation reserve(String key, int limit, Instant now) {
        if (!windows.containsKey(key) && !room(now)) return null;
        var reserved = new Reservation[1];
        windows.compute(key, (k, w) -> {
            var current = w == null || expired(w, now) ? new Window(0, now) : w;
            if (current.failures() >= limit) return w;
            reserved[0] = new Reservation(k, current.start());
            return new Window(current.failures() + 1, current.start());
        });
        return reserved[0];
    }

    private boolean room(Instant now) {
        if (windows.size() < properties.maxEntries()) {
            full.set(false);
            return true;
        }
        windows.values().removeIf(w -> expired(w, now));
        boolean room = windows.size() < properties.maxEntries();
        if (full.compareAndSet(room, !room) && !room) {
            LOG.warn("Sign-in throttle is full ({} counters): sign-ins that need a new counter are refused",
                properties.maxEntries());
        }
        return room;
    }

    private void remember(String pair) {
        var now = clock.instant();
        if (known.size() >= properties.maxEntries()) known.values().removeIf(seen -> !now.isBefore(seen.plus(KNOWN_FOR)));
        if (known.size() < properties.maxEntries() || known.containsKey(pair)) known.put(pair, now);
    }

    private void release(Reservation reservation) {
        if (reservation == null) return;
        windows.computeIfPresent(reservation.key(), (k, w) -> !w.start().equals(reservation.start()) ? w
            : w.failures() <= 1 ? null : new Window(w.failures() - 1, w.start()));
    }

    private boolean expired(Window w, Instant now) {
        return !now.isBefore(w.start().plus(properties.window()));
    }

    // "Alice", "alice" and "alice@ad.ddupan.top" are one AD account, so they share one counter.
    private static String account(String username) {
        if (username == null || username.length() > MAX_USERNAME) return null;
        var name = username.strip().toLowerCase(Locale.ROOT);
        var at = name.indexOf('@');
        name = at < 0 ? name : name.substring(0, at);
        return name.isEmpty() ? null : name;
    }

    private static String address(String address) {
        if (address == null) return "";
        try {
            var bytes = InetAddress.ofLiteral(address).getAddress();
            if (bytes.length == 4) return InetAddress.getByAddress(bytes).getHostAddress();
            Arrays.fill(bytes, 8, 16, (byte) 0);
            return InetAddress.getByAddress(bytes).getHostAddress() + "/64";
        } catch (IllegalArgumentException | UnknownHostException ex) {
            return address.length() > 64 ? address.substring(0, 64) : address;
        }
    }
}
