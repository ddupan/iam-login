package top.ddupan.iam.login.configuration;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * At most one refresh per key at a time, however many requests find the cached value due. The refresh runs on a
 * virtual thread of its own, so a request waits for it only as long as it chooses to; a refresh that outlives the
 * requests still stores what it got.
 */
final class SingleFlight<K> {
    private static final Logger LOG = LoggerFactory.getLogger(SingleFlight.class);
    private final ConcurrentHashMap<K, CompletableFuture<Void>> running = new ConcurrentHashMap<>();

    /**
     * Starts {@code refresh} for the key unless one is running already. Waits up to {@code started} for a refresh
     * this call started, and up to {@code joined} for one already running.
     */
    void refresh(K key, Runnable refresh, Duration started, Duration joined) {
        var mine = new CompletableFuture<Void>();
        var flight = running.putIfAbsent(key, mine);
        var starting = flight == null;
        if (starting) {
            flight = mine;
            Thread.ofVirtual().name("refresh-" + key).start(() -> {
                try {
                    refresh.run();
                } catch (RuntimeException ex) {
                    LOG.warn("Refreshing {} failed", key, ex);
                } finally {
                    running.remove(key, mine);
                    mine.complete(null);
                }
            });
        }
        var wait = starting ? started : joined;
        if (wait.isZero()) return;
        try {
            flight.get(wait.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException ex) {
            LOG.debug("Not waiting longer than {} for the refresh of {}", wait, key);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
