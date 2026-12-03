package top.ddupan.iam.login.configuration;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * An HTTP GET of a small document from another server, bounded as a whole: one deadline covers connecting, the
 * headers and the body (the request timeout of {@link HttpClient} covers only up to the headers), and the body of a
 * 200 response is capped. No proxy (JVM proxy properties must not route around the callers' address checks) and no
 * redirects.
 */
final class BoundedGet {
    private BoundedGet() { }

    /** A 200 response's body went past the cap. */
    static final class TooLarge extends IOException {
        private static final long serialVersionUID = 1L;
        TooLarge(long max) { super("larger than " + max + " bytes"); }
    }

    /** The body (UTF-8) is empty unless the status is 200. */
    record Response(int status, HttpHeaders headers, String body) { }

    static HttpClient client(Duration connectTimeout) {
        return HttpClient.newBuilder().connectTimeout(connectTimeout).followRedirects(HttpClient.Redirect.NEVER)
            .proxy(HttpClient.Builder.NO_PROXY).build();
    }

    /** Throws {@link TooLarge}, {@link HttpTimeoutException} at the deadline, or another IOException. */
    static Response send(HttpClient client, HttpRequest request, Duration deadline, int maxBytes) throws IOException, InterruptedException {
        var exchange = client.sendAsync(request, info -> info.statusCode() == 200
            ? new Capped(maxBytes) : HttpResponse.BodySubscribers.replacing(new byte[0]));
        try {
            var response = exchange.get(deadline.toMillis(), TimeUnit.MILLISECONDS);
            return new Response(response.statusCode(), response.headers(), new String(response.body(), StandardCharsets.UTF_8));
        } catch (TimeoutException ex) {
            exchange.cancel(true);
            throw new HttpTimeoutException("no complete response within " + deadline);
        } catch (InterruptedException ex) {
            exchange.cancel(true);
            throw ex;
        } catch (ExecutionException ex) {
            if (ex.getCause() instanceof IOException io) throw io;
            throw new IOException(ex.getCause());
        }
    }

    /**
     * The body, up to a cap. {@link HttpResponse.BodySubscribers#limiting} fails with a plain IOException, which a
     * caller cannot tell from a network error.
     */
    private static final class Capped implements HttpResponse.BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> body = new CompletableFuture<>();
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private final int max;
        private Flow.Subscription subscription;

        Capped(int max) { this.max = max; }

        @Override public CompletionStage<byte[]> getBody() { return body; }

        @Override public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override public void onNext(List<ByteBuffer> items) {
            if (body.isDone()) return;
            for (var item : items) {
                if (bytes.size() + item.remaining() > max) {
                    subscription.cancel();
                    body.completeExceptionally(new TooLarge(max));
                    return;
                }
                var chunk = new byte[item.remaining()];
                item.get(chunk);
                bytes.writeBytes(chunk);
            }
        }

        @Override public void onError(Throwable error) { body.completeExceptionally(error); }

        @Override public void onComplete() { body.complete(bytes.toByteArray()); }
    }
}
