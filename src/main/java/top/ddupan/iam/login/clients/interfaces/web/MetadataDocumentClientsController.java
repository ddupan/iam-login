package top.ddupan.iam.login.clients.interfaces.web;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import top.ddupan.iam.login.clients.domain.ClientRepositoryException;
import top.ddupan.iam.login.clients.domain.MetadataDocumentClient;
import top.ddupan.iam.login.clients.domain.MetadataDocumentClientRepository;

/** The URL is the identity and holds slashes, so it is a query parameter rather than a path segment. */
@RestController
@ConditionalOnProperty(prefix = "iam.authorization-server", name = "enabled", havingValue = "true")
public class MetadataDocumentClientsController {
    private static final String PATH = "/api/iam/metadata-document-clients";
    private static final Logger AUDIT = LoggerFactory.getLogger("iam.audit.clients");
    private final MetadataDocumentClientRepository repository;

    public MetadataDocumentClientsController(MetadataDocumentClientRepository repository) { this.repository = repository; }

    /** One page, or with {@code url} the one registration (none or one). */
    @GetMapping(PATH) List<MetadataDocumentClient> list(@RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size, @RequestParam(required = false) @Nullable String url) {
        return url == null ? repository.list(page, size) : repository.find(url).stream().toList();
    }

    @PostMapping(PATH) ResponseEntity<MetadataDocumentClient> create(@RequestBody MetadataDocumentClient input, Authentication auth) {
        var created = repository.create(input);
        audit("create", input.url(), auth);
        return ResponseEntity.status(201).body(created);
    }

    @PutMapping(PATH) MetadataDocumentClient update(@RequestParam String url, @RequestBody MetadataDocumentClient input, Authentication auth) {
        if (!url.equals(input.url())) throw new IllegalArgumentException("URL mismatch");
        var updated = repository.update(input);
        audit("update", url, auth);
        return updated;
    }

    @DeleteMapping(PATH) ResponseEntity<Void> delete(@RequestParam String url, Authentication auth) {
        repository.delete(url);
        audit("delete", url, auth);
        return ResponseEntity.noContent().build();
    }

    private static void audit(String action, String url, Authentication auth) {
        AUDIT.info("metadata-document-client action={} client={} actor={}", action, url, auth.getName());
    }

    @ExceptionHandler(IllegalArgumentException.class) ResponseEntity<?> invalid() {
        return ResponseEntity.badRequest().body(Map.of("error", "invalid_client_request"));
    }

    @ExceptionHandler(ClientRepositoryException.class) ResponseEntity<?> failed(ClientRepositoryException ex) {
        int status = switch (ex.kind()) { case NOT_FOUND -> 404; case CONFLICT -> 409; case UNAVAILABLE -> 502; };
        return ResponseEntity.status(status).body(Map.of("error", ex.kind().name().toLowerCase(Locale.ROOT)));
    }
}
