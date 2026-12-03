package top.ddupan.iam.login.authentication.infrastructure.totp;

import java.util.List;
import org.springframework.security.authentication.AbstractAuthenticationToken;

/**
 * A code submitted for the signed-in account. {@code enrolling} is the key being set up, held in the session
 * under {@link #PENDING} (base64) until a code confirms it; null when verifying the key already saved.
 * {@code session} is the id of the session it was submitted in, null when there is none.
 */
public final class TotpCode extends AbstractAuthenticationToken {
    private static final long serialVersionUID = 1L;
    public static final String PENDING = "iam.totp.pending";
    private final String code;
    private final byte[] enrolling;
    private final String address;
    private final String session;

    public TotpCode(String code, byte[] enrolling, String address, String session) {
        super(List.of());
        this.code = code;
        this.enrolling = enrolling;
        this.address = address;
        this.session = session;
    }

    public String code() { return code; }
    public byte[] enrolling() { return enrolling; }
    public String address() { return address; }
    public String session() { return session; }
    @Override public Object getCredentials() { return code; }
    @Override public Object getPrincipal() { return null; }
}
