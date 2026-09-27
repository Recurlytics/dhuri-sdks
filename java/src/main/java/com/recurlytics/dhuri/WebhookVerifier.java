package com.recurlytics.dhuri;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;

/**
 * Verifies a webhook delivered by Dhuri One, so a receiver can trust the call.
 *
 * <p>Dhuri signs every delivery with the endpoint's secret and sends the result in
 * {@code Dhuri-Signature} as {@code t=<unix seconds>,v1=<hex>}, over {@code "<t>.<body>"} - the
 * convention Stripe popularised, so most webhook libraries already understand it.
 *
 * <p>Two checks, and both matter:
 * <ul>
 *   <li>the signature, compared in constant time, so a wrong guess leaks nothing by how long it took;</li>
 *   <li>the <b>timestamp</b>, refusing anything outside the tolerance. Without that a captured
 *       request could be replayed indefinitely, because the signature over an old timestamp still
 *       matches. The default tolerance is five minutes.</li>
 * </ul>
 *
 * <p>The body must be the exact bytes received. Re-serialising a parsed payload changes key order
 * and whitespace, and the signature will not match - which is the point, and a common way to lose
 * an afternoon.
 *
 * <p>Stateless and thread-safe; create one per endpoint secret.
 */
public final class WebhookVerifier {

    public static final String SIGNATURE_HEADER = "Dhuri-Signature";
    public static final String EVENT_ID_HEADER = "Dhuri-Event-Id";
    public static final String EVENT_TYPE_HEADER = "Dhuri-Event-Type";

    private static final Duration DEFAULT_TOLERANCE = Duration.ofMinutes(5);
    private static final String PREFIX = "v1=";

    private final byte[] secret;
    private final Duration tolerance;

    public WebhookVerifier(String secret) {
        this(secret, DEFAULT_TOLERANCE);
    }

    public WebhookVerifier(String secret, Duration tolerance) {
        if (secret == null || secret.isBlank()) throw new IllegalArgumentException("secret is required");
        this.secret = secret.getBytes(StandardCharsets.UTF_8);
        this.tolerance = tolerance == null || tolerance.isNegative() ? DEFAULT_TOLERANCE : tolerance;
    }

    /**
     * @param signatureHeader the value of {@code Dhuri-Signature}, may be null
     * @param body            the exact request body
     * @return true only when the signature matches and the timestamp is inside the tolerance
     */
    public boolean verify(String signatureHeader, byte[] body) {
        return verifyDetailed(signatureHeader, body, Instant.now()) == null;
    }

    /**
     * @return null when the delivery is authentic, otherwise why it was refused. Prefer {@link
     *         #verify(String, byte[])} in request handling; this is for logging and for tests, so a
     *         rejection can be understood rather than guessed at.
     */
    public String verifyDetailed(String signatureHeader, byte[] body, Instant now) {
        if (signatureHeader == null || signatureHeader.isBlank()) return "no " + SIGNATURE_HEADER + " header";
        long timestamp = -1;
        String provided = null;
        for (String part : signatureHeader.split(",")) {
            String p = part.trim();
            if (p.startsWith("t=")) {
                try {
                    timestamp = Long.parseLong(p.substring(2));
                } catch (NumberFormatException e) {
                    return "malformed timestamp";
                }
            } else if (p.startsWith(PREFIX)) {
                provided = p.substring(PREFIX.length());
            }
        }
        if (timestamp < 0) return "no timestamp in signature header";
        if (provided == null || provided.isBlank()) return "no v1 signature";

        // The tolerance is the whole window, clock drift included. Adding a fixed skew on top of
        // it would quietly widen a deliberately tight setting, which is the opposite of the point.
        Duration age = Duration.between(Instant.ofEpochSecond(timestamp), now);
        if (age.abs().compareTo(tolerance) > 0) {
            return "timestamp outside tolerance (" + age.toSeconds() + "s)";
        }
        String expected = sign(timestamp, body);
        return constantTimeEquals(expected, provided) ? null : "signature does not match";
    }

    /** The signature Dhuri would send, for a receiver's own tests. */
    public String sign(long timestamp, byte[] body) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            mac.update(Long.toString(timestamp).getBytes(StandardCharsets.UTF_8));
            mac.update((byte) '.');
            mac.update(body);
            return HexFormat.of().formatHex(mac.doFinal());
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 is required but unavailable", e);
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
