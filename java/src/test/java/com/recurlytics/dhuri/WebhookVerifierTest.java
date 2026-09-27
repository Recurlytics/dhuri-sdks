package com.recurlytics.dhuri;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A webhook receiver that trusts an unverified call is an open door: anyone who learns the URL can
 * make it do whatever the handler does. So these cover the tampering, the replay, and the
 * mistakes that produce both without anyone being malicious.
 */
class WebhookVerifierTest {

    private static final String SECRET = "whsec_0123456789abcdef0123456789abcdef";
    private static final String BODY = """
            {"id":"evt_01a0ddec3fc87290a9ff42247b57a0ed","type":"user.created"}""";

    private final WebhookVerifier v = new WebhookVerifier(SECRET);

    private static String header(WebhookVerifier v, long t, String body) {
        return "t=" + t + ",v1=" + v.sign(t, body.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void acceptsAnAuthenticDelivery() {
        long now = Instant.now().getEpochSecond();
        assertThat(v.verify(header(v, now, BODY), BODY.getBytes(StandardCharsets.UTF_8))).isTrue();
    }

    @Test
    void refusesATamperedBody() {
        long now = Instant.now().getEpochSecond();
        String tampered = BODY.replace("user.created", "user.deleted");
        assertThat(v.verify(header(v, now, BODY), tampered.getBytes(StandardCharsets.UTF_8)))
                .as("a body edited after signing must not verify")
                .isFalse();
    }

    @Test
    void refusesADeliverySignedWithAnotherSecret() {
        long now = Instant.now().getEpochSecond();
        var other = new WebhookVerifier("whsec_something_else_entirely_different_x");
        assertThat(v.verify(header(other, now, BODY), BODY.getBytes(StandardCharsets.UTF_8))).isFalse();
    }

    @Test
    void refusesAReplayedDelivery() {
        // A captured request stays valid until its timestamp falls outside the tolerance. Without
        // that check the signature over an old timestamp would verify forever.
        long anHourAgo = Instant.now().minus(Duration.ofHours(1)).getEpochSecond();
        assertThat(v.verifyDetailed(header(v, anHourAgo, BODY), BODY.getBytes(StandardCharsets.UTF_8),
                Instant.now())).contains("tolerance");
    }

    @Test
    void acceptsADeliveryThatArrivedSlightlyLate() {
        long ninetySecondsAgo = Instant.now().minusSeconds(90).getEpochSecond();
        assertThat(v.verify(header(v, ninetySecondsAgo, BODY), BODY.getBytes(StandardCharsets.UTF_8)))
                .as("a short delay is normal and must not be treated as a replay")
                .isTrue();
    }

    @Test
    void toleratesSmallClockDifferences() {
        // Signed slightly in the future, which happens when the sender's clock runs fast.
        long thirtySecondsAhead = Instant.now().plusSeconds(30).getEpochSecond();
        assertThat(v.verify(header(v, thirtySecondsAhead, BODY), BODY.getBytes(StandardCharsets.UTF_8))).isTrue();
    }

    @Test
    void explainsAMissingOrMalformedHeader() {
        byte[] body = BODY.getBytes(StandardCharsets.UTF_8);
        assertThat(v.verifyDetailed(null, body, Instant.now())).contains("no Dhuri-Signature");
        assertThat(v.verifyDetailed("", body, Instant.now())).contains("no Dhuri-Signature");
        assertThat(v.verifyDetailed("v1=abc", body, Instant.now())).contains("no timestamp");
        assertThat(v.verifyDetailed("t=abc,v1=abc", body, Instant.now())).contains("malformed timestamp");
        long now = Instant.now().getEpochSecond();
        assertThat(v.verifyDetailed("t=" + now, body, Instant.now())).contains("no v1 signature");
        assertThat(v.verifyDetailed("t=" + now + ",v1=", body, Instant.now())).contains("no v1 signature");
    }

    @Test
    void honoursAConfiguredTolerance() {
        var strict = new WebhookVerifier(SECRET, Duration.ofSeconds(1));
        long tenSecondsAgo = Instant.now().minusSeconds(10).getEpochSecond();
        assertThat(strict.verify(header(strict, tenSecondsAgo, BODY), BODY.getBytes(StandardCharsets.UTF_8)))
                .isFalse();
    }

    @Test
    void requiresASecret() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> new WebhookVerifier(null));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> new WebhookVerifier("  "));
    }

    @Test
    void matchesTheSignatureThePlatformProduces() {
        // Pinned so a change in either side is caught here rather than in a customer's webhook.
        // Stripe's convention: HMAC-SHA256 over "<timestamp>.<body>", hex encoded.
        assertThat(v.sign(1_700_000_000L, "{}".getBytes(StandardCharsets.UTF_8)))
                .isEqualTo("0fca9f08dbc39196bdaeab06f9dfd51d4ec8ff78891eaa65e01177bbec862b61");
    }
}
