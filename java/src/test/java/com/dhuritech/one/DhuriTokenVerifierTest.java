package com.dhuritech.one;

import io.jsonwebtoken.Jwts;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The SDK's job is to let a real application accept a real Dhuri token, and to refuse every token
 * that would let somebody be someone else. So the rejections get as much attention as the happy
 * path: a token for another app, a token from another environment, an expired one, one signed by a
 * key the provider never published, and one that was validly signed but replayed much later.
 */
class DhuriTokenVerifierTest {

    private static final String ISSUER = "https://api.example.com/oidc/env_01a0ddec3fc87290a9ff42247b57a0ed";
    private static final String AUDIENCE = "my-app";
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    private RSAPublicKey published;
    private RSAPrivateKey publishedPrivate;
    private String publishedKid = "key-1";
    private RSAPrivateKey strangerPrivate;
    private String strangerKid = "key-2";
    private int fetches;

    @BeforeEach
    void keys() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair good = gen.generateKeyPair();
        KeyPair stranger = gen.generateKeyPair();
        published = (RSAPublicKey) good.getPublic();
        publishedPrivate = (RSAPrivateKey) good.getPrivate();
        strangerPrivate = (RSAPrivateKey) stranger.getPrivate();
        fetches = 0;
    }

    private DhuriTokenVerifier verifier() {
        return verifier(Duration.ofDays(7));
    }

    private DhuriTokenVerifier verifier(Duration maxAge) {
        DhuriProperties props = new DhuriProperties(ISSUER, AUDIENCE, null, null,
                Duration.ofSeconds(30), maxAge, Duration.ofMinutes(5));
        return new DhuriTokenVerifier(props, uri -> {
            fetches++;
            // Hand-built, so the test exercises this SDK's own JWK parsing.
            String n = B64URL.encodeToString(unsigned(published.getModulus()));
            String e = B64URL.encodeToString(unsigned(published.getPublicExponent()));
            String json = """
                    {"keys":[{"kty":"RSA","alg":"RS256","kid":"%s","n":"%s","e":"%s"}]}"""
                    .formatted(publishedKid, n, e);
            try {
                return new com.fasterxml.jackson.databind.ObjectMapper().readTree(json);
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        });
    }

    private static byte[] unsigned(BigInteger v) {
        byte[] b = v.toByteArray();
        return b.length > 1 && b[0] == 0 ? java.util.Arrays.copyOfRange(b, 1, b.length) : b;
    }

    private String sign(RSAPrivateKey key, String kid, String iss, String aud, Map<String, Object> claims) {
        Instant now = Instant.now();
        var b = Jwts.builder().header().keyId(kid).and()
                .issuer(iss).audience().add(aud).and()
                .subject("usr_01a0ddec3fc87290a9ff42247b57a0ed")
                .issuedAt(Date.from(now)).expiration(Date.from(now.plusSeconds(3600)));
        Map<String, Object> all = new HashMap<>(Map.of("token_use", "access"));
        all.putAll(claims);
        all.forEach(b::claim);
        return b.signWith(key, Jwts.SIG.RS256).compact();
    }

    private String valid(Map<String, Object> claims) {
        return sign(publishedPrivate, publishedKid, ISSUER, AUDIENCE, claims);
    }

    @Test
    void verifiesATokenAndMapsItsClaims() {
        DhuriUser u = verifier().verify(valid(Map.of(
                "external_id", "app-user-7",
                "email", "learner@example.com",
                "email_verified", true,
                "name", "Learner",
                "env", "env_01a0ddec3fc87290a9ff42247b57a0ed",
                "team_id", "team_abc",
                "roles", List.of("student"),
                "permissions", List.of("lessons:*"),
                "features", Map.of("speaking.mock", true, "tutor.minutes", 30, "exams", "unlimited",
                        "downloads", false, "seats", 0),
                "plans", List.of("premium-30d"))));

        assertThat(u).isNotNull();
        assertThat(u.subject()).isEqualTo("usr_01a0ddec3fc87290a9ff42247b57a0ed");
        assertThat(u.externalId()).isEqualTo("app-user-7");
        assertThat(u.applicationId()).as("an app keyed on its own id needs no lookup").isEqualTo("app-user-7");
        assertThat(u.email()).isEqualTo("learner@example.com");
        assertThat(u.emailVerified()).isTrue();
        assertThat(u.name()).isEqualTo("Learner");
        assertThat(u.team()).isEqualTo("team_abc");
        assertThat(u.hasFeature("speaking.mock")).isTrue();
        assertThat(u.hasFeature("tutor.minutes")).isTrue();
        assertThat(u.hasFeature("exams")).isTrue();
        assertThat(u.hasFeature("downloads")).isFalse();
        assertThat(u.hasFeature("seats")).isFalse();
        assertThat(u.can("lessons:read")).isTrue();
        assertThat(u.can("lessons")).isFalse();
        assertThat(u.can("billing:read")).isFalse();
        assertThat(u.hasPlan("premium-30d")).isTrue();
        assertThat(u.isAdmin()).isFalse();
    }

    @Test
    void prefersTheApplicationsOwnIdAndFallsBackToTheSubject() {
        assertThat(verifier().verify(valid(Map.of("external_id", "app-user-7"))).applicationId())
                .isEqualTo("app-user-7");
        assertThat(verifier().verify(valid(Map.of())).applicationId())
                .as("without an external id the subject is the only stable handle")
                .isEqualTo("usr_01a0ddec3fc87290a9ff42247b57a0ed");
    }

    @Test
    void mapsTheAdminRole() {
        assertThat(verifier().verify(valid(Map.of("roles", List.of("student", "admin")))).isAdmin()).isTrue();
        assertThat(verifier().verify(valid(Map.of("roles", List.of("student")))).isAdmin()).isFalse();
    }

    @Test
    void reportsThatEntitlementsWereOmittedRatherThanInventingThem() {
        DhuriUser u = verifier().verify(valid(Map.of("ent_ref", "/api/v1/users/usr_abc/entitlements")));
        assertThat(u.entitlementsOmitted()).isTrue();
        assertThat(u.entitlementsUri()).isEqualTo("/api/v1/users/usr_abc/entitlements");
        assertThat(u.hasFeature("anything")).as("nothing is known, so nothing is claimed").isFalse();
    }

    @Test
    void refusesAnIdTokenPresentedAsAnAccessToken() {
        String idToken = valid(Map.of("token_use", "id"));
        assertThat(verifier().verify(idToken)).isNull();
        assertThat(verifier().verifyDetailed(idToken).failure())
                .isInstanceOf(DhuriTokenVerifier.Failure.NotAnAccessToken.class);
    }

    @Test
    void doesNotFetchKeysForEveryMadeUpKeyId() {
        DhuriTokenVerifier v = verifier();
        assertThat(v.verify(valid(Map.of()))).isNotNull();
        for (int i = 0; i < 10; i++) {
            assertThat(v.verify(sign(strangerPrivate, strangerKid, ISSUER, AUDIENCE, Map.of()))).isNull();
        }
        assertThat(fetches).as("unknown keys cannot force a fetch each time").isEqualTo(1);
    }

    @Test
    void refusesATokenMintedForAnotherApp() {
        assertThat(verifier().verify(sign(publishedPrivate, publishedKid, ISSUER, "another-app", Map.of())))
                .as("a token for a different app in the same environment must not authenticate here")
                .isNull();
    }

    @Test
    void refusesATokenFromAnotherEnvironment() {
        assertThat(verifier().verify(sign(publishedPrivate, publishedKid, ISSUER + "-dev", AUDIENCE, Map.of())))
                .as("a dev-environment token must not be accepted in production")
                .isNull();
    }

    @Test
    void refusesATokenSignedByAnUnpublishedKey() {
        assertThat(verifier().verify(sign(strangerPrivate, strangerKid, ISSUER, AUDIENCE, Map.of())))
                .as("a valid signature from a key the provider never published is not a valid token")
                .isNull();
    }

    @Test
    void refusesAnExpiredToken() {
        Instant past = Instant.now().minus(Duration.ofHours(2));
        String token = Jwts.builder().header().keyId(publishedKid).and()
                .issuer(ISSUER).audience().add(AUDIENCE).and()
                .subject("usr_abc").claim("token_use", "access")
                .issuedAt(Date.from(past)).expiration(Date.from(past.plusSeconds(600)))
                .signWith(publishedPrivate, Jwts.SIG.RS256).compact();
        assertThat(verifier().verify(token)).isNull();
    }

    @Test
    void refusesAnOldTokenEvenWhenItHasNotExpired() {
        // The backstop against a leaked signing key: a token minted a year ago is refused even if
        // its own expiry says otherwise.
        Instant longAgo = Instant.now().minus(Duration.ofDays(90));
        String token = Jwts.builder().header().keyId(publishedKid).and()
                .issuer(ISSUER).audience().add(AUDIENCE).and()
                .subject("usr_abc").claim("token_use", "access")
                .issuedAt(Date.from(longAgo)).expiration(Date.from(Instant.now().plusSeconds(3600)))
                .signWith(publishedPrivate, Jwts.SIG.RS256).compact();
        assertThat(verifier(Duration.ofDays(7)).verify(token)).isNull();
        assertThat(verifier(Duration.ofDays(365)).verify(token)).as("within a generous limit it is accepted")
                .isNotNull();
    }

    @Test
    void explainsWhyItRefused() {
        assertThat(verifier().verifyDetailed(valid(Map.of())).ok()).isTrue();
        assertThat(verifier().verifyDetailed(sign(publishedPrivate, publishedKid, ISSUER, "nope", Map.of())).failure())
                .isInstanceOf(DhuriTokenVerifier.Failure.WrongAudience.class);
        assertThat(verifier().verifyDetailed(sign(publishedPrivate, publishedKid, "nope", AUDIENCE, Map.of())).failure())
                .isInstanceOf(DhuriTokenVerifier.Failure.WrongIssuer.class);
        assertThat(verifier().verifyDetailed(sign(strangerPrivate, strangerKid, ISSUER, AUDIENCE, Map.of())).failure())
                .isInstanceOf(DhuriTokenVerifier.Failure.BadSignature.class);
        assertThat(verifier().verifyDetailed("garbage").failure())
                .isInstanceOf(DhuriTokenVerifier.Failure.Malformed.class);
    }

    @Test
    void failsClosedWhenNotConfigured() {
        DhuriProperties none = new DhuriProperties("", "", null, null, null, null, null);
        assertThat(none.configured()).isFalse();
        DhuriTokenVerifier v = new DhuriTokenVerifier(none, uri -> {
            throw new AssertionError("must not reach the network when unconfigured");
        });
        assertThat(v.verify("anything")).isNull();
        assertThat(v.verifyDetailed("anything").failure())
                .isInstanceOf(DhuriTokenVerifier.Failure.NotConfigured.class);
    }

    @Test
    void fetchesKeysOnceAndReusesThem() {
        DhuriTokenVerifier v = verifier();
        for (int i = 0; i < 10; i++) assertThat(v.verify(valid(Map.of()))).isNotNull();
        assertThat(fetches).as("keys are cached for keyCacheSeconds").isEqualTo(1);
    }

    @Test
    void survivesAProviderOutageWithoutLoggingEveryoneOut() {
        DhuriProperties props = new DhuriProperties(ISSUER, AUDIENCE, null, null, null, null, Duration.ZERO);
        boolean[] broken = {false};
        DhuriTokenVerifier v = new DhuriTokenVerifier(props, uri -> {
            if (broken[0]) throw new IllegalStateException("provider is down");
            String n = B64URL.encodeToString(unsigned(published.getModulus()));
            String e = B64URL.encodeToString(unsigned(published.getPublicExponent()));
            try {
                return new com.fasterxml.jackson.databind.ObjectMapper().readTree("""
                        {"keys":[{"kty":"RSA","kid":"%s","n":"%s","e":"%s"}]}""".formatted(publishedKid, n, e));
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        });

        assertThat(v.verify(valid(Map.of()))).isNotNull();
        broken[0] = true;
        assertThat(v.verify(valid(Map.of())))
                .as("cached keys are still valid; an outage should not sign everyone out")
                .isNotNull();
    }
}
