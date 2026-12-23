package com.dhuritech.one;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

/**
 * Verifies tokens minted by Dhuri One, so an application can use it as its identity provider
 * instead of running its own sign-in.
 *
 * <p>Dhuri signs with RS256 and publishes its public keys, so verification needs no shared secret:
 * nothing to distribute, nothing to rotate, and a leaked application credential cannot mint tokens.
 *
 * <p>Three things are checked beyond the signature, and each closes a distinct way of being
 * authenticated as somebody else:
 * <ul>
 *   <li>the <b>issuer</b> is pinned to one environment, so a token from a development environment
 *       is not accepted in production;</li>
 *   <li>the <b>audience</b> is pinned to this application, so a token minted for a different app in
 *       the same environment is not accepted here;</li>
 *   <li>the <b>age</b> is bounded, so a leaked signing key cannot mint tokens valid forever.</li>
 * </ul>
 *
 * <p>Keys are cached. A signature that matches no cached key triggers exactly one refetch, which is
 * what lets a rotation take effect without a restart and without ever trusting an unknown key.
 *
 * <p>This class is thread-safe and stateless apart from its key cache.
 */
public final class DhuriTokenVerifier {

    private static final Logger log = LoggerFactory.getLogger(DhuriTokenVerifier.class);
    private static final Base64.Decoder B64URL = Base64.getUrlDecoder();
    private static final ObjectMapper JSON = new ObjectMapper();

    private final DhuriProperties props;
    private final Function<String, JsonNode> fetch;
    private static final Duration KEY_COOLDOWN = Duration.ofSeconds(10);

    private final Map<String, PublicKey> keys = new ConcurrentHashMap<>();
    private volatile Instant fetchedAt = Instant.EPOCH;
    private volatile Instant triedAt = Instant.EPOCH;

    public DhuriTokenVerifier(DhuriProperties props, Function<String, JsonNode> fetch) {
        this.props = props;
        this.fetch = fetch;
    }

    /**
     * @return the verified identity, or {@code null} when the token is not one this application
     *         accepts. Null is the normal answer for a bad signature, a wrong issuer or audience,
     *         an expired token, or missing configuration; the caller treats all of them the same
     *         way, as unauthenticated.
     */
    public DhuriUser verify(String token) {
        if (!props.configured() || token == null || token.isBlank()) return null;
        try {
            Jws<Claims> jws = parse(token);
            Claims claims = jws.getPayload();
            if (!isAccessToken(claims)) {
                log.debug("Dhuri token rejected: not an access token");
                return null;
            }
            return toUser(claims);
        } catch (Exception e) {
            log.debug("Dhuri token rejected: {}", e.toString());
            return null;
        }
    }

    /** Why a token was refused, for logs and for tests. Never returned to the caller of an API. */
    public sealed interface Failure {
        record NotConfigured() implements Failure {}
        record BadSignature() implements Failure {}
        record UnknownKey() implements Failure {}
        record WrongIssuer() implements Failure {}
        record WrongAudience() implements Failure {}
        record NotAnAccessToken() implements Failure {}
        record Expired() implements Failure {}
        record TooOld() implements Failure {}
        record Malformed() implements Failure {}
    }

    public record Result(DhuriUser user, Failure failure) {
        public boolean ok() {
            return user != null;
        }
    }

    /**
     * Verifies and explains, for the case where the cause matters. A rejected token is never a
     * reason to say more to the caller than "not authenticated", so this is for your logs.
     */
    public Result verifyDetailed(String token) {
        if (!props.configured()) return new Result(null, new Failure.NotConfigured());
        if (token == null || token.isBlank()) return new Result(null, new Failure.Malformed());
        try {
            Claims claims = parse(token).getPayload();
            if (!isAccessToken(claims)) return new Result(null, new Failure.NotAnAccessToken());
            return new Result(toUser(claims), null);
        } catch (io.jsonwebtoken.ExpiredJwtException e) {
            return new Result(null, new Failure.Expired());
        } catch (io.jsonwebtoken.IncorrectClaimException e) {
            // The reason is read from the token's own claims rather than from the exception, so it
            // stays accurate and does not depend on which accessor the library happens to expose.
            String iss = claimOf(token, "iss");
            if (iss != null && !iss.equals(props.issuer())) return new Result(null, new Failure.WrongIssuer());
            List<String> aud = audienceOf(token);
            if (!aud.isEmpty() && !aud.contains(props.audience())) return new Result(null, new Failure.WrongAudience());
            return new Result(null, new Failure.Malformed());
        } catch (io.jsonwebtoken.security.SignatureException e) {
            return new Result(null, new Failure.BadSignature());
        } catch (Exception e) {
            return new Result(null, new Failure.Malformed());
        }
    }

    /** An ID token is signed by the same keys for the same app, but it describes a sign-in and grants nothing. */
    private static boolean isAccessToken(Claims claims) {
        return "access".equals(claims.get("token_use"));
    }

    private Jws<Claims> parse(String token) {
        PublicKey key = keyFor(kidOf(token));
        if (key == null) {
            refresh();
            key = keyFor(kidOf(token));
            if (key == null) throw new io.jsonwebtoken.security.SignatureException("no published key matches");
        }
        Instant now = Instant.now();
        var parser = Jwts.parser()
                .verifyWith(key)
                .requireIssuer(props.issuer())
                .requireAudience(props.audience())
                .clock(() -> java.util.Date.from(now))
                .clockSkewSeconds(props.clockSkew().toSeconds());
        // Both halves of the age story are checked here on the verified claims. JJWT's
        // requireIssuedAt cannot express either: it means "iat is approximately this instant", so
        // it is a pin, not a range, and using it for a bound rejects every real token.
        Jws<Claims> jws = parser.build().parseSignedClaims(token);
        Claims claims = jws.getPayload();
        if (claims.getSubject() == null || claims.getExpiration() == null) {
            throw new IllegalArgumentException("token has no subject or no expiry");
        }
        java.util.Date issuedAt = claims.getIssuedAt();
        if (issuedAt == null) {
            throw new IllegalArgumentException("token has no issue time");
        } else {
            Instant iat = issuedAt.toInstant();
            if (iat.isAfter(now.plus(props.clockSkew()))) {
                // A token from the future means a badly wrong clock, or an attempt to buy tolerance
                // on expiry by dating it ahead. Either way it is not a token to trust.
                throw new IllegalArgumentException("token is issued in the future");
            }
            if (!props.maxTokenAge().isZero() && !props.maxTokenAge().isNegative()
                    && iat.isBefore(now.minus(props.maxTokenAge()))) {
                // A signing key that leaks must not mint tokens that outlive any plausible session.
                throw new io.jsonwebtoken.ExpiredJwtException(null, jws.getPayload(),
                        "token is older than the configured maxTokenAge");
            }
        }
        return jws;
    }

    private static DhuriUser toUser(Claims c) {
        List<String> roles = strings(c.get("roles"));
        return new DhuriUser(
                c.getSubject(),
                c.get("external_id", String.class),
                c.get("email", String.class),
                Boolean.TRUE.equals(c.get("email_verified", Boolean.class)),
                c.get("name", String.class),
                c.get("env", String.class),
                c.get("team_id", String.class),
                roles,
                strings(c.get("permissions")),
                features(c.get("features")),
                strings(c.get("plans")),
                c.get("ent_ref", String.class),
                c.getIssuedAt() == null ? null : c.getIssuedAt().toInstant(),
                c.getExpiration() == null ? null : c.getExpiration().toInstant());
    }

    private static Map<String, Object> features(Object claim) {
        if (!(claim instanceof Map<?, ?> map)) return Map.of();
        Map<String, Object> out = new LinkedHashMap<>();
        map.forEach((name, value) -> {
            if (value != null) out.put(String.valueOf(name), value);
        });
        return out;
    }

    private static List<String> strings(Object claim) {
        if (!(claim instanceof Iterable<?> it)) return List.of();
        List<String> out = new ArrayList<>();
        for (Object o : it) out.add(String.valueOf(o));
        return out;
    }

    /** Read without verifying, and used only to explain a refusal. The signature decides, not this. */
    private static JsonNode payloadOf(String token) {
        int first = token.indexOf('.');
        int second = first < 0 ? -1 : token.indexOf('.', first + 1);
        if (second <= 0) return null;
        try {
            return JSON.readTree(new String(B64URL.decode(token.substring(first + 1, second)), StandardCharsets.UTF_8));
        } catch (Exception e) {
            return null;
        }
    }

    private static String claimOf(String token, String name) {
        JsonNode p = payloadOf(token);
        return p == null || !p.hasNonNull(name) ? null : p.get(name).asText();
    }

    @SuppressWarnings("unchecked")
    private static List<String> audienceOf(String token) {
        JsonNode p = payloadOf(token);
        if (p == null || !p.hasNonNull("aud")) return List.of();
        JsonNode aud = p.get("aud");
        if (aud.isArray()) {
            List<String> out = new ArrayList<>();
            aud.forEach(a -> out.add(a.asText()));
            return out;
        }
        return List.of(aud.asText());
    }

    /** The header is read unverified and only to choose a key; the signature is what decides. */
    private static String kidOf(String token) {
        int dot = token.indexOf('.');
        if (dot <= 0) return null;
        try {
            JsonNode header = JSON.readTree(new String(B64URL.decode(token.substring(0, dot)), StandardCharsets.UTF_8));
            return header.hasNonNull("kid") ? header.get("kid").asText() : null;
        } catch (Exception e) {
            return null;
        }
    }

    private PublicKey keyFor(String kid) {
        if (keys.isEmpty() || fetchedAt.plus(props.keyCacheSeconds()).isBefore(Instant.now())) refresh();
        return kid == null ? keys.values().stream().findFirst().orElse(null) : keys.get(kid);
    }

    private void refresh() {
        if (!keys.isEmpty() && triedAt.plus(cooldown()).isAfter(Instant.now())) return;
        triedAt = Instant.now();
        try {
            JsonNode set = fetch.apply(props.jwksUri());
            Map<String, PublicKey> fresh = new ConcurrentHashMap<>();
            if (set != null) {
                for (JsonNode jwk : set.path("keys")) {
                    if (!"RSA".equals(jwk.path("kty").asText())) continue;
                    String kid = jwk.path("kid").asText(null);
                    if (kid == null || kid.isBlank()) continue;
                    try {
                        fresh.put(kid, rsa(jwk));
                    } catch (Exception e) {
                        log.warn("Skipping an unusable JWK from {}: {}", props.jwksUri(), e.toString());
                    }
                }
            }
            if (fresh.isEmpty()) {
                log.warn("Dhuri key set at {} contained no usable RSA keys", props.jwksUri());
                return;
            }
            keys.keySet().retainAll(fresh.keySet());
            keys.putAll(fresh);
            fetchedAt = Instant.now();
        } catch (Exception e) {
            // A fetch failure must not discard keys already held: a provider outage should not log
            // everyone out, and cached keys still verify the tokens they signed.
            log.warn("Could not fetch the Dhuri key set from {}: {}", props.jwksUri(), e.toString());
        }
    }

    /** A flood of made-up key ids must not become a flood of requests, while a rotation still lands quickly. */
    private Duration cooldown() {
        return props.keyCacheSeconds().compareTo(KEY_COOLDOWN) < 0 ? props.keyCacheSeconds() : KEY_COOLDOWN;
    }

    private static PublicKey rsa(JsonNode jwk) throws Exception {
        BigInteger n = new BigInteger(1, B64URL.decode(jwk.path("n").asText()));
        BigInteger e = new BigInteger(1, B64URL.decode(jwk.path("e").asText()));
        return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));
    }
}
