package com.recurlytics.dhuri;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Connection details for a Dhuri One environment.
 *
 * <p>Nothing here is a secret. Dhuri is an OAuth 2.1 provider: the application verifies tokens
 * against a published key set, so there is no shared key to distribute or rotate. That is the
 * reason this is a plain value object rather than a credentials holder.
 *
 * @param issuer          the environment's issuer, exactly as discovery reports it
 * @param audience        this application's client id in Dhuri
 * @param discoveryPath   discovery document path, relative to the issuer
 * @param jwksPath        key set path, relative to the issuer
 * @param clockSkew       tolerance for clock difference when checking expiry
 * @param keyCacheSeconds how long a fetched key set is reused
 * @param maxTokenAge     longest accepted token lifetime, as a backstop on a compromised signing key
 */
@ConfigurationProperties(prefix = "dhuri")
public record DhuriProperties(
        String issuer,
        String audience,
        String discoveryPath,
        String jwksPath,
        java.time.Duration clockSkew,
        java.time.Duration maxTokenAge,
        java.time.Duration keyCacheSeconds) {

    public DhuriProperties {
        discoveryPath = blank(discoveryPath, "/.well-known/openid-configuration");
        jwksPath = blank(jwksPath, "/oauth2/jwks");
        clockSkew = clockSkew == null || clockSkew.isNegative() ? java.time.Duration.ofSeconds(60) : clockSkew;
        maxTokenAge = maxTokenAge == null ? java.time.Duration.ofDays(7) : maxTokenAge;
        keyCacheSeconds = keyCacheSeconds == null || keyCacheSeconds.isNegative()
                ? java.time.Duration.ofMinutes(5) : keyCacheSeconds;
    }

    private static String blank(String v, String fallback) {
        return v == null || v.isBlank() ? fallback : v;
    }

    /** Fails closed when half-configured, rather than reaching out to a URL built from nothing. */
    public boolean configured() {
        return issuer != null && !issuer.isBlank() && audience != null && !audience.isBlank();
    }

    public String jwksUri() {
        return issuer.replaceAll("/+$", "") + jwksPath;
    }

    public String discoveryUri() {
        return issuer.replaceAll("/+$", "") + discoveryPath;
    }
}
