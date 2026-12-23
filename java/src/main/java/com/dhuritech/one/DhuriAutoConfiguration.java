package com.dhuritech.one;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

import java.time.Duration;

/**
 * Registers a {@link DhuriTokenVerifier} when {@code dhuri.issuer} and {@code dhuri.audience} are
 * set, so a Spring Boot application needs no code to accept Dhuri tokens.
 *
 * <p>Nothing is registered when it is unconfigured, and the verifier fails closed in that case
 * anyway. An application that has not finished wiring Dhuri keeps running on its own sign-in rather
 * than failing to start.
 *
 * <p>Override the {@code DhuriTokenVerifier} bean to change how keys are fetched - a proxy, a
 * pinned key set, a different HTTP client.
 */
@AutoConfiguration
@EnableConfigurationProperties(DhuriProperties.class)
public class DhuriAutoConfiguration {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "dhuri", name = "issuer")
    public DhuriTokenVerifier dhuriTokenVerifier(DhuriProperties props) {
        // Short timeouts: this is on the request path of a first-time verification, and a slow key
        // fetch would be a slow login. Cached keys mean this is not paid per request.
        var factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout((int) Duration.ofSeconds(3).toMillis());
        factory.setReadTimeout((int) Duration.ofSeconds(5).toMillis());
        RestClient http = RestClient.builder().requestFactory(factory).build();

        return new DhuriTokenVerifier(props, uri -> {
            JsonNode set = http.get().uri(uri).retrieve().body(JsonNode.class);
            return set;
        });
    }

    private static final String DEFAULT_API = "https://one-api.dhuritech.com";

    /** With {@code dhuri.api.key} set, access checks and usage are a bean. */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "dhuri.api", name = "key")
    public DhuriAccess dhuriAccess(Environment env) {
        return new DhuriAccess(env.getProperty("dhuri.api.url", DEFAULT_API), env.getRequiredProperty("dhuri.api.key"));
    }

    /** With {@code dhuri.api.key} set, plans and payment links are a bean too. */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "dhuri.api", name = "key")
    public DhuriBilling dhuriBilling(Environment env) {
        return new DhuriBilling(env.getProperty("dhuri.api.url", DEFAULT_API), env.getRequiredProperty("dhuri.api.key"));
    }
}
