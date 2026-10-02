package com.recurlytics.dhuri;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * What your application sells, and the links that sell it.
 *
 * <p>A payment link opens Dhuri's hosted page for the environment: the buyer picks a price, signs in
 * or registers, pays, and gets the plan. Prices are set in the Dhuri console by an admin; this client
 * only reads them, so an API key cannot change what anything costs.
 *
 * <p>Uses the environment's secret API key ({@code sk_…}). Keep it on your server: never ship it to a
 * browser or a mobile app.
 */
public class DhuriBilling {

    /** One price of a plan, in the currency's smallest unit (paisa, cents). */
    public record Price(String currency, long amountMinor) {}

    /**
     * A plan that can be bought. {@code paymentUrl} is null while no link is on for the plan, or while
     * the environment cannot take payments yet; show no buy button then.
     */
    public record Offer(String plan, String planName, Integer durationDays, List<Price> prices, String paymentUrl) {}

    /** {@code url} is null until the environment can take payments ({@code payable}). */
    public record PaymentLink(String id, String plan, String planName, boolean active, boolean payable, String url,
                              String createdAt) {}

    private static final ObjectMapper JSON = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private final URI base;
    private final String apiKey;
    private final HttpClient http;

    /**
     * @param apiUrl the Dhuri API origin, for example {@code https://api.example.com}
     * @param apiKey the environment's secret key, {@code sk_…}
     */
    public DhuriBilling(String apiUrl, String apiKey) {
        this(apiUrl, apiKey, HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build());
    }

    public DhuriBilling(String apiUrl, String apiKey, HttpClient http) {
        if (apiUrl == null || !apiUrl.matches("https?://.+")) {
            throw new IllegalArgumentException("apiUrl must be an http(s) origin");
        }
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalArgumentException("apiKey is required");
        }
        this.base = URI.create(apiUrl.replaceAll("/+$", "") + "/api/v1/");
        this.apiKey = apiKey;
        this.http = Objects.requireNonNull(http);
    }

    /** Every plan with a price, its prices, and the link that sells it. For a pricing page. */
    public List<Offer> pricing() {
        return Arrays.asList(call("GET", "pricing", null, Offer[].class));
    }

    public List<PaymentLink> paymentLinks() {
        return Arrays.asList(call("GET", "payment-links", null, PaymentLink[].class));
    }

    /** Opens a new link for the plan (its key, or its {@code plan_…} id). Plans can have several. */
    public PaymentLink createPaymentLink(String plan) {
        return call("POST", "payment-links", Map.of("plan", Objects.requireNonNull(plan, "plan")), PaymentLink.class);
    }

    /** A link that is off answers "not available" to anyone who opens it; turning it on again restores it. */
    public PaymentLink setPaymentLinkActive(String linkId, boolean active) {
        return call("PATCH", "payment-links/" + segment(linkId), Map.of("active", active), PaymentLink.class);
    }

    private <T> T call(String method, String path, Object body, Class<T> type) {
        try {
            HttpRequest.Builder req = HttpRequest.newBuilder(base.resolve(path))
                    .timeout(Duration.ofSeconds(10))
                    .header("Authorization", "Bearer " + apiKey)
                    .header("Accept", "application/json");
            if (body == null) {
                req.method(method, HttpRequest.BodyPublishers.noBody());
            } else {
                req.header("Content-Type", "application/json")
                        .method(method, HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(body)));
            }
            HttpResponse<byte[]> res = http.send(req.build(), HttpResponse.BodyHandlers.ofByteArray());
            if (res.statusCode() / 100 != 2) {
                throw DhuriApiException.from(res.statusCode(), res.body());
            }
            return JSON.readValue(res.body(), type);
        } catch (IOException e) {
            throw new DhuriApiException(0, "network_error", "Could not reach Dhuri: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new DhuriApiException(0, "interrupted", "Interrupted while calling Dhuri", e);
        }
    }

    /** Checked, not encoded: the request URI is resolved, and a ".." would otherwise reach a different endpoint. */
    private static String segment(String id) {
        if (id == null || !id.matches("plk_[0-9a-f]{32}")) {
            throw new IllegalArgumentException("Not a payment link id: " + id);
        }
        return id;
    }

    /** A refusal from the Dhuri API: {@code code} is the stable value to branch on, e.g. {@code no_price}. */
    public static class DhuriApiException extends RuntimeException {

        private final int status;
        private final String code;

        public DhuriApiException(int status, String code, String message, Throwable cause) {
            super(message, cause);
            this.status = status;
            this.code = code;
        }

        static DhuriApiException from(int status, byte[] body) {
            String code = "http_" + status;
            String message = "Dhuri answered " + status;
            try {
                JsonNode problem = JSON.readTree(body);
                code = problem.path("code").asText(code);
                message = problem.path("detail").asText(message);
            } catch (IOException ignored) {
                // Not a problem document (a proxy page, say): the status alone has to do.
            }
            return new DhuriApiException(status, code, message, null);
        }

        public int status() {
            return status;
        }

        public String code() {
            return code;
        }
    }
}
