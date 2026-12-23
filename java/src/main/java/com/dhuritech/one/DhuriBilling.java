package com.dhuritech.one;

import com.fasterxml.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.http.HttpClient;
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

    private final ApiHttp api;

    /**
     * @param apiUrl the Dhuri API origin, for example {@code https://api.example.com}
     * @param apiKey the environment's secret key, {@code sk_…}
     */
    public DhuriBilling(String apiUrl, String apiKey) {
        this(apiUrl, apiKey, ApiHttp.defaultClient());
    }

    public DhuriBilling(String apiUrl, String apiKey, HttpClient http) {
        this.api = new ApiHttp(apiUrl, apiKey, http);
    }

    /** Every plan with a price, its prices, and the link that sells it. For a pricing page. */
    public List<Offer> pricing() {
        return Arrays.asList(api.call("GET", "pricing", null, Offer[].class));
    }

    public List<PaymentLink> paymentLinks() {
        return Arrays.asList(api.call("GET", "payment-links", null, PaymentLink[].class));
    }

    /** Opens a new link for the plan (its key, or its {@code plan_…} id). Plans can have several. */
    public PaymentLink createPaymentLink(String plan) {
        return api.call("POST", "payment-links", Map.of("plan", Objects.requireNonNull(plan, "plan")), PaymentLink.class);
    }

    /** A link that is off answers "not available" to anyone who opens it; turning it on again restores it. */
    public PaymentLink setPaymentLinkActive(String linkId, boolean active) {
        return api.call("PATCH", "payment-links/" + segment(linkId), Map.of("active", active), PaymentLink.class);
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
        private String requestId;

        public DhuriApiException(int status, String code, String message, Throwable cause) {
            super(message, cause);
            this.status = status;
            this.code = code;
        }

        static DhuriApiException from(int status, byte[] body, String requestId) {
            String code = "http_" + status;
            String message = "Dhuri answered " + status;
            try {
                JsonNode problem = ApiHttp.JSON.readTree(body);
                code = problem.path("code").asText(code);
                message = problem.path("detail").asText(message);
                requestId = problem.path("requestId").asText(requestId);
            } catch (IOException ignored) {
                // Not a problem document (a proxy page, say): the status alone has to do.
            }
            DhuriApiException refusal = new DhuriApiException(status, code, message, null);
            refusal.requestId = requestId;
            return refusal;
        }

        public int status() {
            return status;
        }

        public String code() {
            return code;
        }

        /** What to quote when asking for help; null when the request never got an answer. */
        public String requestId() {
            return requestId;
        }
    }
}
