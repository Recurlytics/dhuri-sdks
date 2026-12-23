package com.dhuritech.one;

import com.dhuritech.one.DhuriBilling.DhuriApiException;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Objects;

/** One authenticated call to {@code /api/v1}, shared by the clients that hold a secret key. */
final class ApiHttp {

    static final ObjectMapper JSON = new ObjectMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
            .setSerializationInclusion(JsonInclude.Include.NON_NULL);

    private final URI base;
    private final String apiKey;
    private final HttpClient http;

    ApiHttp(String apiUrl, String apiKey, HttpClient http) {
        if (apiUrl == null || !apiUrl.matches("https?://.+")) {
            throw new IllegalArgumentException("apiUrl must be an http(s) origin");
        }
        // Checked here because the JDK quotes a rejected header value, key and all, in its exception.
        if (apiKey == null || !apiKey.strip().matches("[!-~]+")) {
            throw new IllegalArgumentException("apiKey is required and cannot contain spaces or line breaks");
        }
        this.base = URI.create(apiUrl.replaceAll("/+$", "") + "/api/v1/");
        this.apiKey = apiKey.strip();
        this.http = Objects.requireNonNull(http);
    }

    static HttpClient defaultClient() {
        return HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    <T> T call(String method, String path, Object body, Class<T> type) {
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
                throw DhuriApiException.from(res.statusCode(), res.body(),
                        res.headers().firstValue("x-request-id").orElse(null));
            }
            return JSON.readValue(res.body(), type);
        } catch (IOException e) {
            throw new DhuriApiException(0, "network_error", "Could not reach Dhuri: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new DhuriApiException(0, "interrupted", "Interrupted while calling Dhuri", e);
        }
    }
}
