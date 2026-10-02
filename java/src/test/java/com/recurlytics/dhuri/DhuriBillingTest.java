package com.recurlytics.dhuri;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DhuriBillingTest {

    private static final String KEY = "sk_test_0123456789";
    private static final String LINK = "plk_01a0fc41687d706c8dc3726fc62d883d";

    private HttpServer server;
    private final List<String> seen = new CopyOnWriteArrayList<>();
    private DhuriBilling billing;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(ex.getRequestMethod() + " " + ex.getRequestURI().getPath() + " " + ex.getRequestHeaders().getFirst("Authorization") + " " + body);
            String path = ex.getRequestURI().getPath();
            int status = 200;
            String out;
            if (path.equals("/api/v1/pricing")) {
                out = """
                        [{"plan":"pro","planName":"Pro","durationDays":30,"prices":[{"currency":"NPR","amountMinor":150000}],
                          "paymentUrl":"https://one.example.com/console/login?env=env_x&pay=%s","extra":"ignored"},
                         {"plan":"team","planName":"Team","durationDays":null,"prices":[{"currency":"USD","amountMinor":900}],"paymentUrl":null}]
                        """.formatted(LINK);
            } else if (path.equals("/api/v1/payment-links") && ex.getRequestMethod().equals("POST")) {
                if (body.contains("\"nope\"")) {
                    status = 404;
                    out = "{\"type\":\"about:blank\",\"status\":404,\"detail\":\"Plan 'nope' not found\",\"code\":\"not_found\"}";
                } else {
                    status = 201;
                    out = "{\"id\":\"%s\",\"plan\":\"pro\",\"planName\":\"Pro\",\"active\":true,\"payable\":false,\"url\":null,\"createdAt\":\"2026-10-02T10:00:00Z\"}".formatted(LINK);
                }
            } else if (path.equals("/api/v1/payment-links/" + LINK)) {
                out = "{\"id\":\"%s\",\"plan\":\"pro\",\"planName\":\"Pro\",\"active\":false,\"payable\":true,\"url\":\"https://x/pay\",\"createdAt\":\"2026-10-02T10:00:00Z\"}".formatted(LINK);
            } else {
                status = 502;
                out = "<html>bad gateway</html>";
            }
            byte[] bytes = out.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(status, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });
        server.start();
        billing = new DhuriBilling("http://127.0.0.1:" + server.getAddress().getPort() + "/", KEY);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void pricingReadsPlansPricesAndLinksWithTheKey() {
        List<DhuriBilling.Offer> offers = billing.pricing();

        assertThat(offers).hasSize(2);
        assertThat(offers.get(0).paymentUrl()).endsWith("pay=" + LINK);
        assertThat(offers.get(0).prices()).containsExactly(new DhuriBilling.Price("NPR", 150_000));
        assertThat(offers.get(1).paymentUrl()).as("no link, or payments not on: no buy button").isNull();
        assertThat(seen).singleElement().asString().startsWith("GET /api/v1/pricing Bearer " + KEY);
    }

    @Test
    void createsAndTogglesLinks() {
        DhuriBilling.PaymentLink created = billing.createPaymentLink("pro");
        assertThat(created.payable()).isFalse();
        assertThat(created.url()).isNull();
        assertThat(seen.getLast()).isEqualTo("POST /api/v1/payment-links Bearer " + KEY + " {\"plan\":\"pro\"}");

        assertThat(billing.setPaymentLinkActive(LINK, false).active()).isFalse();
        assertThat(seen.getLast()).isEqualTo("PATCH /api/v1/payment-links/" + LINK + " Bearer " + KEY + " {\"active\":false}");
    }

    @Test
    void refusalsCarryTheApiCode() {
        assertThatThrownBy(() -> billing.createPaymentLink("nope"))
                .isInstanceOfSatisfying(DhuriBilling.DhuriApiException.class, e -> {
                    assertThat(e.status()).isEqualTo(404);
                    assertThat(e.code()).isEqualTo("not_found");
                    assertThat(e.getMessage()).contains("nope");
                });
        assertThatThrownBy(() -> billing.paymentLinks())
                .isInstanceOfSatisfying(DhuriBilling.DhuriApiException.class, e -> assertThat(e.code()).isEqualTo("http_502"));
    }

    @Test
    void aLinkIdThatIsNotOneNeverReachesTheNetwork() {
        assertThatThrownBy(() -> billing.setPaymentLinkActive("../pricing", true)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> billing.setPaymentLinkActive(null, true)).isInstanceOf(IllegalArgumentException.class);
        assertThat(seen).isEmpty();
    }

    @Test
    void refusesToStartHalfConfigured() {
        assertThatThrownBy(() -> new DhuriBilling("ftp://x", KEY)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DhuriBilling("https://x", " ")).isInstanceOf(IllegalArgumentException.class);
    }
}
