package com.dhuritech.one;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DhuriAccessTest {

    private HttpServer server;
    private DhuriAccess access;
    private int status = 200;
    private String answer = "{}";
    private String path;
    private String sent;
    private String authorization;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            path = exchange.getRequestMethod() + " " + exchange.getRequestURI();
            sent = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            authorization = exchange.getRequestHeaders().getFirst("Authorization");
            byte[] body = answer.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("X-Request-Id", "req_header");
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        access = new DhuriAccess("http://127.0.0.1:" + server.getAddress().getPort() + "/", " sk_test_x\n");
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void asksWithOnlyTheFieldsGiven() {
        answer = "{\"allowed\":true,\"permission\":true,\"feature\":null,\"reason\":null,\"new\":1}";

        assertTrue(access.can("usr_1", "orders:create"));
        assertEquals("POST /api/v1/check", path);
        assertEquals("Bearer sk_test_x", authorization);
        assertEquals("{\"user\":\"usr_1\",\"permission\":\"orders:create\"}", sent);
    }

    @Test
    void saysWhyNot() {
        answer = "{\"allowed\":false,\"feature\":false,\"reason\":\"feature_unavailable\"}";

        assertFalse(access.hasFeature("usr_1", "exports"));
        DhuriAccess.CheckResult result = access.check(new DhuriAccess.CheckRequest("usr_1", null, "exports", null));
        assertEquals("feature_unavailable", result.reason());
        assertNull(result.permission());
    }

    @Test
    void recordsOneUseUnlessToldOtherwise() {
        answer = "{\"allowed\":true,\"used\":1,\"limit\":null,\"remaining\":null,\"idempotentReplay\":false}";

        DhuriAccess.UsageResult result = access.recordUsage(DhuriAccess.Usage.ofUser("usr_1", "calls"));

        assertEquals(1, result.used());
        assertNull(result.limit());
        assertEquals("POST /api/v1/usage", path);
        assertEquals("{\"subjectType\":\"user\",\"subjectId\":\"usr_1\",\"feature\":\"calls\",\"amount\":1}", sent);

        UUID key = UUID.fromString("3f2504e0-4f89-41d3-9a0c-0305e82c3301");
        access.recordUsage(DhuriAccess.Usage.ofTeam("team_1", "calls").amount(5).idempotencyKey(key));
        assertTrue(sent.contains("\"amount\":5"));
        assertTrue(sent.contains("\"idempotencyKey\":\"" + key + "\""));
        assertThrows(IllegalArgumentException.class, () -> DhuriAccess.Usage.ofUser("usr_1", "calls").amount(0));
    }

    @Test
    void refusalsCarryCodeAndRequestId() {
        status = 403;
        answer = "{\"code\":\"quota_exceeded\",\"detail\":\"Used up\",\"requestId\":\"req_body\"}";
        var refused = assertThrows(DhuriBilling.DhuriApiException.class,
                () -> access.recordUsage(DhuriAccess.Usage.ofUser("usr_1", "calls")));
        assertEquals("quota_exceeded", refused.code());
        assertEquals("req_body", refused.requestId());

        status = 502;
        answer = "<html>bad gateway</html>";
        var proxy = assertThrows(DhuriBilling.DhuriApiException.class, () -> access.can("usr_1", "a:b"));
        assertEquals("http_502", proxy.code());
        assertEquals("req_header", proxy.requestId());
    }

    @Test
    void aBrokenKeyIsNeverQuotedBack() {
        var refused = assertThrows(IllegalArgumentException.class,
                () -> new DhuriAccess("https://api.example.com", "sk_test_secret\nvalue"));
        assertFalse(refused.getMessage().contains("secret"));
    }
}
