# Dhuri One Java SDK

Accept Dhuri One as your identity provider, check what someone may do, count what they use, and verify the webhooks it sends you.

```xml
<dependency>
  <groupId>com.dhuritech</groupId>
  <artifactId>dhuri-one</artifactId>
  <version>0.3.1</version>
</dependency>
```

Java 21 or later.

There is no shared secret. Dhuri is an OAuth 2.1 provider, so the SDK verifies tokens against a
published key set: nothing to distribute, nothing to rotate, and a leaked application credential
cannot mint tokens.

## Verify a token

```java
var props = new DhuriProperties(issuer, clientId, null, null, null, null, null);
var verifier = new DhuriTokenVerifier(props, uri -> fetchJwks(uri));

DhuriUser user = verifier.verify(authorizationHeaderToken);
if (user == null) {
    return ResponseEntity.status(401).build();
}
user.applicationId();   // the id you set when you created the user — key your rows on this
user.roles();           // roles in the acting scope
user.can("orders:create"); // permissions, wildcards included
user.hasFeature("exports"); // on, "unlimited", or a cap above zero
user.plans();           // plans, with the computed status applied
```

`applicationId()` returns the `external_id` you supplied, falling back to Dhuri's own subject. Using
`externalId` means a signed-in user needs no lookup to find their record.

## Check access and count usage

```java
var access = new DhuriAccess("https://one-api.dhuritech.com", System.getenv("DHURI_API_KEY")); // sk_…, server side only

if (!access.can(user.subject(), "orders:create")) {
    return ResponseEntity.status(403).build();
}

var result = access.recordUsage(DhuriAccess.Usage.ofUser(user.subject(), "api_calls")
        .idempotencyKey(requestId)); // a UUID: a retry with the same one is counted once
result.remaining();               // null when the plan sets no cap
```

Name the user by `subject()` (`usr_…`), not `applicationId()`. At the cap, `recordUsage` throws
`DhuriApiException` with code `quota_exceeded` and counts nothing; `requestId()` identifies the call if
you need help with it.

## Verify a webhook

```java
var verifier = new WebhookVerifier(endpointSecret);

if (!verifier.verify(request.getHeader("Dhuri-Signature"), request.getBody())) {
    return ResponseEntity.status(401).build();
}
```

Pass the **exact bytes received**. Re-serialising a parsed body changes key order and whitespace,
and the signature will not match. `verifyDetailed` returns the reason instead of a boolean, for logs.

The timestamp is checked as well as the signature, so a captured request cannot be replayed forever.
The default window is five minutes; `new WebhookVerifier(secret, Duration.ofSeconds(30))` tightens it.

## Sell plans with payment links

```java
var billing = new DhuriBilling("https://one-api.dhuritech.com", System.getenv("DHURI_API_KEY")); // sk_…, server side only

for (DhuriBilling.Offer o : billing.pricing()) {
    // o.planName(), o.durationDays(), o.prices() in minor units
    if (o.paymentUrl() != null) {
        // render a "Buy" button that opens o.paymentUrl()
    }
}

billing.createPaymentLink("pro");          // once per plan, or create it in the console
```

The link opens Dhuri's hosted page: the buyer picks a price, signs in or registers, pays, and the plan
is assigned to their account when the payment is confirmed. Your app learns about it from the
`plan.assigned` webhook or the `plans` claim on their next token.

`paymentUrl` is null when no link is on for the plan, or the environment cannot take payments yet.
Show no buy button then. Prices are set by an admin in the console; an API key can read them and
open links, never change what anything costs. Refusals throw `DhuriApiException` with a stable
`code()` such as `no_price`.

Signed-in users can also buy and renew from the hosted account page, with no code on your side.

## Spring Boot

Add the dependency and set two properties. The verifier is then a bean, with no code. Add
`dhuri.api.key` and `DhuriAccess` and `DhuriBilling` are beans too (`dhuri.api.url` only if the API is
somewhere other than `https://one-api.dhuritech.com`):

```yaml
dhuri:
  issuer: https://one-api.dhuritech.com/oidc/env_01a0ddec3fc87290a9ff42247b57a0ed
  audience: your-client-id
```

```java
@Bean
SecurityFilterChain chain(HttpSecurity http, DhuriTokenVerifier dhuri) {
    return http.csrf(AbstractHttpConfigurer::disable).authorizeHttpRequests(a -> a
            .requestMatchers("/api/**").authenticated()
            .anyRequest().permitAll())
        .addFilterBefore((req, res, f) -> {
            String header = req.getHeader("Authorization");
            if (header != null && header.startsWith("Bearer ")) {
                DhuriUser user = dhuri.verify(header.substring(7));
                if (user != null) req.setAttribute("user", user);
            }
            f.doFilter(req, res);
        }, BearerTokenAuthenticationFilter.class)
        .build();
}
```

Unset, nothing is registered and the application behaves as before.

## What is checked

| Check | Refuses |
|---|---|
| Signature (RS256, published keys) | a forged or tampered token |
| Issuer, pinned to one environment | a token from a dev environment in production |
| Audience, pinned to this client | a token minted for another app |
| Access token only | an ID token sent as if it granted access |
| Expiry and clock skew | an expired token |
| `maxTokenAge`, default 7 days | a token minted long ago with a leaked signing key |

Keys are cached. A signature matching no cached key triggers one refetch, so a rotation takes effect
without a restart and without ever trusting an unknown key. A failed fetch keeps the cached keys: a
provider outage should not sign everyone out.

## Moving from `com.recurlytics:dhuri-sdk-java`

Version 0.2.0 stays on Maven Central but gets no more releases. To move:

1. Change the dependency to `com.dhuritech:dhuri-one:0.3.1`.
2. Change imports from `com.recurlytics.dhuri` to `com.dhuritech.one`. Your `dhuri.*` properties stay the same.
3. `features()` is now a map of feature name to value, and `hasFeature` reads it correctly. In 0.2.0 it
   always answered `false` for tokens from Dhuri One.
4. `verify` now refuses ID tokens. Send the access token to your API.

## Building

```
mvn test
```

## Not in here yet

A management API client for provisioning users and plans from your own code, and a Spring Security
starter that wires the filter for you.
