# Dhuri One Java SDK

Accept Dhuri One as your identity provider, and verify the webhooks it sends you.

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
user.features();        // granted features
user.plans();           // plans, with the computed status applied
```

`applicationId()` returns the `external_id` you supplied, falling back to Dhuri's own subject. Using
`externalId` means a signed-in user needs no lookup to find their record.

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

## Spring Boot

Add the dependency and set two properties. The verifier is then a bean, with no code:

```yaml
dhuri:
  issuer: https://api.example.com/oidc/env_01a0ddec3fc87290a9ff42247b57a0ed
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
| Expiry and clock skew | an expired token |
| `maxTokenAge`, default 7 days | a token minted long ago with a leaked signing key |

Keys are cached. A signature matching no cached key triggers one refetch, so a rotation takes effect
without a restart and without ever trusting an unknown key. A failed fetch keeps the cached keys: a
provider outage should not sign everyone out.

## Building

```
mvn test
```

## Not in here yet

A management API client for provisioning users and entitlements from your own code, and a Spring
Security starter that wires the filter for you. The verification and webhook halves are the part an
application cannot write correctly on its own, so they are the part that is here.
