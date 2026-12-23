# Dhuri SDKs

Client libraries for [Dhuri One](https://one.dhuritech.com).

Each language is a subdirectory with its own build, version, and release. They are kept together
because they are the same surface: what an application must do correctly to accept Dhuri as its
identity provider.

| Language | Path | Package | Status |
|---|---|---|---|
| TypeScript | [`typescript/`](typescript/) | `@dhuri/one` | Not yet published |
| Java | [`java/`](java/) | `com.dhuritech:dhuri-one` | Not yet published |

## What the SDKs do

Dhuri is an OAuth 2.1 provider, so verification is against a published key set rather than a shared
secret. Every SDK therefore does two things:

**Verify a token** — fetch and cache the key set, check the signature, pin the issuer to one
environment and the audience to one application, and check expiry, clock skew, and token age. A
user mapping to your own id means a signed-in user needs no lookup.

**Verify a webhook** — check `Dhuri-Signature` against `<timestamp>.<body>`, constant-time, inside a
time window. Without the window a captured delivery could be replayed indefinitely.

**Sell plans** — list plans with their prices and payment links, and open links, with the
environment's secret API key. The hosted page does the rest: sign-in, checkout, and assigning the plan.

The verifying halves are the part an application cannot write casually and get right. Everything
else — provisioning users, managing entitlements — is either not implemented yet or belongs in your
own code.

## Adding a language

1. Create `python/`, `go/`, etc. with its own build and version.
2. Cover the same contract: issuer pinning, audience pinning, unknown-key refetch, key fetch
   failure, and a rejected case for every refusal reason.
3. Publish under the Dhuri name.

The rejection cases are the tests worth keeping. A verifier that only proves it accepts a good token
proves almost nothing.

## Releasing

Releases are tagged and published from CI. See [`java/RELEASING.md`](java/RELEASING.md) for the
Maven Central specifics — namespace verification, signing, and the one-time portal setup — and
[`typescript/RELEASING.md`](typescript/RELEASING.md) for npm.

## License

[Apache-2.0](LICENSE)
