# Releasing to Maven Central

One-time setup, then every release is a tag.

Sonatype's Central Portal has replaced OSSRH, so the instructions below are for the Portal
(`central.sonatype.com`), not the old `oss.sonatype.org`. Their UI changes; the four things it wants
from you do not: a namespace you control, a token, a signing key, and a release that is complete
(sources, javadoc, signature).

---

## One-time setup

### 1. Create the portal account

<https://central.sonatype.com> → **Sign in** → register. Signing in with the GitHub account that
owns `Recurlytics` is the fastest path, since GitHub ownership is also accepted as namespace
verification.

### 2. Verify the `com.recurlytics` namespace

This is the step that stops someone else from publishing under your group.

1. Portal → **Namespaces** → **Verify a namespace** (or *Add Namespace*).
2. Choose **DNS** verification and enter `com.recurlytics`.
3. The portal gives you a **TXT record**: a hostname under `recurlytics.com` and a value to paste.
4. Add it in Cloudflare: **DNS** → `recurlytics.com` → **Add record** → type **TXT**, name as given,
   value as given, proxy **DNS only** (the orange cloud must be **off** — proxied records cannot
   serve TXT verification).
5. Back in the portal, hit **Verify**. Propagation is usually minutes; Cloudflare's edge can make it
   look immediate.

If the portal offers **GitHub** verification instead, use it: confirm it points at
`Recurlytics/dhuri-sdks`.

> `io.dhuri` was deliberately not used. Verifying it would require owning `dhuri.io`, which has no
> DNS records at all.

### 3. Generate a portal token

Portal → **Account** (or *View Account*) → **Generate User Token**. You get a username and password
pair. This is **not** your login — it is a separate deployment credential, and it is shown once.

Put it where the build reads it: in CI as repository secrets, or locally in `~/.m2/settings.xml`:

```xml
<settings>
  <servers>
    <server>
      <id>central</id>
      <username>THE_TOKEN_USERNAME</username>
      <password>THE_TOKEN_PASSWORD</password>
    </server>
  </servers>
</settings>
```

The `<id>` must be `central` — that is what `central-publishing-maven-plugin` looks up
(`publishingServerId` in `pom.xml`).

### 4. Signing key

A 4096-bit RSA key already exists on this machine:

```
fingerprint: 527899E13F57931CF30F2BEE41D6CB21A1216C44
key id:      41D6CB21A1216C44
uid:         Recurlytics <security@recurlytics.com>
expires:     2028-09-26
passphrase:  ~/.gnupg/dhuri-signing-passphrase   (mode 600)
```

The passphrase file is a bootstrap convenience. **Change it** — ideally to something you store in a
password manager rather than on disk:

```sh
gpg --passwd 41D6CB21A1216C44
rm ~/.gnupg/dhuri-signing-passphrase
```

The **public** key must be on a keyserver so Central can verify signatures. It has been sent to
three; re-send after any change:

```sh
gpg --keyserver keyserver.ubuntu.com --send-keys 527899E13F57931CF30F2BEE41D6CB21A1216C44
gpg --keyserver keys.openpgp.org --send-keys 527899E13F57931CF30F2BEE41D6CB21A1216C44
gpg --keyserver pgp.mit.edu --send-keys 527899E13F57931CF30F2BEE41D6CB21A1216C44
```

`keys.openpgp.org` does not publish the email address until you click its confirmation link; the key
is still usable for verification either way.

**Back up the revocation certificate** — it is at
`~/.gnupg/openpgp-revocs.d/527899E13F57931CF30F2BEE41D6CB21A1216C44.rev`. If the key is ever
compromised, that is how you invalidate it publicly. Store it somewhere that is not this laptop.

---

## Every release

### 1. Bump the version

Edit `java/pom.xml` — `<version>` — and the `<tag>` inside `<scm>`.

Versions are never reused. Once `0.1.0` is on Central it is there permanently; a fix ships as
`0.1.1`.

### 2. Verify locally

```sh
cd java
mvn clean verify              # build + tests, no network needed beyond a cold cache
mvn -Prelease clean verify    # adds sources, javadoc, GPG signature
```

The second command is what CI runs. It needs the passphrase; the agent prompts for it, or pre-unlock:

```sh
gpg --batch --pinentry-mode loopback --passphrase-fd 0 \
    --export-secret-keys 41D6CB21A1216C44 </dev/null 2>/dev/null || true
```

### 3. Tag and push

```sh
git commit -am "Release 0.1.1"
git tag -a v0.1.1 -m "Release 0.1.1"
git push origin main v0.1.1
```

CI checks that the tag matches the POM version, then runs `mvn -Prelease deploy`. The workflow waits
until Central reports **published** (`waitUntil: published`), so a green run means the artifact is
actually resolvable — not merely uploaded.

---

## CI secrets

Required in the `maven-central` environment:

| Secret | Value |
|---|---|
| `MAVEN_CENTRAL_USERNAME` | Portal token username |
| `MAVEN_CENTRAL_TOKEN` | Portal token password |
| `GPG_PRIVATE_KEY` | `gpg --export-secret-keys --armor 41D6CB21A1216C44` |
| `GPG_PASSPHRASE` | The key's passphrase |

Exporting the private key into CI is the normal trade-off for automated releases. It is why the
workflow is gated on an explicit `v*` tag and a named `environment: maven-central` — set the
environment to require reviewers in repository settings and publishing needs a human click.

---

## When a release is rejected

| Error | Cause |
|---|---|
| `namespace not verified` | Step 2 incomplete, or the TXT record is proxied (orange cloud on) |
| `GPG signatures missing` | Profile not `release`, or the signing step was skipped |
| `invalid signature` | Public key not on a keyserver, or a different key signed it |
| `javadoc/dources jar missing` | `-Prelease` not active |
| `deployment already exists` | A prior upload of the same version is still in review — publish it from the portal's *Deployments* page, or bump the version |

The portal's **Deployments** page shows a rejected upload's exact reason, which is more useful than
the CLI output.

---

## Adding a language later

A TypeScript or Python release needs the same four things in its own file: verified namespace
(already done for `com.recurlytics`), a token, a signature where the ecosystem expects one
(sigstore/OIDC for npm and PyPI, no GPG), and a tag-gated workflow. The namespace you verified once
here is shared by all of them.
