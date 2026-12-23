package com.dhuritech.one;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * The identity carried by a Dhuri token.
 *
 * <p>{@code subject} is Dhuri's own stable identifier for the person and is always present.
 * {@code externalId} is the identifier the application supplied when it created the user, and is
 * what an application that keys its own rows should use - so a signed-in user needs no lookup to
 * find their record.
 *
 * @param subject      Dhuri's identifier, {@code usr_…}
 * @param externalId   this application's own id for the user, when one was set
 * @param email        present on an id token, and on an access token once the scope allows it
 * @param emailVerified whether the address has been proven
 * @param name         display name, when known
 * @param environment  the environment the token was minted for, {@code env_…}
 * @param team         the team the request acted as, {@code team_…}, when there is one
 * @param roles        roles held in the acting scope
 * @param permissions  permissions held, for example {@code orders:create} or {@code orders:*}
 * @param features     plan features by name: {@code true}/{@code false}, a cap, or {@code "unlimited"}
 * @param plans        plans held, with the computed status already applied
 * @param entitlementsUri set instead of the lists when they were too large to inline
 * @param issuedAt     when the token was minted
 * @param expiresAt    when it stops being valid
 */
public record DhuriUser(
        String subject,
        String externalId,
        String email,
        boolean emailVerified,
        String name,
        String environment,
        String team,
        List<String> roles,
        List<String> permissions,
        Map<String, Object> features,
        List<String> plans,
        String entitlementsUri,
        Instant issuedAt,
        Instant expiresAt) {

    public DhuriUser {
        roles = roles == null ? List.of() : List.copyOf(roles);
        permissions = permissions == null ? List.of() : List.copyOf(permissions);
        features = features == null ? Map.of() : Map.copyOf(features);
        plans = plans == null ? List.of() : List.copyOf(plans);
    }

    /**
     * The id to key your own rows on.
     *
     * <p>Prefers {@code externalId}, because that is the id the application chose and therefore the
     * one its existing rows already use. Falls back to the subject only when the user was created
     * without one, in which case the application's rows are keyed by something else anyway and need
     * a lookup to reconcile.
     */
    public String applicationId() {
        return externalId == null || externalId.isBlank() ? subject : externalId;
    }

    public boolean isAdmin() {
        return roles.contains("admin");
    }

    public boolean hasRole(String role) {
        return roles.contains(role);
    }

    /** Whether a permission is held, wildcards included: {@code orders:*} covers {@code orders:create}. */
    public boolean can(String permission) {
        return permissions.stream().anyMatch(held -> grants(held, permission));
    }

    /** Whether the plan includes a feature. A counted feature counts when its cap is above zero. */
    public boolean hasFeature(String feature) {
        Object value = features.get(feature);
        return Boolean.TRUE.equals(value) || "unlimited".equals(value)
                || (value instanceof Number cap && cap.doubleValue() > 0);
    }

    public boolean hasPlan(String plan) {
        return plans.contains(plan);
    }

    private static boolean grants(String held, String wanted) {
        if (held.equals(wanted)) return true;
        String[] have = held.split(":", -1);
        String[] want = wanted.split(":", -1);
        for (int i = 0; i < have.length; i++) {
            if (have[i].equals("*") && i == have.length - 1) return want.length >= have.length;
            if (i >= want.length || (!have[i].equals("*") && !have[i].equals(want[i]))) return false;
        }
        return have.length == want.length;
    }

    /** True when entitlements were too large to inline and must be fetched. */
    public boolean entitlementsOmitted() {
        return entitlementsUri != null && !entitlementsUri.isBlank();
    }
}
