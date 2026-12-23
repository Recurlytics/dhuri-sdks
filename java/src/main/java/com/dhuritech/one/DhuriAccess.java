package com.dhuritech.one;

import java.net.http.HttpClient;
import java.util.Objects;
import java.util.UUID;

/**
 * Asks Dhuri whether someone may do something, and counts what they used.
 *
 * <p>A token already carries roles and features ({@link DhuriUser}); use this when the answer has to
 * be current, or when something is being counted. Users are named by Dhuri's id,
 * {@link DhuriUser#subject()}, not by your own.
 *
 * <p>Uses the environment's secret API key ({@code sk_…}). Keep it on your server. Refusals throw
 * {@link DhuriBilling.DhuriApiException} with a stable {@code code()}.
 */
public class DhuriAccess {

    /** Name a permission, a plan feature, or both. {@code team} is the team the user acts in, if any. */
    public record CheckRequest(String user, String permission, String feature, String team) {}

    /**
     * {@code permission} and {@code feature} are null when they were not asked about. {@code reason}
     * says why not, and is null when allowed.
     */
    public record CheckResult(boolean allowed, Boolean permission, Boolean feature, String reason) {}

    /**
     * Use of a metered feature by a user or a team.
     *
     * @param subjectType    {@code "user"} or {@code "team"}
     * @param subjectId      the {@code usr_…} or {@code team_…} id
     * @param idempotencyKey send the same one on a retry so it is counted once; may be null
     * @param team           for a user, the team they were acting in; may be null
     */
    public record Usage(String subjectType, String subjectId, String feature, long amount, UUID idempotencyKey,
                        String team) {

        public Usage {
            Objects.requireNonNull(subjectType, "subjectType");
            Objects.requireNonNull(subjectId, "subjectId");
            Objects.requireNonNull(feature, "feature");
            if (amount < 1) {
                throw new IllegalArgumentException("amount must be at least 1");
            }
        }

        public static Usage ofUser(String userId, String feature) {
            return new Usage("user", userId, feature, 1, null, null);
        }

        public static Usage ofTeam(String teamId, String feature) {
            return new Usage("team", teamId, feature, 1, null, null);
        }

        public Usage amount(long amount) {
            return new Usage(subjectType, subjectId, feature, amount, idempotencyKey, team);
        }

        public Usage idempotencyKey(UUID key) {
            return new Usage(subjectType, subjectId, feature, amount, key, team);
        }
    }

    /** {@code limit} and {@code remaining} are null when the feature has no cap. */
    public record UsageResult(boolean allowed, long used, Long limit, Long remaining, boolean idempotentReplay,
                              String resetsAt) {}

    private final ApiHttp api;

    /**
     * @param apiUrl the Dhuri API origin, for example {@code https://one-api.dhuritech.com}
     * @param apiKey the environment's secret key, {@code sk_…}
     */
    public DhuriAccess(String apiUrl, String apiKey) {
        this(apiUrl, apiKey, ApiHttp.defaultClient());
    }

    public DhuriAccess(String apiUrl, String apiKey, HttpClient http) {
        this.api = new ApiHttp(apiUrl, apiKey, http);
    }

    public CheckResult check(CheckRequest request) {
        return api.call("POST", "check", Objects.requireNonNull(request, "request"), CheckResult.class);
    }

    /** Whether the user holds the permission now. */
    public boolean can(String userId, String permission) {
        return check(new CheckRequest(Objects.requireNonNull(userId, "userId"),
                Objects.requireNonNull(permission, "permission"), null, null)).allowed();
    }

    /** Whether the user's plan allows the feature now. For a metered feature, whether any is left. */
    public boolean hasFeature(String userId, String feature) {
        return check(new CheckRequest(Objects.requireNonNull(userId, "userId"), null,
                Objects.requireNonNull(feature, "feature"), null)).allowed();
    }

    /**
     * Counts the use, or refuses it: at the plan's cap this throws with code {@code quota_exceeded} and
     * counts nothing.
     */
    public UsageResult recordUsage(Usage usage) {
        return api.call("POST", "usage", Objects.requireNonNull(usage, "usage"), UsageResult.class);
    }
}
