package net.hugmesh.tubebff.download;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import jakarta.validation.constraints.Min;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The JSON shapes crossing the {@code /bff/tube/downloads}, {@code /bff/tube/internal/**},
 * and {@code /bff/tube/admin/storage-budget} HTTP boundaries.
 *
 * <p>All records carry {@code @JsonIgnoreProperties(ignoreUnknown = true)} for
 * forward-compatibility. The owner ({@code user_subject}) and brand ({@code domain}) are
 * NEVER read from a user request body — they are server-derived from the validated JWT (see
 * {@link DownloadJobService}). The admin budget request carries the TARGET user subject
 * (an admin acts ON another user, within their own brand which is server-derived).
 *
 * <h2>Nested types</h2>
 *
 * <pre>
 *   Job           — one tube_download_job row returned to its owner / a worker
 *   JobList       — list wrapper: { "jobs": [...] }
 *   ClaimRequest  — worker claim request (workerId, limit)
 *   ReportRequest — worker report request (jobId, workerId, result, bytes, contentPath, error)
 *   BudgetRequest — admin budget-set request (userSubject, budgetBytes)
 *   Usage         — tube_storage_usage row returned to an admin
 * </pre>
 *
 * @see TubeDownloadController
 * @see TubeDownloadWorkerController
 * @see TubeStorageBudgetController
 */
public final class TubeDownloadDto {

    private TubeDownloadDto() {}

    /**
     * A {@code tube_download_job} row as returned to its owner or a worker. All fields are
     * direct projections from {@link DownloadJob}; no secrets cross this boundary.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Job(String id, String domain, String userSubject, String channelId, String videoId,
                      String title, String state, String claimedBy, Instant claimedAt, int attempts,
                      String lastError, Long bytes, String contentPath, Instant createdAt, Instant updatedAt) {

        /**
         * Project a {@link DownloadJob} entity to its wire-shape DTO.
         *
         * @param j the entity to project
         * @return a new {@code Job} record with all fields copied
         */
        public static Job of(DownloadJob j) {
            return new Job(j.id(), j.domain(), j.userSubject(), j.channelId(), j.videoId(), j.title(),
                    j.state(), j.claimedBy(), j.claimedAt(), j.attempts(), j.lastError(), j.bytes(),
                    j.contentPath(), j.createdAt(), j.updatedAt());
        }
    }

    /**
     * List-response wrapper for {@code GET /downloads} and {@code POST /downloads}.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record JobList(List<Job> jobs) {

        /** Defensive, unmodifiable copy on the way in; null stays null (never turned into an NPE). */
        public JobList {
            jobs = jobs == null ? null : Collections.unmodifiableList(new ArrayList<>(jobs));
        }

        /** Unmodifiable view; the record never hands out its backing list. */
        @Override
        public List<Job> jobs() {
            return jobs == null ? null : Collections.unmodifiableList(jobs);
        }
    }

    /** A video the user picked to download. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record PickedVideo(
            @NotBlank(message = "videoId is required")
            @Pattern(regexp = "[A-Za-z0-9_-]{11}", message = "videoId is not a YouTube video id")
            String videoId,
            @Size(max = 255, message = "channelId is too long")
            String channelId,
            @Size(max = 1024, message = "title is too long")
            String title) {}

    /** The body of {@code POST /bff/tube/downloads/videos}. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record PickedVideos(
            @NotEmpty(message = "videos is required")
            @Size(max = 50, message = "at most 50 videos at once")
            List<@Valid @NotNull PickedVideo> videos) {
        public PickedVideos {
            videos = videos == null ? null : Collections.unmodifiableList(new ArrayList<>(videos));
        }

        @Override
        public List<PickedVideo> videos() {
            return videos == null ? null : Collections.unmodifiableList(videos);
        }
    }

    // ── internal worker bodies ─────────────────────────────────────────────────

    /** {@code POST .../internal/download-jobs/claim} — a worker claims up to {@code limit}
     *  queued jobs under its {@code workerId}. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ClaimRequest(
            @NotBlank(message = "workerId is required")
            @Size(max = 255, message = "workerId is too long")
            String workerId,
            @Min(value = 1, message = "limit must be at least 1")
            int limit) {}

    /** {@code POST .../internal/download-jobs/report} — a worker reports a job result. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ReportRequest(
            @NotBlank(message = "jobId is required")
            String jobId,
            @NotBlank(message = "workerId is required")
            @Size(max = 255, message = "workerId is too long")
            String workerId,
            @NotBlank(message = "result is required (done|failed|downloading)")
            String result,
            long bytes,
            @Size(max = 2048, message = "contentPath is too long")
            String contentPath,
            @Size(max = 2048, message = "error is too long")
            String error) {}

    // ── admin budget body ───────────────────────────────────────────────────────

    /** {@code POST .../admin/storage-budget} — an ADMIN sets a target user's budget cap. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record BudgetRequest(
            @NotBlank(message = "userSubject is required")
            @Size(max = 400, message = "userSubject is too long")
            String userSubject,
            @Min(value = 0, message = "budgetBytes must be non-negative")
            long budgetBytes) {}

    /**
     * The {@code tube_storage_usage} row as returned after a budget set or a usage query.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Usage(String domain, String userSubject, long usedBytes, long budgetBytes,
                        Instant updatedAt) {

        /**
         * Project a {@link StorageUsage} entity to its wire-shape DTO.
         *
         * @param u the entity to project
         * @return a new {@code Usage} record with all fields copied
         */
        public static Usage of(StorageUsage u) {
            return new Usage(u.domain(), u.userSubject(), u.usedBytes(), u.budgetBytes(), u.updatedAt());
        }
    }

    /**
     * One brand's storage budgets and usage, for the admin read surface. Lists the users who
     * have an accounting row; a user with no row has never downloaded and is on
     * {@code defaultBudgetBytes}.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record UsageList(String domain, long defaultBudgetBytes, List<Usage> usages) {

        /** Defensive, unmodifiable copy on the way in; null stays null (never turned into an NPE). */
        public UsageList {
            usages = usages == null ? null : Collections.unmodifiableList(new ArrayList<>(usages));
        }

        /** Unmodifiable view; the record never hands out its backing list. */
        @Override
        public List<Usage> usages() {
            return usages == null ? null : Collections.unmodifiableList(usages);
        }
    }
}
