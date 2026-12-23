package net.hugmesh.tubebff.media;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.time.Instant;

/** Wire shapes for the moderator hold surface ({@link TubeMediaModController}). */
public final class TubeMediaHoldDto {

    private TubeMediaHoldDto() {
    }

    /**
     * Hold or lift one video.
     *
     * @param path   the exact media path, {@code /<domain>/<owner>/...}
     * @param reason why (kept on the hold row as its audit)
     */
    public record HoldRequest(
            @NotBlank(message = "path is required")
            @Size(max = 1024, message = "path is too long")
            String path,
            @Size(max = 1024, message = "reason is too long")
            String reason) {}

    /** One hold row as the moderator sees it. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Hold(String domain, String ownerSubject, String path, String state,
                       String heldBySubject, String reason, Instant createdAt,
                       Instant liftedAt, String liftedBySubject, String liftReason) {

        /**
         * Project a hold row to its wire shape.
         *
         * @param h the row
         * @return the wire record
         */
        public static Hold of(TubeMediaHold h) {
            return new Hold(h.domain(), h.ownerSubject(), h.mediaPath(), h.state(),
                    h.heldBySubject(), h.reason(), h.createdAt(), h.liftedAt(),
                    h.liftedBySubject(), h.liftReason());
        }
    }
}
