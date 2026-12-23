package net.hugmesh.tubebff.media;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

import java.time.Instant;

/**
 * A moderator's hold on one video (changelog 010, hugmesh-tube-bff-api#9). While a hold is
 * {@code active}, {@link TubeMediaController} refuses to sign the path and refuses to verify
 * any URL already signed for it, so the video stops playing for everyone, its owner
 * included. Lifting the hold flips it to {@code lifted}; the row stays as the audit trail.
 */
@Table("tube_media_hold")
public record TubeMediaHold(
        @Id @Column("id") String id,
        @Column("domain") String domain,
        @Column("owner_subject") String ownerSubject,
        @Column("media_path") String mediaPath,
        @Column("state") String state,
        @Column("held_by_subject") String heldBySubject,
        @Column("reason") String reason,
        @Column("created_at") Instant createdAt,
        @Column("lifted_at") Instant liftedAt,
        @Column("lifted_by_subject") String liftedBySubject,
        @Column("lift_reason") String liftReason) {

    /** The hold is in force. */
    public static final String STATE_ACTIVE = "active";
    /** A moderator lifted the hold; the row is kept as the audit trail. */
    public static final String STATE_LIFTED = "lifted";
}
