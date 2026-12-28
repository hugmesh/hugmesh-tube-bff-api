package net.hugmesh.tubebff.google;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

import java.time.Instant;

/**
 * One video a member imported from their connected YouTube account (changelog 012,
 * hugmesh-generator#1669 item 2): a video they liked ({@link #SOURCE_LIKED}) or one they
 * uploaded themselves ({@link #SOURCE_UPLOAD}). A reference only; no video file is copied.
 */
@Table("tube_imported_video")
public record TubeImportedVideo(
        @Id @Column("id") String id,
        @Column("domain") String domain,
        @Column("user_subject") String userSubject,
        @Column("source") String source,
        @Column("video_id") String videoId,
        @Column("title") String title,
        @Column("channel_id") String channelId,
        @Column("channel_title") String channelTitle,
        @Column("thumbnail_url") String thumbnailUrl,
        @Column("list_order") int listOrder,
        @Column("imported_at") Instant importedAt,
        @Column("seen_at") Instant seenAt) {

    /** A video the member liked on YouTube. */
    public static final String SOURCE_LIKED = "liked";
    /** A video the member uploaded to their own YouTube channel. */
    public static final String SOURCE_UPLOAD = "upload";
}
