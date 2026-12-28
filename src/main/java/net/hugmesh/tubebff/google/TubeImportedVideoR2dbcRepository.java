package net.hugmesh.tubebff.google;

import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.r2dbc.repository.R2dbcRepository;
import org.springframework.data.repository.query.Param;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Instant;

/**
 * Data access for {@code tube_imported_video} (changelog 012). Every statement names the
 * brand and the owner, so a member only ever reads or changes their own imports.
 */
public interface TubeImportedVideoR2dbcRepository extends R2dbcRepository<TubeImportedVideo, String> {

    /** Insert one imported video, or refresh the row already there for it. */
    String UPSERT = """
            INSERT INTO tube_imported_video \
            (domain, user_subject, source, video_id, title, channel_id, channel_title, \
            thumbnail_url, list_order, seen_at) \
            VALUES (:dom, :user, :src, :video, :title, :chan, :chanTitle, :thumb, :ord, :seen) \
            ON CONFLICT (domain, user_subject, source, video_id) DO UPDATE SET \
            title = EXCLUDED.title, channel_id = EXCLUDED.channel_id, \
            channel_title = EXCLUDED.channel_title, thumbnail_url = EXCLUDED.thumbnail_url, \
            list_order = EXCLUDED.list_order, seen_at = EXCLUDED.seen_at""";

    @Modifying
    @Query(UPSERT)
    Mono<Long> upsert(@Param("dom") String dom, @Param("user") String user,
                      @Param("src") String source, @Param("video") String videoId,
                      @Param("title") String title, @Param("chan") String channelId,
                      @Param("chanTitle") String channelTitle, @Param("thumb") String thumbnailUrl,
                      @Param("ord") int order, @Param("seen") Instant seen);

    /** Drop the owner's rows of one source that the refresh stamped at {@code :seen} did not see. */
    String SWEEP = """
            DELETE FROM tube_imported_video \
            WHERE domain = :dom AND user_subject = :user AND source = :src AND seen_at < :seen""";

    @Modifying
    @Query(SWEEP)
    Mono<Long> sweep(@Param("dom") String dom, @Param("user") String user,
                     @Param("src") String source, @Param("seen") Instant seen);

    /** Every import of the owner: what disconnecting Google removes. */
    String DELETE_FOR_OWNER =
            "DELETE FROM tube_imported_video WHERE domain = :dom AND user_subject = :user";

    @Modifying
    @Query(DELETE_FOR_OWNER)
    Mono<Long> deleteForOwner(@Param("dom") String dom, @Param("user") String user);

    /** The owner's imports, liked first, each kind in YouTube's own order (newest first). */
    String LIST_FOR_OWNER = """
            SELECT * FROM tube_imported_video \
            WHERE domain = :dom AND user_subject = :user \
            ORDER BY source, list_order, video_id""";

    @Query(LIST_FOR_OWNER)
    Flux<TubeImportedVideo> listForOwner(@Param("dom") String dom, @Param("user") String user);
}
