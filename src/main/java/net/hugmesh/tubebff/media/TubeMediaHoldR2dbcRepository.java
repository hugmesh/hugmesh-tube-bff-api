package net.hugmesh.tubebff.media;

import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.r2dbc.repository.R2dbcRepository;
import org.springframework.data.repository.query.Param;
import reactor.core.publisher.Mono;

/**
 * Data access for {@code tube_media_hold} (changelog 010). Every read and write names the
 * brand, and the lookup the media gate makes on each request reads the partial unique index
 * {@code uq_tube_media_hold_active (domain, media_path) WHERE state = 'active'}.
 */
public interface TubeMediaHoldR2dbcRepository extends R2dbcRepository<TubeMediaHold, String> {

    String FIND_ACTIVE =
            "SELECT * FROM tube_media_hold "
            + "WHERE domain = :dom AND media_path = :path AND state = 'active'";

    /**
     * The active hold on one video, if any.
     *
     * @param dom  the brand (the path's first segment)
     * @param path the exact media path
     * @return a {@code Mono} emitting the active hold, or empty when none is in force
     */
    @Query(FIND_ACTIVE)
    Mono<TubeMediaHold> findActive(@Param("dom") String dom, @Param("path") String path);

    /** Insert a new active hold unless one is already in force (the partial unique index). */
    String INSERT_IF_ABSENT = """
            INSERT INTO tube_media_hold \
            (domain, owner_subject, media_path, state, held_by_subject, reason) \
            VALUES (:dom, :owner, :path, 'active', :by, :reason) \
            ON CONFLICT (domain, media_path) WHERE state = 'active' DO NOTHING""";

    /**
     * Place a hold. Idempotent: when an active hold already exists the insert does nothing.
     *
     * @return a {@code Mono} emitting the rows inserted (1 for a new hold, 0 when one was
     *         already in force)
     */
    @Modifying
    @Query(INSERT_IF_ABSENT)
    Mono<Long> insertIfAbsent(@Param("dom") String dom, @Param("owner") String owner,
                              @Param("path") String path, @Param("by") String heldBy,
                              @Param("reason") String reason);

    /** CAS active -> lifted, stamping who lifted it, when and why. */
    String LIFT_ACTIVE = """
            UPDATE tube_media_hold \
            SET state = 'lifted', lifted_at = now(), lifted_by_subject = :by, lift_reason = :reason \
            WHERE domain = :dom AND media_path = :path AND state = 'active'""";

    /**
     * Lift the active hold on one video.
     *
     * @return a {@code Mono} emitting the rows updated (1 when a hold was lifted, 0 when none
     *         was in force)
     */
    @Modifying
    @Query(LIFT_ACTIVE)
    Mono<Long> liftActive(@Param("dom") String dom, @Param("path") String path,
                          @Param("by") String liftedBy, @Param("reason") String reason);
}
