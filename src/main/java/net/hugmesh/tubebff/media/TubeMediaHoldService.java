package net.hugmesh.tubebff.media;

import net.hugmesh.commons.security.Roles;
import net.hugmesh.commons.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

/**
 * A moderator's hold on one video (hugmesh-tube-bff-api#9). Tube videos are owner-private,
 * so "hide" means the video stops playing for everyone, its owner included: while a hold is
 * active, {@link TubeMediaController} signs no URL for the path and verifies none that was
 * already signed. The owner's other videos and tube access are untouched.
 *
 * <p><b>Which brand.</b> A video's brand and owner are the first two segments of its path
 * ({@code /<domain>/<owner>/...}), the same reading the signing walls use. A moderator acts
 * only on their own brand's videos; a SUPERADMIN acts on any brand.
 *
 * <p><b>Self.</b> A moderator may not hold their own video, matching mod-bff's
 * {@code guardNotSelf} for every punitive action.
 */
@Service
public class TubeMediaHoldService {

    private static final Logger log = LoggerFactory.getLogger(TubeMediaHoldService.class);

    private final TubeMediaHoldR2dbcRepository repo;

    public TubeMediaHoldService(TubeMediaHoldR2dbcRepository repo) {
        this.repo = repo;
    }

    /** The result of a hold: the row in force and whether this call placed it. */
    public record HoldResult(TubeMediaHold hold, boolean created) {}

    /**
     * Hold one video. Idempotent: a second hold on a held video returns the hold already in
     * force with {@code created = false}.
     *
     * @param path   the exact media path, {@code /<domain>/<owner>/...}
     * @param reason why (kept on the row)
     * @param auth   the acting moderator
     * @return the hold in force
     */
    public Mono<HoldResult> hold(String path, String reason, Authentication auth) {
        return Mono.defer(() -> placeHold(target(path, auth), path, reason, actor(auth)));
    }

    private Mono<HoldResult> placeHold(Target t, String path, String reason, String actor) {
        if (t.owner.equals(actor)) {
            return Mono.error(ApiException.forbidden("a moderator may not hold their own video"));
        }
        return repo.insertIfAbsent(t.domain, t.owner, path, actor, reason)
                .flatMap(inserted -> repo.findActive(t.domain, path)
                        .map(h -> new HoldResult(h, inserted > 0)))
                .doOnNext(r -> log.info("[tube-hold] HOLD domain={} path={} by={} new={}",
                        t.domain, path, actor, r.created()));
    }

    /**
     * Lift the hold on one video.
     *
     * @return the lifted row; {@code 404} when no hold was in force
     */
    public Mono<TubeMediaHold> lift(String path, String reason, Authentication auth) {
        return Mono.defer(() -> liftHold(target(path, auth), path, reason, actor(auth)));
    }

    private Mono<TubeMediaHold> liftHold(Target t, String path, String reason, String actor) {
        return repo.findActive(t.domain, path)
                .switchIfEmpty(Mono.error(ApiException.notFound("no hold is in force on that video")))
                .flatMap(active -> repo.liftActive(t.domain, path, actor, reason)
                        .flatMap(n -> n > 0
                                ? repo.findById(active.id())
                                : Mono.error(ApiException.notFound("no hold is in force on that video"))))
                .doOnNext(h -> log.info("[tube-hold] LIFT domain={} path={} by={}", t.domain, path, actor));
    }

    /**
     * Whether a video is held. The media gate calls this on each sign and verify; any error
     * reading the hold is the caller's to treat as a refusal (fail closed).
     *
     * @param domain the brand (the path's first segment)
     * @param path   the exact media path
     * @return {@code true} while an active hold is in force
     */
    public Mono<Boolean> isHeld(String domain, String path) {
        return repo.findActive(domain, path).hasElement();
    }

    // ── helpers ────────────────────────────────────────────────────────────────

    private record Target(String domain, String owner) {}

    /** Validate the path and check the moderator may act on its brand. */
    private static Target target(String path, Authentication auth) {
        if (path == null || !TubeMediaController.PATH_PATTERN.matcher(path).matches()) {
            throw ApiException.badRequest(
                    "path is invalid — must match /<domain>/<owner>/... with no .. or //");
        }
        String[] parts = path.split("/", 4);   // ["", domain, owner, rest]
        String domain = parts[1];
        String owner = parts[2];
        if (!Roles.isSuperadmin(auth.getAuthorities())) {
            String modDomain = Roles.domainOf(auth.getAuthorities());
            if (modDomain == null || !modDomain.equals(domain)) {
                throw ApiException.forbidden("that video is not in the moderator's brand");
            }
        }
        return new Target(domain, owner);
    }

    private static String actor(Authentication auth) {
        if (auth.getPrincipal() instanceof Jwt jwt && jwt.getSubject() != null) {
            return jwt.getSubject();
        }
        return auth.getName();
    }
}
