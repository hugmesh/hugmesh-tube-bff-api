package net.hugmesh.tubebff.google;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.function.Function;

/**
 * Imports a member's liked videos and their own uploads from their connected YouTube
 * account into {@code tube_imported_video} (hugmesh-generator#1669 item 2).
 *
 * <p><b>When it runs.</b> Only when the member connects Google ({@link
 * GoogleConnectController#callback}) and when they press Re-sync ({@link
 * TubeImportsController#resync}). There is no background job, so nothing reads YouTube
 * while the member is away.
 *
 * <p><b>What a refresh does.</b> Mint an access token from the stored refresh token (the
 * same {@link SubscriptionsSyncService#accessToken} path, so a dead token marks {@code
 * reauth_required} and stops), walk the liked list and the uploads playlist (each bounded
 * by {@link #MAX_PAGES}), upsert every video stamped with this refresh's {@code seen_at},
 * then delete that source's rows with an older stamp. A failure part-way leaves the
 * earlier rows as they were: nothing is swept unless the whole walk of that source worked.
 *
 * <p><b>Unlink.</b> {@link #removeAll} deletes every import of the member; {@link
 * GoogleConnectController#disconnect} calls it after the link is revoked.
 *
 * <p>Owner + domain come from {@link PersonalOwner} (fail-closed, single-domain).
 */
@Service
public class VideoImportService {

    private static final Logger log = LoggerFactory.getLogger(VideoImportService.class);

    /** Pages walked per source and refresh: 20 pages of up to 50 is about a thousand videos. */
    static final int MAX_PAGES = 20;

    private final GoogleApiClient google;
    private final SubscriptionsSyncService tokens;
    private final TubeImportedVideoR2dbcRepository imports;
    private final PersonalOwner owner;

    public VideoImportService(GoogleApiClient google, SubscriptionsSyncService tokens,
                              TubeImportedVideoR2dbcRepository imports, PersonalOwner owner) {
        this.google = google;
        this.tokens = tokens;
        this.imports = imports;
        this.owner = owner;
    }

    /** What one refresh found: how many liked videos and own uploads the member now has. */
    public record Result(int liked, int uploads) {}

    /**
     * The member's imported videos from the local store, no call to Google.
     *
     * @param auth the authenticated principal
     * @return liked videos first, then uploads, each newest first
     */
    public Flux<TubeImportedVideo> list(Authentication auth) {
        return Mono.fromCallable(() -> owner.resolve(auth))
                .flatMapMany(o -> imports.listForOwner(o.domain(), o.subject()));
    }

    /**
     * Read the member's liked videos and own uploads from YouTube and bring the store in
     * line with them.
     *
     * @param auth the authenticated principal
     * @return the counts after the refresh; errors 409 with no Google connection, 403 when
     *         the connection needs re-consent, 502 when YouTube refuses
     */
    public Mono<Result> resync(Authentication auth) {
        return Mono.fromCallable(() -> owner.resolve(auth)).flatMap(this::resyncOwner);
    }

    Mono<Result> resyncOwner(PersonalOwner.Owner o) {
        // Postgres keeps microseconds: stamp and compare at that precision.
        Instant seen = Instant.now().truncatedTo(ChronoUnit.MICROS);
        return tokens.accessToken(o).flatMap(token -> refresh(o, TubeImportedVideo.SOURCE_LIKED, seen,
                        page -> google.listLiked(token, page))
                .flatMap(liked -> uploads(o, token, seen).map(up -> new Result(liked, up))))
                .doOnNext(r -> log.info("[tube-google] imported {} liked and {} uploads for {} in {}",
                        r.liked(), r.uploads(), o.subject(), o.domain()));
    }

    /** The uploads playlist, when the account has a channel; no channel means no uploads. */
    private Mono<Integer> uploads(PersonalOwner.Owner o, String token, Instant seen) {
        return google.myUploadsPlaylist(token)
                .flatMap(list -> refresh(o, TubeImportedVideo.SOURCE_UPLOAD, seen,
                        page -> google.listPlaylist(token, list, page)))
                .switchIfEmpty(Mono.defer(() -> imports.sweep(o.domain(), o.subject(),
                        TubeImportedVideo.SOURCE_UPLOAD, seen).thenReturn(0)));
    }

    /** Walk every page of one source, upsert each video, then sweep what was not seen. */
    private Mono<Integer> refresh(PersonalOwner.Owner o, String source, Instant seen,
                                  Function<String, Mono<GoogleApiClient.VideosPage>> pages) {
        return walk(pages, null, 0)
                .index()
                .concatMap(v -> imports.upsert(o.domain(), o.subject(), source, v.getT2().videoId(),
                        v.getT2().title(), v.getT2().channelId(), v.getT2().channelTitle(),
                        v.getT2().thumbnailUrl(), v.getT1().intValue(), seen))
                .count()
                .flatMap(n -> imports.sweep(o.domain(), o.subject(), source, seen).thenReturn(n.intValue()));
    }

    private Flux<GoogleApiClient.Video> walk(Function<String, Mono<GoogleApiClient.VideosPage>> pages,
                                             String pageToken, int pageNo) {
        if (pageNo >= MAX_PAGES) {
            return Flux.empty();
        }
        return pages.apply(pageToken).flatMapMany(page -> {
            List<GoogleApiClient.Video> items = page.items().stream()
                    .filter(v -> v.videoId() != null && !v.videoId().isBlank()).toList();
            String next = page.nextPageToken();
            Flux<GoogleApiClient.Video> rest = next == null || next.isBlank()
                    ? Flux.empty() : Flux.defer(() -> walk(pages, next, pageNo + 1));
            return Flux.fromIterable(items).concatWith(rest);
        });
    }

    /**
     * Delete every import of the member (they disconnected Google).
     *
     * @param auth the authenticated principal
     * @return the number of rows removed
     */
    public Mono<Long> removeAll(Authentication auth) {
        return Mono.fromCallable(() -> owner.resolve(auth))
                .flatMap(o -> imports.deleteForOwner(o.domain(), o.subject()))
                .doOnNext(n -> log.info("[tube-google] removed {} imported videos on disconnect", n));
    }
}
