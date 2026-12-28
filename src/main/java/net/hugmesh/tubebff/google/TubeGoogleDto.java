package net.hugmesh.tubebff.google;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The JSON shapes crossing the {@code /bff/tube/google-connect} and
 * {@code /bff/tube/subscriptions} HTTP boundaries.
 *
 * <p>The refresh token NEVER crosses this boundary. No DTO here carries the refresh token,
 * its ciphertext, the DEK, or any decrypted secret — the connect status exposes only
 * display-safe metadata ({@code connectedAt}, {@code scopes}, {@code reauthRequired});
 * the crown jewel stays server-side as AES-256-GCM ciphertext in {@code tube_google_link}.
 *
 * <h2>Nested types</h2>
 *
 * <pre>
 *   AuthorizeUrl     — { "authorizeUrl": "..." }  (the Google consent URL)
 *   ConnectStatus    — display-safe connection status (connected/scopes/reauth)
 *   Subscription     — one subscribed channel (channelId/title/thumbnail/syncedAt)
 *   SubscriptionList — { "subscriptions": [...] }
 *   SyncResult       — { "synced": N }  (channels UPSERTed)
 *   LikedVideos      — { "videos": [...], "nextPageToken": "..." }  (read live, never stored)
 *   ImportedVideo    — one liked video or own upload imported from YouTube
 *   ImportedVideoList — { "liked": [...], "uploads": [...] }
 *   ImportResult     — { "liked": N, "uploads": M }  (after a Re-sync)
 * </pre>
 *
 * @see GoogleConnectController
 * @see TubeSubscriptionsController
 */
public final class TubeGoogleDto {

    private TubeGoogleDto() {}

    /**
     * The Google consent URL the UI redirects the user to. Contains no secrets — the
     * signed {@code state} query parameter binds the principal.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AuthorizeUrl(String authorizeUrl) {}

    /**
     * Display-safe status of a user's Google connection. Deliberately omits the refresh
     * token, its ciphertext, the DEK, and any other secret.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ConnectStatus(boolean connected, String scopes, Instant connectedAt,
                                boolean reauthRequired) {

        /**
         * Project a {@link TubeGoogleLink} to its display-safe wire shape.
         *
         * @param link the entity to project
         * @return a new {@code ConnectStatus}; {@code connected} reflects whether the link
         *         has not been soft-revoked
         */
        public static ConnectStatus of(TubeGoogleLink link) {
            return new ConnectStatus(link.isLive(), link.scopes(), link.connectedAt(),
                    link.reauthRequired());
        }
    }

    /**
     * One subscribed channel as returned to the owner — the Google-sync view (title,
     * thumbnail, last synced timestamp).
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Subscription(String channelId, String channelTitle, String thumbnailUrl,
                               Instant syncedAt, String latestVideoId, String latestVideoTitle) {

        /**
         * Project a {@link TubeSubscription} to its wire shape.
         *
         * @param s the entity to project
         * @return a new {@code Subscription}
         */
        public static Subscription of(TubeSubscription s) {
            return new Subscription(s.channelId(), s.channelTitle(), s.thumbnailUrl(), s.syncedAt(),
                    s.latestVideoId(), s.latestVideoTitle());
        }
    }

    /** List-response wrapper for {@code GET /bff/tube/subscriptions}. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record SubscriptionList(List<Subscription> subscriptions) {

        /** Defensive, unmodifiable copy on the way in; null stays null (never turned into an NPE). */
        public SubscriptionList {
            subscriptions = subscriptions == null ? null
                    : Collections.unmodifiableList(new ArrayList<>(subscriptions));
        }

        /** Unmodifiable view; the record never hands out its backing list. */
        @Override
        public List<Subscription> subscriptions() {
            return subscriptions == null ? null : Collections.unmodifiableList(subscriptions);
        }
    }

    /** Sync result — the number of channels UPSERTed in this sync cycle. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record SyncResult(int synced) {}

    /** One of the videos the user liked on YouTube. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record LikedVideo(String videoId, String title, String channelId, String channelTitle,
                             String thumbnailUrl) {}

    /** A page of liked videos; {@code nextPageToken} is null on the last one. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record LikedVideos(List<LikedVideo> videos, String nextPageToken) {
        public LikedVideos {
            videos = videos == null ? List.of() : List.copyOf(videos);
        }

        static LikedVideos of(GoogleApiClient.VideosPage page) {
            return new LikedVideos(page.items().stream().map(v -> new LikedVideo(v.videoId(), v.title(),
                    v.channelId(), v.channelTitle(), v.thumbnailUrl())).toList(), page.nextPageToken());
        }
    }

    /** One video imported from the member's YouTube: a reference, never a copied file. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ImportedVideo(String videoId, String title, String channelId, String channelTitle,
                                String thumbnailUrl, Instant importedAt) {

        static ImportedVideo of(TubeImportedVideo v) {
            return new ImportedVideo(v.videoId(), v.title(), v.channelId(), v.channelTitle(),
                    v.thumbnailUrl(), v.importedAt());
        }
    }

    /** {@code GET /bff/tube/imports}: the liked videos and the own uploads, each newest first. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ImportedVideoList(List<ImportedVideo> liked, List<ImportedVideo> uploads) {
        public ImportedVideoList {
            liked = liked == null ? List.of() : List.copyOf(liked);
            uploads = uploads == null ? List.of() : List.copyOf(uploads);
        }

        static ImportedVideoList of(List<TubeImportedVideo> rows) {
            return new ImportedVideoList(
                    rows.stream().filter(r -> TubeImportedVideo.SOURCE_LIKED.equals(r.source()))
                            .map(ImportedVideo::of).toList(),
                    rows.stream().filter(r -> TubeImportedVideo.SOURCE_UPLOAD.equals(r.source()))
                            .map(ImportedVideo::of).toList());
        }
    }

    /** {@code POST /bff/tube/imports/sync}: how many of each the member has after it. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ImportResult(int liked, int uploads) {}
}
