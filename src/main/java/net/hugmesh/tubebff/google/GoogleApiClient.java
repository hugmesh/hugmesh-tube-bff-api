package net.hugmesh.tubebff.google;

import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The seam over Google's OAuth token endpoint + the YouTube Data API. An INTERFACE so
 * the services depend on a mockable boundary — the tests inject a fake to drive the
 * happy/refresh-failure paths WITHOUT a live Google (and without baking real creds into
 * CI). {@link DefaultGoogleApiClient} is the production WebClient impl.
 *
 * <h2>Caller-role matrix</h2>
 *
 * <pre>
 *   Method                  | Caller                 | Side-effect
 *   ------------------------+------------------------+-------------------------------------
 *   exchangeCode            | GoogleConnectService   | obtain refresh + access tokens
 *   refreshAccessToken      | SubscriptionsSyncService | mint short-lived access token
 *   listSubscriptions       | SubscriptionsSyncService | page YouTube subscriptions
 *   listLiked               | VideoImportService     | page the member's liked videos
 *   myUploadsPlaylist       | VideoImportService     | find the member's uploads playlist
 *   listPlaylist            | VideoImportService     | page the member's own uploads
 *   revoke                  | GoogleConnectService   | best-effort revoke at Google
 * </pre>
 *
 * @see DefaultGoogleApiClient
 * @see GoogleConnectService
 * @see SubscriptionsSyncService
 */
public interface GoogleApiClient {

    /**
     * Exchange an authorization {@code code} (received from Google's consent redirect)
     * for tokens. Given {@code access_type=offline&prompt=consent} the response includes a
     * long-lived REFRESH TOKEN. Only {@code youtube.readonly} is requested, so no Google
     * account id or email comes back (hugmesh-tube-bff-api#12).
     *
     * @param code        the authorization code from Google's consent redirect
     * @param redirectUri the same return address the consent URL named
     * @return a {@code Mono} emitting the {@link TokenResponse}; errors on a non-2xx
     *         token response
     */
    Mono<TokenResponse> exchangeCode(String code, String redirectUri);

    /**
     * Mint a short-lived access token from the stored refresh token. Used once per sync
     * cycle. Errors (emits a failed {@code Mono}) when the refresh token was
     * revoked or has expired at Google — the signal {@link SubscriptionsSyncService} uses
     * to mark {@code reauth_required} and stop without retrying.
     *
     * @param refreshToken the plaintext refresh token (decrypted in memory by the caller)
     * @return a {@code Mono} emitting the access token string; errors on non-2xx response
     */
    Mono<String> refreshAccessToken(String refreshToken);

    /**
     * Fetch one page of {@code subscriptions.list?mine=true} with a live access token.
     * {@code pageToken} is {@code null} for the first page; the returned
     * {@link SubscriptionsPage} carries the next-page token (or {@code null} at the last
     * page).
     *
     * @param accessToken the short-lived access token obtained from
     *                    {@link #refreshAccessToken}
     * @param pageToken   the page token from the previous page, or {@code null} for the
     *                    first page
     * @return a {@code Mono} emitting the page of subscriptions
     */
    Mono<SubscriptionsPage> listSubscriptions(String accessToken, String pageToken);

    /**
     * Best-effort revoke of a token at {@code https://oauth2.googleapis.com/revoke}. A
     * non-2xx response is swallowed (the token may already be invalid) so a disconnect
     * always proceeds to the soft-revoke step.
     *
     * @param token the refresh token (or access token) to revoke
     * @return a {@code Mono} that completes empty on success or after absorbing a revoke
     *         failure
     */
    Mono<Void> revoke(String token);

    /**
     * The relevant fields of Google's token-exchange response. The {@code refreshToken} is
     * the crown jewel — present only with {@code access_type=offline&prompt=consent}.
     */
    record TokenResponse(String refreshToken, String accessToken, String scopes) {}

    /** One subscribed channel from a {@code subscriptions.list} response, snippet-projected. */
    record Subscription(String channelId, String channelTitle, String thumbnailUrl) {}

    /**
     * A page of subscriptions and the token for the next page ({@code null} = last page).
     * Walk pages by passing {@code nextPageToken} back to {@link #listSubscriptions} until
     * it is {@code null}.
     */
    record SubscriptionsPage(List<Subscription> items, String nextPageToken) {

        /** Defensive, unmodifiable copy on the way in; null stays null (never turned into an NPE). */
        public SubscriptionsPage {
            items = items == null ? null : Collections.unmodifiableList(new ArrayList<>(items));
        }

        /** Unmodifiable view; the record never hands out its backing list. */
        @Override
        public List<Subscription> items() {
            return items == null ? null : Collections.unmodifiableList(items);
        }
    }

    /**
     * The newest upload of a channel, or empty when it has none (or hides them).
     *
     * @param accessToken a fresh access token
     * @param channelId   the YouTube channel id
     */
    Mono<Video> latestUpload(String accessToken, String channelId);

    /**
     * One page of the videos the user liked, newest like first.
     *
     * @param accessToken a fresh access token
     * @param pageToken   the page to read, or {@code null} for the first
     */
    Mono<VideosPage> listLiked(String accessToken, String pageToken);

    /**
     * The id of the member's own uploads playlist ({@code channels.list?mine=true}), or
     * empty when the account has no YouTube channel.
     *
     * @param accessToken a fresh access token
     */
    Mono<String> myUploadsPlaylist(String accessToken);

    /**
     * One page of a playlist's videos, in the playlist's order.
     *
     * @param accessToken a fresh access token
     * @param playlistId  the playlist to read
     * @param pageToken   the page to read, or {@code null} for the first
     */
    Mono<VideosPage> listPlaylist(String accessToken, String playlistId, String pageToken);

    /** A YouTube video as shown in a list. */
    record Video(String videoId, String title, String channelId, String channelTitle, String thumbnailUrl) {}

    /** A page of {@link Video}s; {@code nextPageToken} is null on the last one. */
    record VideosPage(List<Video> items, String nextPageToken) {
        public VideosPage {
            items = items == null ? List.of() : List.copyOf(items);
        }
    }
}
