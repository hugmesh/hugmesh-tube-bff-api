package net.hugmesh.tubebff.google;

import reactor.core.publisher.Mono;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A scriptable in-memory {@link GoogleApiClient} for the service/sync tests — no network,
 * no real creds. Records call counts so a test can assert the code-exchange did NOT fire
 * (e.g. on a bad state), and lets a test force the refresh to FAIL (the reauth_required
 * path). Subscription pages are enqueued and returned in order.
 */
class FakeGoogleApiClient implements GoogleApiClient {

    final AtomicInteger exchangeCalls = new AtomicInteger();
    final AtomicInteger refreshCalls = new AtomicInteger();
    final AtomicInteger revokeCalls = new AtomicInteger();
    final AtomicInteger listCalls = new AtomicInteger();

    /** When set, refreshAccessToken errors (simulating a revoked/expired refresh token). */
    boolean failRefresh = false;
    /** The refresh token the exchange returns (null simulates "no refresh token"). */
    String exchangeRefreshToken = "refresh-token-xyz";

    /** What Google says it granted, and the return address the exchange named. */
    String exchangeScopes = "https://www.googleapis.com/auth/youtube.readonly";
    String exchangeRedirect;
    /** channel id -> its newest video; a channel mapped to null answers with an error. */
    final Map<String, Video> newest = new HashMap<>();
    VideosPage liked = new VideosPage(List.of(), null);
    /** Liked pages handed out in order, by page token (null = first); empty = {@link #liked}. */
    final Map<String, VideosPage> likedPages = new HashMap<>();
    /** The member's uploads playlist id; null = the account has no channel. */
    String uploadsPlaylist = null;
    /** Uploads pages by page token (null = first). */
    final Map<String, VideosPage> uploadPages = new HashMap<>();
    /** When set, the uploads page read fails (YouTube refuses part-way). */
    boolean failUploads = false;
    final AtomicInteger likedCalls = new AtomicInteger();

    private final Deque<SubscriptionsPage> pages = new ArrayDeque<>();

    void enqueuePage(SubscriptionsPage page) {
        pages.add(page);
    }

    @Override
    public Mono<TokenResponse> exchangeCode(String code, String redirectUri) {
        exchangeCalls.incrementAndGet();
        exchangeRedirect = redirectUri;
        return Mono.just(new TokenResponse(exchangeRefreshToken, "access-1", exchangeScopes));
    }

    @Override
    public Mono<String> refreshAccessToken(String refreshToken) {
        refreshCalls.incrementAndGet();
        if (failRefresh) {
            return Mono.error(new RuntimeException("invalid_grant"));
        }
        return Mono.just("access-token-fresh");
    }

    @Override
    public Mono<SubscriptionsPage> listSubscriptions(String accessToken, String pageToken) {
        listCalls.incrementAndGet();
        SubscriptionsPage page = pages.poll();
        return Mono.just(page != null ? page : new SubscriptionsPage(List.of(), null));
    }

    @Override
    public Mono<Void> revoke(String token) {
        revokeCalls.incrementAndGet();
        return Mono.empty();
    }

    @Override
    public Mono<Video> latestUpload(String accessToken, String channelId) {
        if (newest.containsKey(channelId) && newest.get(channelId) == null) {
            return Mono.error(new RuntimeException("playlistNotFound"));
        }
        return Mono.justOrEmpty(newest.get(channelId));
    }

    @Override
    public Mono<VideosPage> listLiked(String accessToken, String pageToken) {
        likedCalls.incrementAndGet();
        if (likedPages.isEmpty()) {
            return Mono.just(liked);
        }
        return Mono.justOrEmpty(likedPages.get(pageToken))
                .defaultIfEmpty(new VideosPage(List.of(), null));
    }

    @Override
    public Mono<String> myUploadsPlaylist(String accessToken) {
        return Mono.justOrEmpty(uploadsPlaylist);
    }

    @Override
    public Mono<VideosPage> listPlaylist(String accessToken, String playlistId, String pageToken) {
        if (failUploads) {
            return Mono.error(new RuntimeException("quotaExceeded"));
        }
        return Mono.justOrEmpty(uploadPages.get(pageToken))
                .defaultIfEmpty(new VideosPage(List.of(), null));
    }
}
