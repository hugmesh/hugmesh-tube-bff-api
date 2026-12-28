package net.hugmesh.tubebff.google;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.web.ApiException;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Production {@link GoogleApiClient} backed by a reactive {@link WebClient}. Calls:
 * <ul>
 *   <li>{@code https://oauth2.googleapis.com/token} — authorization-code exchange and the
 *       refresh-token grant;</li>
 *   <li>{@code https://www.googleapis.com/youtube/v3/subscriptions?mine=true&part=snippet}
 *       — subscribed-channel listing (paged, max 50 results);</li>
 *   <li>{@code https://oauth2.googleapis.com/revoke} — best-effort token revocation.</li>
 * </ul>
 *
 * <p>The dedicated Google OAuth Web client id/secret and redirect URI come from
 * {@link TubeGoogleProperties} (Vault {@code secret/<brand>/tube-google} → ESO). A
 * non-2xx from the token endpoint (e.g. {@code invalid_grant} when the refresh token was
 * revoked externally) surfaces as a failed {@code Mono} so {@link SubscriptionsSyncService}
 * marks {@code reauth_required} and stops without retrying.
 *
 * @see GoogleApiClient
 * @see TubeGoogleProperties
 */
@Component
public class DefaultGoogleApiClient implements GoogleApiClient {

    private static final String TOKEN_URI = "https://oauth2.googleapis.com/token";
    private static final String REVOKE_URI = "https://oauth2.googleapis.com/revoke";
    private static final String YOUTUBE = "https://www.googleapis.com/youtube/v3/";
    private static final String SUBSCRIPTIONS_URI = YOUTUBE + "subscriptions";

    private final WebClient web;
    private final TubeGoogleProperties props;

    public DefaultGoogleApiClient(WebClient tubeGoogleWebClient, TubeGoogleProperties props) {
        this.web = tubeGoogleWebClient;
        this.props = props;
    }

    /**
     * {@inheritDoc}
     *
     * <p>Posts to {@value #TOKEN_URI} with {@code grant_type=authorization_code}. A
     * non-2xx response (e.g. {@code invalid_grant}) is mapped to a {@code badGateway}
     * {@link net.hugmesh.commons.web.ApiException}.
     */
    @Override
    public Mono<TokenResponse> exchangeCode(String code, String redirectUri) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("code", code);
        form.add("client_id", props.getClientId());
        form.add("client_secret", props.getClientSecret());
        form.add("redirect_uri", redirectUri);
        form.add("grant_type", "authorization_code");
        return web.post().uri(TOKEN_URI)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData(form))
                .retrieve()
                .onStatus(HttpStatusCode::isError, r -> Mono.error(
                        ApiException.badGateway("google token exchange failed")))
                .bodyToMono(Map.class)
                .map(this::toTokenResponse);
    }

    /**
     * {@inheritDoc}
     *
     * <p>Posts to {@value #TOKEN_URI} with {@code grant_type=refresh_token}. A 4xx response
     * (e.g. {@code invalid_grant} — the user revoked access) surfaces as a failed
     * {@code Mono} so the caller can flag {@code reauth_required}.
     */
    @Override
    public Mono<String> refreshAccessToken(String refreshToken) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("refresh_token", refreshToken);
        form.add("client_id", props.getClientId());
        form.add("client_secret", props.getClientSecret());
        form.add("grant_type", "refresh_token");
        return web.post().uri(TOKEN_URI)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData(form))
                .retrieve()
                // A revoked/expired refresh token returns 4xx (invalid_grant) — surface as
                // an error so the sync sets reauth_required + stops (no retry loop).
                .onStatus(HttpStatusCode::isError, r -> Mono.error(
                        ApiException.badGateway("google refresh failed")))
                .bodyToMono(Map.class)
                .map(m -> str(m, "access_token"));
    }

    /**
     * {@inheritDoc}
     *
     * <p>GETs {@value #SUBSCRIPTIONS_URI} with {@code part=snippet&mine=true&maxResults=50}.
     * Appends {@code pageToken} when non-blank. The access token is passed as a
     * {@code Bearer} authorization header.
     */
    @Override
    @SuppressWarnings("unchecked")
    public Mono<SubscriptionsPage> listSubscriptions(String accessToken, String pageToken) {
        // Build the subscriptions URI with pagination, then fetch and map the response page.
        return web.get().uri(b -> buildSubscriptionsUri(pageToken))
                .headers(h -> h.setBearerAuth(accessToken))
                .retrieve()
                .onStatus(HttpStatusCode::isError, r -> refusal(r, "subscriptions"))
                .bodyToMono(Map.class)
                .map(this::toSubscriptionsPage);
    }

    /**
     * Build the YouTube subscriptions list URI, appending the pagination token when present.
     * The URI is pre-built (no UriBuilder template variables) so build(true) is used to
     * preserve any already-encoded characters.
     */
    private static URI buildSubscriptionsUri(String pageToken) {
        var ub = URI.create(SUBSCRIPTIONS_URI);
        var builder = UriComponentsBuilder.fromUri(ub)
                .queryParam("part", "snippet")
                .queryParam("mine", "true")
                .queryParam("maxResults", "50");
        if (pageToken != null && !pageToken.isBlank()) {
            builder.queryParam("pageToken", pageToken);
        }
        return builder.build(true).toUri();
    }

    @Override
    public Mono<Void> revoke(String token) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("token", token);
        return web.post().uri(REVOKE_URI)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(BodyInserters.fromFormData(form))
                .retrieve()
                // Best-effort: swallow a non-2xx (the token may already be invalid) so a
                // disconnect always proceeds to soft-revoke the row.
                .onStatus(HttpStatusCode::isError, r -> Mono.empty())
                .bodyToMono(Void.class);
    }

    // ── response mapping ───────────────────────────────────────────────────

    private TokenResponse toTokenResponse(Map<?, ?> m) {
        // Only youtube.readonly is requested (no openid/email), so Google sends no id_token
        // and there is no account id or email to read (hugmesh-tube-bff-api#12).
        return new TokenResponse(
                str(m, "refresh_token"),
                str(m, "access_token"),
                str(m, "scope"));
    }

    @SuppressWarnings("unchecked")
    private SubscriptionsPage toSubscriptionsPage(Map<?, ?> body) {
        List<Subscription> out = new ArrayList<>();
        Object items = body.get("items");
        if (items instanceof List<?> list) {
            for (Object item : list) {
                if (!(item instanceof Map<?, ?> itemMap)) continue;
                Object snippetObj = itemMap.get("snippet");
                if (!(snippetObj instanceof Map<?, ?> snippet)) continue;
                String channelId = null;
                Object resourceId = snippet.get("resourceId");
                if (resourceId instanceof Map<?, ?> rid) {
                    channelId = str(rid, "channelId");
                }
                String title = str(snippet, "title");
                String thumb = null;
                Object thumbs = snippet.get("thumbnails");
                if (thumbs instanceof Map<?, ?> tm) {
                    Object def = tm.get("default");
                    if (def instanceof Map<?, ?> dm) thumb = str(dm, "url");
                }
                if (channelId != null && !channelId.isBlank()) {
                    out.add(new Subscription(channelId, title, thumb));
                }
            }
        }
        return new SubscriptionsPage(out, str(body, "nextPageToken"));
    }

    /**
     * {@inheritDoc}
     *
     * <p>Every channel {@code UC…} has an uploads playlist {@code UU…}, newest first, and
     * reading its first entry costs one unit of the daily allowance (a search costs 100).
     */
    @Override
    public Mono<Video> latestUpload(String accessToken, String channelId) {
        if (channelId == null || !channelId.startsWith("UC")) {
            return Mono.empty();
        }
        URI uri = UriComponentsBuilder.fromUriString(YOUTUBE + "playlistItems")
                .queryParam("part", "snippet")
                .queryParam("maxResults", "1")
                .queryParam("playlistId", "UU" + channelId.substring(2))
                .encode().build().toUri();
        return youtube(uri, accessToken, "newest video")
                .flatMap(body -> Mono.justOrEmpty(items(body).stream().findFirst()))
                .flatMap(item -> {
                    Map<?, ?> snippet = map(item, "snippet");
                    String id = str(map(snippet, "resourceId"), "videoId");
                    return id == null ? Mono.empty() : Mono.just(video(id, snippet));
                });
    }

    @Override
    public Mono<VideosPage> listLiked(String accessToken, String pageToken) {
        UriComponentsBuilder uri = UriComponentsBuilder.fromUriString(YOUTUBE + "videos")
                .queryParam("part", "snippet")
                .queryParam("myRating", "like")
                .queryParam("maxResults", "24");
        if (pageToken != null && !pageToken.isBlank()) {
            uri.queryParam("pageToken", "{page}");
        }
        return youtube(uri.encode().buildAndExpand(pageToken == null ? "" : pageToken).toUri(),
                accessToken, "liked videos")
                .map(body -> new VideosPage(items(body).stream()
                        .filter(item -> str(item, "id") != null)
                        .map(item -> video(str(item, "id"), map(item, "snippet")))
                        .toList(), str(body, "nextPageToken")));
    }

    /**
     * {@inheritDoc}
     *
     * <p>{@code channels.list?part=contentDetails&mine=true}: the first channel's
     * {@code contentDetails.relatedPlaylists.uploads}. One unit of the daily allowance.
     */
    @Override
    public Mono<String> myUploadsPlaylist(String accessToken) {
        URI uri = UriComponentsBuilder.fromUriString(YOUTUBE + "channels")
                .queryParam("part", "contentDetails")
                .queryParam("mine", "true")
                .encode().build().toUri();
        return youtube(uri, accessToken, "channel")
                .flatMap(body -> Mono.justOrEmpty(items(body).stream()
                        .map(item -> str(map(map(item, "contentDetails"), "relatedPlaylists"), "uploads"))
                        .filter(id -> id != null && !id.isBlank())
                        .findFirst()));
    }

    /**
     * {@inheritDoc}
     *
     * <p>{@code playlistItems.list?part=snippet&maxResults=50}. An entry whose video is
     * gone (no {@code resourceId.videoId}) is left out.
     */
    @Override
    public Mono<VideosPage> listPlaylist(String accessToken, String playlistId, String pageToken) {
        UriComponentsBuilder uri = UriComponentsBuilder.fromUriString(YOUTUBE + "playlistItems")
                .queryParam("part", "snippet")
                .queryParam("maxResults", "50")
                .queryParam("playlistId", "{list}");
        if (pageToken != null && !pageToken.isBlank()) {
            uri.queryParam("pageToken", "{page}");
        }
        return youtube(uri.encode().buildAndExpand(playlistId, pageToken == null ? "" : pageToken).toUri(),
                accessToken, "uploads")
                .map(DefaultGoogleApiClient::toPlaylistPage);
    }

    static VideosPage toPlaylistPage(Map<?, ?> body) {
        List<Video> out = new ArrayList<>();
        for (Map<?, ?> item : items(body)) {
            Map<?, ?> snippet = map(item, "snippet");
            String id = str(map(snippet, "resourceId"), "videoId");
            if (id != null && !id.isBlank()) {
                out.add(video(id, snippet));
            }
        }
        return new VideosPage(out, str(body, "nextPageToken"));
    }

    private Mono<Map<String, Object>> youtube(URI uri, String accessToken, String what) {
        return web.get().uri(uri)
                .headers(h -> h.setBearerAuth(accessToken))
                .retrieve()
                .onStatus(HttpStatusCode::isError, r -> refusal(r, what))
                .bodyToMono(new ParameterizedTypeReference<Map<String, Object>>() {});
    }

    /** Google's refusal in words the member (or whoever runs the mesh) can act on. */
    private static Mono<Throwable> refusal(ClientResponse response, String what) {
        return response.bodyToMono(String.class).defaultIfEmpty("").onErrorReturn("")
                .map(body -> ApiException.badGateway(refusalReason(body, what)));
    }

    static String refusalReason(String body, String what) {
        if (body.contains("accessNotConfigured") || body.contains("SERVICE_DISABLED")) {
            return "The YouTube Data API is switched off in this mesh's Google project. "
                    + "Whoever runs the mesh can switch it on in the Google Cloud console.";
        }
        if (body.contains("quotaExceeded") || body.contains("rateLimitExceeded")) {
            return "This mesh has used up what YouTube allows it for today. Try again tomorrow.";
        }
        if (body.contains("insufficientPermissions") || body.contains("ACCESS_TOKEN_SCOPE_INSUFFICIENT")) {
            return "Google did not include YouTube in the permission. Allow YouTube access again.";
        }
        return "YouTube did not answer the request for your " + what + ".";
    }

    private static Video video(String id, Map<?, ?> snippet) {
        Map<?, ?> thumbs = map(snippet, "thumbnails");
        String thumb = str(map(thumbs, "medium"), "url");
        String owner = str(snippet, "videoOwnerChannelTitle");
        return new Video(id, str(snippet, "title"), str(snippet, "channelId"),
                owner != null ? owner : str(snippet, "channelTitle"),
                thumb != null ? thumb : str(map(thumbs, "default"), "url"));
    }

    private static List<Map<?, ?>> items(Map<?, ?> body) {
        List<Map<?, ?>> out = new ArrayList<>();
        if (body.get("items") instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof Map<?, ?> m) {
                    out.add(m);
                }
            }
        }
        return out;
    }

    private static Map<?, ?> map(Map<?, ?> m, String key) {
        return m != null && m.get(key) instanceof Map<?, ?> inner ? inner : Map.of();
    }

    private static String str(Map<?, ?> m, String key) {
        Object v = m == null ? null : m.get(key);
        return v == null ? null : v.toString();
    }
}
