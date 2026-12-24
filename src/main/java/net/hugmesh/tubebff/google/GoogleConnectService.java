package net.hugmesh.tubebff.google;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.web.util.UriUtils;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.web.ApiException;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;

/**
 * The connect / callback / disconnect lifecycle of a user's Google (youtube.readonly)
 * link. This is SEPARATE from the Casdoor sign-in — the user explicitly grants this BFF
 * offline access to their YouTube subscriptions, and the crown-jewel REFRESH TOKEN is
 * AES-256-GCM-encrypted ({@link TokenCipher}) before it touches a DB row.
 *
 * <ul>
 *   <li>{@link #authorizeUrl} — build the Google consent URL with
 *       {@code access_type=offline&prompt=consent} (so a refresh token is issued) and a
 *       SIGNED {@code state} ({@link GoogleConnectState}) binding the acting subject +
 *       brand — the CSRF token AND the principal binder for the bearer-less callback.</li>
 *   <li>{@link #callback} — verify the signed state against the resolved principal,
 *       exchange the code, AEAD-encrypt the refresh token, and UPSERT the link (soft-revoke
 *       any prior live row first, then insert) stamped with the owner + brand.</li>
 *   <li>{@link #disconnect} — best-effort {@code google.revoke} of the stored refresh
 *       token, then soft-revoke the row (retained = audit).</li>
 * </ul>
 *
 * <p>Owner + domain are derived SERVER-SIDE ({@link PersonalOwner}) and FAIL CLOSED — a
 * personal connect is single-domain, with NO SUPERADMIN null-domain bypass.
 */
@Service
public class GoogleConnectService {

    private static final Logger log = LoggerFactory.getLogger(GoogleConnectService.class);

    private static final String AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth";
    /** The minimum scope: read the user's subscriptions. */
    private static final String SCOPE = "https://www.googleapis.com/auth/youtube.readonly";
    /** The DEK version stamped on a freshly-encrypted row (single-version for now). */
    private static final String DEK_ID = "v1";
    static final String CALLBACK = "/bff/tube/google-connect/callback";

    private final GoogleApiClient google;
    private final TokenCipher cipher;
    private final GoogleConnectState state;
    private final TubeGoogleLinkRepository links;
    private final TubeGoogleProperties props;
    private final PersonalOwner owner;

    public GoogleConnectService(GoogleApiClient google, TokenCipher cipher, GoogleConnectState state,
                                TubeGoogleLinkRepository links, TubeGoogleProperties props,
                                PersonalOwner owner) {
        this.google = google;
        this.cipher = cipher;
        this.state = state;
        this.links = links;
        this.props = props;
        this.owner = owner;
    }

    /**
     * Build the Google consent URL the UI redirects the user to. The URL carries
     * {@code access_type=offline&prompt=consent} (to obtain a refresh token on first
     * consent) and an HMAC-signed {@code state} binding this principal's subject and
     * brand — the CSRF token and callback binder for the bearer-less redirect hop.
     *
     * @param auth    the authenticated principal
     * @param request the address this call came in on (see {@link #returnAddress})
     * @return a {@code Mono} emitting the consent URL string; errors (403) when the owner
     *         cannot be resolved, (503) when this mesh has no Google app
     */
    public Mono<String> authorizeUrl(Authentication auth, URI request) {
        if (!props.configured()) {
            return Mono.error(ApiException.serviceUnavailable(
                    "This mesh has no Google app set up, so YouTube cannot be connected yet."));
        }
        return Mono.fromCallable(() -> owner.resolve(auth))
                .map(o -> buildAuthorizeUrl(o.subject(), o.domain(), returnAddress(request)));
    }

    /**
     * Where Google sends the browser back to: the configured address, or the callback on
     * the host the member is using, so one mesh can serve several names. Google itself
     * only accepts addresses registered for the app.
     */
    String returnAddress(URI request) {
        if (props.getRedirectUri() != null && !props.getRedirectUri().isBlank()) {
            return props.getRedirectUri();
        }
        int port = request.getPort();
        String host = String.valueOf(request.getHost()).toLowerCase(Locale.ROOT);
        return "https://" + host + (port > 0 && port != 443 && port != 80 ? ":" + port : "") + CALLBACK;
    }

    /**
     * Build the Google consent URL with a SIGNED state that binds the acting subject + brand.
     * The state is both the CSRF token and the principal binder for the bearer-less callback.
     */
    private String buildAuthorizeUrl(String subject, String domain, String returnTo) {
        // include_granted_scopes stays off: the app may be the one members sign in with, and
        // the stored token must open YouTube only.
        return UriComponentsBuilder.fromUriString(AUTH_ENDPOINT)
                .queryParam("client_id", encode(props.getClientId()))
                .queryParam("redirect_uri", encode(returnTo))
                .queryParam("response_type", "code")
                .queryParam("scope", encode(SCOPE))
                .queryParam("access_type", "offline")   // -> a refresh token
                .queryParam("prompt", "consent")        // force re-consent so a refresh token is re-issued
                .queryParam("state", encode(state.sign(subject, domain)))
                .build(true).toUriString();
    }

    private static String encode(String value) {
        return UriUtils.encode(value, StandardCharsets.UTF_8);
    }

    /**
     * Handle Google's consent redirect. Verifies the HMAC-signed {@code stateParam}
     * against the principal resolved for this request (CSRF check + cross-principal
     * protection), then exchanges {@code code} for tokens, AEAD-encrypts the refresh
     * token, soft-revokes any prior live link, and inserts a fresh link row.
     *
     * <p>The state is the authoritative principal binder — a tampered, expired, or
     * cross-principal state is rejected BEFORE any code exchange so no token is wasted.
     *
     * @param code       the authorization code from Google's redirect
     * @param stateParam the signed state value (HMAC-SHA256; minted by
     *                   {@link #authorizeUrl})
     * @param auth       the authenticated principal (bearer-attached by the BFF gateway)
     * @return a {@code Mono} emitting the newly inserted {@link TubeGoogleLink}; errors
     *         (403) on a bad state or (502) when Google does not return a refresh token
     */
    public Mono<TubeGoogleLink> callback(String code, String stateParam, Authentication auth, URI request) {
        // Resolve the owner, then verify the signed state and exchange the authorization code.
        return Mono.fromCallable(() -> owner.resolve(auth))
                .flatMap(o -> verifyAndExchange(o, code, stateParam, returnAddress(request)));
    }

    /**
     * Verify the signed OAuth state against the resolved owner (CSRF + principal binding),
     * then exchange the authorization code and persist the encrypted link.
     */
    private Mono<TubeGoogleLink> verifyAndExchange(PersonalOwner.Owner o, String code,
                                                    String stateParam, String returnTo) {
        // CSRF + principal binding: the signed state must verify against the
        // subject+brand we resolved for this request. Reject (no code exchange)
        // on tamper/expiry/cross-principal.
        if (!state.verify(stateParam, o.subject(), o.domain())) {
            return Mono.error(ApiException.forbidden("invalid OAuth state"));
        }
        if (code == null || code.isBlank()) {
            return Mono.error(ApiException.badRequest("missing authorization code"));
        }
        // Exchange the code for tokens, then encrypt and persist the link.
        return google.exchangeCode(code, returnTo)
                .flatMap(tok -> persist(o, tok));
    }

    private Mono<TubeGoogleLink> persist(PersonalOwner.Owner o, GoogleApiClient.TokenResponse tok) {
        if (tok.refreshToken() == null || tok.refreshToken().isBlank()) {
            // No refresh token (consent already granted without prompt=consent, or a
            // misconfigured client) — we can't do offline sync, so reject rather than
            // store a useless link.
            return Mono.error(ApiException.badGateway(
                    "google did not return a refresh token (re-consent required)"));
        }
        // Google's page lets people untick YouTube and still come back with a token.
        if (tok.scopes() != null && !Arrays.asList(tok.scopes().split(" ")).contains(SCOPE)) {
            return Mono.error(new YoutubeNotAllowedException());
        }
        String ciphertext = cipher.encrypt(tok.refreshToken());   // crown jewel -> AEAD at rest
        String scopes = tok.scopes() == null ? SCOPE : tok.scopes();
        // A fresh connect supersedes any prior live link (re-consent): soft-revoke then insert.
        return links.softRevoke(o.domain(), o.subject())
                .then(links.insert(o.domain(), o.subject(), ciphertext, DEK_ID, scopes))
                .doOnNext(l -> log.info("[tube-google] connected link for {} in {} (id={})",
                        o.subject(), o.domain(), l.id()));
    }

    /**
     * Disconnect the current user's Google account. Decrypts the stored refresh token in
     * memory (only), best-effort revokes it at Google, then soft-revokes the link row
     * (row is retained for audit). Idempotent — a no-op when there is no live link.
     * A Google revoke failure is swallowed so the soft-revoke always proceeds.
     *
     * @param auth the authenticated principal
     * @return a {@code Mono} that completes empty on success; errors (403) when the owner
     *         cannot be resolved
     */
    public Mono<Void> disconnect(Authentication auth) {
        return Mono.fromCallable(() -> owner.resolve(auth))
                .flatMap(o -> links.findLive(o.domain(), o.subject())
                        .flatMap(link -> revokeAtGoogle(link)
                                .then(links.softRevoke(o.domain(), o.subject())))
                        .doOnNext(n -> log.info("[tube-google] disconnected link for {} in {}",
                                o.subject(), o.domain()))
                        .then());
    }

    private Mono<Void> revokeAtGoogle(TubeGoogleLink link) {
        // Decrypt the refresh token in memory ONLY to revoke it at Google; never returned.
        // fromCallable surfaces any RuntimeException as an onError signal so onErrorResume
        // can handle a corrupt/undecryptable blob without blocking the soft-revoke.
        return Mono.fromCallable(() -> cipher.decrypt(link.refreshTokenCiphertext()))
                .doOnError(e -> log.warn(
                        "[tube-google] could not decrypt refresh token to revoke (id={}): {}",
                        link.id(), e.getMessage()))
                .onErrorResume(RuntimeException.class, e -> Mono.empty())
                .flatMap(refresh -> google.revoke(refresh)
                        .doOnError(e -> log.warn(
                                "[tube-google] google.revoke failed (best-effort) id={}: {}",
                                link.id(), e.getMessage()))
                        .onErrorResume(e -> Mono.empty()));
    }

    /** The member finished at Google but left the YouTube permission out. */
    static final class YoutubeNotAllowedException extends ApiException {
        YoutubeNotAllowedException() {
            super(HttpStatus.FORBIDDEN, "the YouTube permission was not given");
        }
    }
}
