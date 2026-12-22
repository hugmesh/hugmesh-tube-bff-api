package net.hugmesh.tubebff.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import org.springframework.http.MediaType;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import org.springframework.security.oauth2.server.resource.introspection.ReactiveOpaqueTokenIntrospector;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * Checks a Kubernetes service-account token with the cluster's own TokenReview API and,
 * only for an allowed service account, yields the {@code ROLE_TUBE_WORKER} principal the
 * internal download-worker seam ({@code /bff/tube/internal/**}) requires.
 *
 * <p>The download worker runs as a CronJob pod with a PROJECTED service-account token
 * whose audience is {@link #audience} (not the API server's default audience), so the
 * token is good for this one purpose. This class sends it to
 * {@code POST /apis/authentication.k8s.io/v1/tokenreviews} with that audience, and admits it
 * only when the API server answers {@code authenticated: true}, the returned audiences
 * include {@link #audience}, and the user name is one of {@link #allowedSubjects}
 * ({@code system:serviceaccount:<namespace>:<name>}). Anything else is a 401.
 *
 * <p>Why TokenReview and not a JWKS check: the API server answers for the exact token,
 * including bound-token checks (a token whose pod has been deleted is refused), and the
 * BFF does not have to know the cluster's issuer URL, which differs between k3s, kind and
 * other distributions.
 *
 * <p>The BFF authenticates its own TokenReview call with ITS OWN projected token, read from
 * {@link #ownTokenFile} on every call because the kubelet rotates it. Its service account
 * needs the {@code system:auth-delegator} ClusterRole (create tokenreviews), and nothing else.
 *
 * <p>The only authority this can ever produce is {@code ROLE_TUBE_WORKER}: no human role,
 * no {@code DOMAIN_*} tenant scope.
 */
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "WebClient is immutable and thread-safe once built (its builder is the only "
                + "mutable form); holding the caller's instance is the intended use, a copy would "
                + "be the same object.")
public final class KubernetesTokenReviewIntrospector implements ReactiveOpaqueTokenIntrospector {

    /** The one authority a reviewed worker token is given. */
    public static final String WORKER_AUTHORITY = "ROLE_TUBE_WORKER";

    static final String TOKEN_REVIEW_PATH = "/apis/authentication.k8s.io/v1/tokenreviews";

    private static final List<GrantedAuthority> WORKER_AUTHORITIES =
            List.of(new SimpleGrantedAuthority(WORKER_AUTHORITY));

    private final WebClient apiServer;
    private final String audience;
    private final Set<String> allowedSubjects;
    private final Path ownTokenFile;
    private final Duration timeout;

    /**
     * @param apiServer       a WebClient whose base URL is the API server (TLS trust set up
     *                        by the caller)
     * @param audience        the audience the worker's projected token must carry
     * @param allowedSubjects the service-account user names that may act as the worker
     * @param ownTokenFile    this BFF's own service-account token, used to call TokenReview
     * @param timeout         the upper bound for one TokenReview call
     */
    public KubernetesTokenReviewIntrospector(WebClient apiServer, String audience,
                                             Collection<String> allowedSubjects,
                                             Path ownTokenFile, Duration timeout) {
        if (audience == null || audience.isBlank()) {
            throw new IllegalArgumentException("the worker token audience must be set");
        }
        if (allowedSubjects == null || allowedSubjects.isEmpty()
                || allowedSubjects.stream().anyMatch(s -> s == null || s.isBlank())) {
            throw new IllegalArgumentException("at least one allowed service account must be set");
        }
        for (String subject : allowedSubjects) {
            if (!subject.startsWith("system:serviceaccount:")) {
                throw new IllegalArgumentException(
                        "allowed subjects must be service accounts (system:serviceaccount:<ns>:<name>): "
                                + subject);
            }
        }
        this.apiServer = apiServer;
        this.audience = audience;
        this.allowedSubjects = Set.copyOf(allowedSubjects);
        this.ownTokenFile = ownTokenFile;
        this.timeout = timeout;
    }

    @Override
    public Mono<OAuth2AuthenticatedPrincipal> introspect(String token) {
        if (token == null || token.isBlank()) {
            return Mono.error(new BadOpaqueTokenException("empty bearer token"));
        }
        Map<String, Object> review = Map.of(
                "apiVersion", "authentication.k8s.io/v1",
                "kind", "TokenReview",
                "spec", Map.of("token", token, "audiences", List.of(audience)));
        return readOwnToken()
                .flatMap(own -> apiServer.post()
                        .uri(TOKEN_REVIEW_PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .accept(MediaType.APPLICATION_JSON)
                        .headers(h -> h.setBearerAuth(own))
                        .bodyValue(review)
                        .retrieve()
                        .bodyToMono(Map.class)
                        .timeout(timeout))
                .onErrorMap(e -> !(e instanceof OAuth2IntrospectionException),
                        e -> new OAuth2IntrospectionException(
                                "TokenReview call failed: " + e.getClass().getSimpleName()))
                .map(this::admit);
    }

    private Mono<String> readOwnToken() {
        return Mono.fromCallable(() -> {
                    String own = Files.readString(ownTokenFile, StandardCharsets.UTF_8).strip();
                    if (own.isEmpty()) {
                        throw new OAuth2IntrospectionException("the BFF's own service-account token is empty");
                    }
                    return own;
                })
                .onErrorMap(IOException.class, e -> new OAuth2IntrospectionException(
                        "cannot read the BFF's own service-account token"))
                .subscribeOn(Schedulers.boundedElastic());
    }

    private OAuth2AuthenticatedPrincipal admit(Map<?, ?> reply) {
        if (!(reply.get("status") instanceof Map<?, ?> status)) {
            throw new BadOpaqueTokenException("TokenReview answered without a status");
        }
        if (!Boolean.TRUE.equals(status.get("authenticated"))) {
            throw new BadOpaqueTokenException("token not authenticated by the API server");
        }
        if (!(status.get("audiences") instanceof List<?> audiences) || !audiences.contains(audience)) {
            throw new BadOpaqueTokenException("token not issued for the tube worker audience");
        }
        if (!(status.get("user") instanceof Map<?, ?> user)
                || !(user.get("username") instanceof String username)
                || !allowedSubjects.contains(username)) {
            throw new BadOpaqueTokenException("service account is not an allowed tube worker");
        }
        return new DefaultOAuth2AuthenticatedPrincipal(username,
                Map.of("sub", username, "aud", List.of(audience)), WORKER_AUTHORITIES);
    }
}
