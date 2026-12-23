package net.hugmesh.tubebff.config;

import java.io.File;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatchers;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.netty.http.client.HttpClient;
import net.hugmesh.tubebff.security.KubernetesTokenReviewIntrospector;

/**
 * The download worker's login: a Kubernetes service-account token, checked with the
 * cluster's TokenReview API (see {@link KubernetesTokenReviewIntrospector}).
 *
 * <p><b>Dark by default.</b> Nothing here exists unless {@code app.tube.worker.k8s.enabled}
 * ({@code TUBE_WORKER_K8S_ENABLED}) is {@code true}. Off, {@code /bff/tube/internal/**} stays
 * on {@link SecurityConfig}'s Casdoor chain exactly as before ({@code ROLE_TUBE_WORKER}, which
 * no Casdoor role grants today, so the seam is closed).
 *
 * <p>On, this chain runs FIRST and owns {@code /bff/tube/internal/**} alone: the only accepted
 * credential there is a reviewed service-account token for an allowed worker account. A
 * Casdoor JWT sent to those paths is not a service-account token, TokenReview refuses it,
 * and the call is a 401. Every other path still goes to {@link SecurityConfig}'s chain, so no
 * human route changes.
 */
@Configuration
@ConditionalOnProperty(prefix = "app.tube.worker.k8s", name = "enabled", havingValue = "true")
public class TubeWorkerSecurityConfig {

    /** The internal worker seam this chain owns. */
    static final String WORKER_PATHS = "/bff/tube/internal/**";

    /**
     * The worker-only filter chain. {@code HIGHEST_PRECEDENCE} so it is tried before the
     * Casdoor chain, and {@code securityMatcher} so it applies to the worker seam and nothing
     * else.
     *
     * @param http         a fresh {@link ServerHttpSecurity}
     * @param introspector the TokenReview check
     * @return the chain
     */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    SecurityWebFilterChain tubeWorkerFilterChain(ServerHttpSecurity http,
                                                 KubernetesTokenReviewIntrospector introspector) {
        return workerChain(http, introspector);
    }

    /** The chain itself, also built directly by the slice test. */
    static SecurityWebFilterChain workerChain(ServerHttpSecurity http,
                                              KubernetesTokenReviewIntrospector introspector) {
        return http
                .securityMatcher(ServerWebExchangeMatchers.pathMatchers(WORKER_PATHS))
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .headers(h -> h.contentSecurityPolicy(csp ->
                        csp.policyDirectives("default-src 'none'; frame-ancestors 'none'")))
                .httpBasic(ServerHttpSecurity.HttpBasicSpec::disable)
                .formLogin(ServerHttpSecurity.FormLoginSpec::disable)
                .authorizeExchange(ex -> ex.anyExchange().hasRole("TUBE_WORKER"))
                .oauth2ResourceServer(o -> o.opaqueToken(t -> t.introspector(introspector)))
                .build();
    }

    /**
     * The TokenReview check, wired from configuration.
     *
     * @param apiServer       the API server base URL
     * @param caFile          the cluster CA bundle the API server's certificate chains to
     *                        (blank only for a plain-http test server)
     * @param ownTokenFile    this BFF's own projected service-account token
     * @param audience        the audience the worker's token must carry
     * @param allowedSubjects comma-separated {@code system:serviceaccount:<ns>:<name>} list
     * @param timeoutMs       the per-call timeout
     * @return the introspector
     * @throws Exception when the CA bundle cannot be read
     */
    @Bean
    @SuppressFBWarnings(value = "PATH_TRAVERSAL_IN",
            justification = "The CA bundle and token paths come from this service's own deployment "
                    + "configuration (app.tube.worker.k8s.*), read once at startup, never from a request.")
    KubernetesTokenReviewIntrospector kubernetesTokenReviewIntrospector(
            @Value("${app.tube.worker.k8s.api-server:https://kubernetes.default.svc}") String apiServer,
            @Value("${app.tube.worker.k8s.ca-file:/var/run/secrets/kubernetes.io/serviceaccount/ca.crt}") String caFile,
            @Value("${app.tube.worker.k8s.own-token-file:/var/run/secrets/kubernetes.io/serviceaccount/token}") String ownTokenFile,
            @Value("${app.tube.worker.k8s.audience:hugmesh-tube-worker}") String audience,
            @Value("${app.tube.worker.k8s.allowed-subjects:system:serviceaccount:hugmesh-tube:tube-downloader}") String allowedSubjects,
            @Value("${app.tube.worker.k8s.timeout-ms:5000}") long timeoutMs) throws Exception {
        HttpClient http = HttpClient.create().responseTimeout(Duration.ofMillis(timeoutMs));
        if (apiServer.startsWith("https://")) {
            if (caFile == null || caFile.isBlank()) {
                throw new IllegalStateException("app.tube.worker.k8s.ca-file must be set for an https API server");
            }
            SslContext ssl = SslContextBuilder.forClient().trustManager(new File(caFile)).build();
            http = http.secure(spec -> spec.sslContext(ssl));
        }
        WebClient client = WebClient.builder()
                .baseUrl(apiServer)
                .clientConnector(new ReactorClientHttpConnector(http))
                .build();
        return new KubernetesTokenReviewIntrospector(client, audience, parseSubjects(allowedSubjects),
                Path.of(ownTokenFile), Duration.ofMillis(timeoutMs));
    }

    static List<String> parseSubjects(String raw) {
        return Arrays.stream(raw == null ? new String[0] : raw.split(","))
                .map(String::strip)
                .filter(s -> !s.isEmpty())
                .toList();
    }
}
