package net.hugmesh.tubebff.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.security.authentication.ReactiveAuthenticationManagerResolver;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.WebFilterChainProxy;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.config.TenancyResolvers;
import net.hugmesh.commons.config.TenancyResourceServerConfig;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.tubebff.security.KubernetesTokenReviewIntrospector;
import net.hugmesh.tubebff.testsupport.FakeTokenReviewServer;
import net.hugmesh.tubebff.testsupport.TestIssuer;

/**
 * The worker chain ({@link TubeWorkerSecurityConfig}) in FRONT of the production Casdoor
 * chain ({@link SecurityConfig#filterChain}), as Spring orders them when
 * {@code app.tube.worker.k8s.enabled=true}: the worker seam takes only a reviewed
 * service-account token, and every other path is decided by the Casdoor chain as before.
 */
class TubeWorkerSecuritySliceTest extends SecuritySliceSupport {

    static final String WORKER = "system:serviceaccount:hugmesh-tube:tube-downloader";

    @RestController
    static class Echo {
        @GetMapping("/bff/tube/internal/download-jobs/claim") Mono<String> claim() { return Mono.just("ok"); }
        @GetMapping("/bff/tube/view/me")                      Mono<String> floor() { return Mono.just("ok"); }
        @GetMapping("/actuator/health")                       Mono<String> health() { return Mono.just("UP"); }
    }

    @TempDir Path dir;
    private FakeTokenReviewServer api;
    private TestIssuer casdoor;
    private TestIssuer other;
    private WebTestClient client;

    @BeforeEach
    void setUp() throws Exception {
        api = new FakeTokenReviewServer().issue("worker-token", WORKER)
                .issue("default-sa-token", "system:serviceaccount:hugmesh-tube:default");
        casdoor = new TestIssuer();
        Path own = dir.resolve("token");
        Files.writeString(own, "bff-own-token");
        KubernetesTokenReviewIntrospector introspector = new KubernetesTokenReviewIntrospector(
                WebClient.create(api.baseUrl()), "hugmesh-tube-worker", List.of(WORKER), own,
                Duration.ofSeconds(5));

        SecurityWebFilterChain worker = TubeWorkerSecurityConfig.workerChain(ServerHttpSecurity.http(), introspector);
        other = new TestIssuer();
        DomainRegistry registry = new DomainRegistry(casdoor.issuerUri(),
                casdoor.issuerUri() + "=brandx," + other.issuerUri() + "=brandy");
        ReactiveAuthenticationManagerResolver<ServerWebExchange> resolver =
                TenancyResolvers.tenantResolver(
                        new TenancyResourceServerConfig(registry, "", "", false, 600_000L));
        SecurityWebFilterChain human = new SecurityConfig(registry, provider(resolver))
                .filterChain(ServerHttpSecurity.http());
        client = WebTestClient.bindToController(new Echo())
                .webFilter(new WebFilterChainProxy(worker, human))
                .build();
    }

    @AfterEach
    void tearDown() {
        api.close();
        casdoor.close();
        other.close();
    }

    private WebTestClient.ResponseSpec get(String uri, String token) {
        return client.get().uri(uri).headers(h -> h.setBearerAuth(token)).exchange();
    }

    @Test
    void workerServiceAccount_reachesTheClaimSeam() {
        get("/bff/tube/internal/download-jobs/claim", "worker-token").expectStatus().isOk();
    }

    @Test
    void anotherServiceAccount_isRefused() {
        get("/bff/tube/internal/download-jobs/claim", "default-sa-token").expectStatus().isUnauthorized();
    }

    @Test
    void anonymous_isRefused() {
        client.get().uri("/bff/tube/internal/download-jobs/claim").exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void casdoorTokens_noLongerReachTheWorkerSeam_evenWithTheWorkerRole() {
        get("/bff/tube/internal/download-jobs/claim", casdoor.mint("u", List.of("tube_worker")))
                .expectStatus().isUnauthorized();
        get("/bff/tube/internal/download-jobs/claim", casdoor.mint("root", List.of("superadmin")))
                .expectStatus().isUnauthorized();
    }

    @Test
    void humanRoutes_stayOnTheCasdoorChain() {
        get("/bff/tube/view/me", casdoor.mint("u", List.of("tube"))).expectStatus().isOk();
        client.get().uri("/actuator/health").exchange().expectStatus().isOk();
        int before = api.seen().size();
        // The worker token is not a Casdoor JWT, so the human surface refuses it,
        // and the human chain never calls TokenReview.
        get("/bff/tube/view/me", "worker-token").expectStatus().isUnauthorized();
        assertThat(api.seen()).hasSize(before);
    }

    @Test
    void subjectParsing_dropsBlanks() {
        assertThat(TubeWorkerSecurityConfig.parseSubjects(" a , ,b,")).containsExactly("a", "b");
        assertThat(TubeWorkerSecurityConfig.parseSubjects(null)).isEmpty();
    }
}
