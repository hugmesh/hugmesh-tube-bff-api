package net.hugmesh.tubebff.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import org.springframework.web.reactive.function.client.WebClient;
import net.hugmesh.tubebff.testsupport.FakeTokenReviewServer;

/** The TokenReview check behind the download worker's service-account login. */
class KubernetesTokenReviewIntrospectorTest {

    static final String WORKER = "system:serviceaccount:hugmesh-tube:tube-downloader";
    static final String AUDIENCE = "hugmesh-tube-worker";

    @TempDir Path dir;
    private FakeTokenReviewServer api;
    private Path ownToken;
    private KubernetesTokenReviewIntrospector introspector;

    @BeforeEach
    void setUp() throws Exception {
        api = new FakeTokenReviewServer()
                .issue("worker-token", WORKER)
                .issue("other-sa-token", "system:serviceaccount:hugmesh-tube:default");
        ownToken = dir.resolve("token");
        Files.writeString(ownToken, "bff-own-token\n");
        introspector = introspector(ownToken);
    }

    private KubernetesTokenReviewIntrospector introspector(Path own) {
        return new KubernetesTokenReviewIntrospector(
                WebClient.builder().baseUrl(api.baseUrl()).build(),
                AUDIENCE, List.of(WORKER), own, Duration.ofSeconds(5));
    }

    @AfterEach
    void tearDown() {
        api.close();
    }

    @Test
    void allowedWorkerToken_yieldsOnlyTheWorkerRole() {
        OAuth2AuthenticatedPrincipal p = introspector.introspect("worker-token").block();
        assertThat(p.getName()).isEqualTo(WORKER);
        assertThat(p.getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_TUBE_WORKER");
    }

    @Test
    void reviewCall_carriesTheBffsOwnToken_theWorkerToken_andTheAudience() {
        introspector.introspect("worker-token").block();
        assertThat(api.seen()).hasSize(1);
        FakeTokenReviewServer.Seen seen = api.seen().get(0);
        assertThat(seen.authorization()).isEqualTo("Bearer bff-own-token");
        assertThat(seen.body()).contains("\"kind\":\"TokenReview\"")
                .contains("\"token\":\"worker-token\"")
                .contains("\"audiences\":[\"" + AUDIENCE + "\"]");
    }

    @Test
    void ownToken_isReadAgainOnEveryCall_becauseTheKubeletRotatesIt() throws Exception {
        introspector.introspect("worker-token").block();
        Files.writeString(ownToken, "rotated-token");
        introspector.introspect("worker-token").block();
        assertThat(api.seen()).extracting(FakeTokenReviewServer.Seen::authorization)
                .containsExactly("Bearer bff-own-token", "Bearer rotated-token");
    }

    @Test
    void anotherServiceAccountInTheSameNamespace_isRefused() {
        assertThatThrownBy(() -> introspector.introspect("other-sa-token").block())
                .isInstanceOf(BadOpaqueTokenException.class);
    }

    @Test
    void aTokenTheApiServerDidNotIssue_isRefused() {
        // e.g. a Casdoor JWT carrying a tube_worker role: TokenReview does not know it.
        assertThatThrownBy(() -> introspector.introspect("eyJhbGciOiJSUzI1NiJ9.casdoor.jwt").block())
                .isInstanceOf(BadOpaqueTokenException.class);
    }

    @Test
    void anUnauthenticatedAnswer_isRefused_evenWhenItNamesTheWorker() {
        api.authenticatedFlag(false);
        assertThatThrownBy(() -> introspector.introspect("worker-token").block())
                .isInstanceOf(BadOpaqueTokenException.class);
    }

    @Test
    void aWorkerTokenMintedForAnotherAudience_isRefused() {
        api.audiencesOverride("\"https://kubernetes.default.svc.cluster.local\"");
        assertThatThrownBy(() -> introspector.introspect("worker-token").block())
                .isInstanceOf(BadOpaqueTokenException.class);
    }

    @Test
    void blankToken_isRefusedWithoutCallingTheApiServer() {
        assertThatThrownBy(() -> introspector.introspect(" ").block())
                .isInstanceOf(BadOpaqueTokenException.class);
        assertThat(api.seen()).isEmpty();
    }

    @Test
    void apiServerRefusingTheBff_isAnIntrospectionFailureNotALogin() {
        api.status(403);
        assertThatThrownBy(() -> introspector.introspect("worker-token").block())
                .isInstanceOf(OAuth2IntrospectionException.class)
                .isNotInstanceOf(BadOpaqueTokenException.class);
    }

    @Test
    void missingOwnToken_isAnIntrospectionFailure() {
        KubernetesTokenReviewIntrospector noToken = introspector(dir.resolve("absent"));
        assertThatThrownBy(() -> noToken.introspect("worker-token").block())
                .isInstanceOf(OAuth2IntrospectionException.class);
        assertThat(api.seen()).isEmpty();
    }

    @Test
    void allowedSubjects_mustBeServiceAccounts() {
        assertThatThrownBy(() -> new KubernetesTokenReviewIntrospector(
                WebClient.create(api.baseUrl()), AUDIENCE, List.of("admin"), ownToken,
                Duration.ofSeconds(1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new KubernetesTokenReviewIntrospector(
                WebClient.create(api.baseUrl()), AUDIENCE, List.of(), ownToken,
                Duration.ofSeconds(1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new KubernetesTokenReviewIntrospector(
                WebClient.create(api.baseUrl()), " ", List.of(WORKER), ownToken,
                Duration.ofSeconds(1)))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
