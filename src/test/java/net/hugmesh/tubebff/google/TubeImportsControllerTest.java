package net.hugmesh.tubebff.google;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import net.hugmesh.tubebff.access.TubeAccessGuard;
import net.hugmesh.tubebff.config.SecurityConfig;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.tubebff.web.ApiExceptionHandler;
import java.time.Instant;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * {@link TubeImportsController} gating + contract (@WebFluxTest, hugmesh-generator#1669
 * item 2): the ROLE_TUBE floor, the use gate before any import work, the liked/uploads
 * split, the Re-sync counts, and no owner or secret on the wire.
 */
@WebFluxTest(controllers = TubeImportsController.class)
@Import({SecurityConfig.class, ApiExceptionHandler.class})
class TubeImportsControllerTest {

    @Autowired ApplicationContext context;

    WebTestClient web;

    @BeforeEach
    void setUp() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    @MockitoBean TubeAccessGuard useGate;
    @MockitoBean VideoImportService imports;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;

    private WebTestClient asTube() {
        return web.mutateWith(mockJwt().authorities(
                new SimpleGrantedAuthority("ROLE_USER"), new SimpleGrantedAuthority("ROLE_TUBE")));
    }

    private WebTestClient asUserNoTube() {
        return web.mutateWith(mockJwt().authorities(new SimpleGrantedAuthority("ROLE_USER")));
    }

    private static TubeImportedVideo row(String source, String id, int order) {
        return new TubeImportedVideo("row-" + id, "brandx", "alice", source, id, "Title " + id,
                "UCabc", "Cooking", "https://i/" + id + ".jpg", order, Instant.now(), Instant.now());
    }

    @Test
    void list_and_resync_forbiddenWithoutTubeRole() {
        asUserNoTube().get().uri("/bff/tube/imports").exchange().expectStatus().isForbidden();
        asUserNoTube().post().uri("/bff/tube/imports/sync").exchange().expectStatus().isForbidden();
        verifyNoInteractions(imports);
    }

    @Test
    void list_and_resync_useGateDenies_403_beforeAnyImportWork() {
        when(useGate.assertCanUse(any())).thenReturn(Mono.error(
                ApiException.forbidden("tube use requires an active grant (default-deny)")));
        asTube().get().uri("/bff/tube/imports").exchange().expectStatus().isForbidden();
        asTube().post().uri("/bff/tube/imports/sync").exchange().expectStatus().isForbidden();
        verifyNoInteractions(imports);
    }

    @Test
    void list_splitsLikedFromUploads_withNoOwnerOnTheWire() {
        when(useGate.assertCanUse(any())).thenReturn(Mono.empty());
        when(imports.list(any())).thenReturn(Flux.just(
                row(TubeImportedVideo.SOURCE_LIKED, "aaaaaaaaaaa", 0),
                row(TubeImportedVideo.SOURCE_LIKED, "bbbbbbbbbbb", 1),
                row(TubeImportedVideo.SOURCE_UPLOAD, "ccccccccccc", 0)));
        asTube().get().uri("/bff/tube/imports")
                .exchange().expectStatus().isOk()
                .expectBody()
                .jsonPath("$.liked.length()").isEqualTo(2)
                .jsonPath("$.liked[0].videoId").isEqualTo("aaaaaaaaaaa")
                .jsonPath("$.liked[1].videoId").isEqualTo("bbbbbbbbbbb")
                .jsonPath("$.uploads.length()").isEqualTo(1)
                .jsonPath("$.uploads[0].videoId").isEqualTo("ccccccccccc")
                .jsonPath("$.uploads[0].title").isEqualTo("Title ccccccccccc")
                .jsonPath("$.uploads[0].userSubject").doesNotExist()
                .jsonPath("$.uploads[0].domain").doesNotExist();
    }

    @Test
    void list_emptyBeforeTheFirstImport() {
        when(useGate.assertCanUse(any())).thenReturn(Mono.empty());
        when(imports.list(any())).thenReturn(Flux.empty());
        asTube().get().uri("/bff/tube/imports")
                .exchange().expectStatus().isOk()
                .expectBody()
                .jsonPath("$.liked.length()").isEqualTo(0)
                .jsonPath("$.uploads.length()").isEqualTo(0);
    }

    @Test
    void resync_returnsTheCounts() {
        when(useGate.assertCanUse(any())).thenReturn(Mono.empty());
        when(imports.resync(any(Authentication.class)))
                .thenReturn(Mono.just(new VideoImportService.Result(5, 2)));
        asTube().post().uri("/bff/tube/imports/sync")
                .exchange().expectStatus().isOk()
                .expectBody()
                .jsonPath("$.liked").isEqualTo(5)
                .jsonPath("$.uploads").isEqualTo(2);
    }

    @Test
    void resync_withNoConnection_is409_andWithADeadToken_is403() {
        when(useGate.assertCanUse(any())).thenReturn(Mono.empty());
        when(imports.resync(any(Authentication.class)))
                .thenReturn(Mono.error(ApiException.conflict("no Google connection; connect first")),
                        Mono.error(ApiException.forbidden("Google refresh failed; re-authentication required")));
        asTube().post().uri("/bff/tube/imports/sync").exchange().expectStatus().isEqualTo(409);
        asTube().post().uri("/bff/tube/imports/sync").exchange().expectStatus().isForbidden();
    }
}
