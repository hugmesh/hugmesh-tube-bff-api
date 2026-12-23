package net.hugmesh.tubebff.media;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;
import net.hugmesh.tubebff.config.SecurityConfig;
import net.hugmesh.tubebff.web.ApiExceptionHandler;

import java.time.Instant;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * The moderator hold surface's role gate (hugmesh-tube-bff-api#9): only a tube moderator
 * (MOD and TUBE) or SUPERADMIN may hold or lift a video. MOD alone, TUBE alone and ADMIN
 * are 403; no token is 401. The brand and self checks are the service's
 * ({@link TubeMediaHoldServiceTest}).
 */
@WebFluxTest(controllers = TubeMediaModController.class)
@Import({SecurityConfig.class, ApiExceptionHandler.class})
class TubeMediaModControllerTest {

    private static final String PATH = "/default/alice/videos/v.mp4";
    private static final String BODY = "{\"path\":\"" + PATH + "\",\"reason\":\"report 42\"}";

    @Autowired ApplicationContext context;
    @MockitoBean TubeMediaHoldService holds;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;

    WebTestClient web;

    @BeforeEach
    void setUp() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    private WebTestClient as(String... roles) {
        SimpleGrantedAuthority[] a = new SimpleGrantedAuthority[roles.length + 2];
        a[0] = new SimpleGrantedAuthority("ROLE_USER");
        a[1] = new SimpleGrantedAuthority("DOMAIN_default");
        for (int i = 0; i < roles.length; i++) {
            a[i + 2] = new SimpleGrantedAuthority("ROLE_" + roles[i]);
        }
        return web.mutateWith(mockJwt().jwt(j -> j.subject("mod-1")).authorities(a));
    }

    private static TubeMediaHold row(String state) {
        return new TubeMediaHold("h-1", "default", "alice", PATH, state, "mod-1", "report 42",
                Instant.EPOCH, null, null, null);
    }

    private WebTestClient.ResponseSpec post(WebTestClient c, String verb, String body) {
        return c.post().uri("/bff/tube/mod/media/" + verb)
                .contentType(MediaType.APPLICATION_JSON).bodyValue(body).exchange();
    }

    @Test
    void tubeModerator_placesAHold_201() {
        when(holds.hold(eq(PATH), eq("report 42"), any()))
                .thenReturn(Mono.just(new TubeMediaHoldService.HoldResult(row("active"), true)));
        post(as("MOD", "TUBE"), "hold", BODY).expectStatus().isCreated()
                .expectBody().jsonPath("$.path").isEqualTo(PATH)
                .jsonPath("$.ownerSubject").isEqualTo("alice")
                .jsonPath("$.state").isEqualTo("active");
    }

    @Test
    void holdingAHeldVideo_200() {
        when(holds.hold(eq(PATH), any(), any()))
                .thenReturn(Mono.just(new TubeMediaHoldService.HoldResult(row("active"), false)));
        post(as("MOD", "TUBE"), "hold", BODY).expectStatus().isOk();
    }

    @Test
    void tubeModerator_liftsAHold_200() {
        when(holds.lift(eq(PATH), eq("report 42"), any())).thenReturn(Mono.just(row("lifted")));
        post(as("MOD", "TUBE"), "lift", BODY).expectStatus().isOk()
                .expectBody().jsonPath("$.state").isEqualTo("lifted");
    }

    @Test
    void superadmin_mayHold() {
        when(holds.hold(eq(PATH), any(), any()))
                .thenReturn(Mono.just(new TubeMediaHoldService.HoldResult(row("active"), true)));
        post(as("SUPERADMIN"), "hold", BODY).expectStatus().isCreated();
    }

    @Test
    void modWithoutTube_is403() {
        post(as("MOD"), "hold", BODY).expectStatus().isForbidden();
        post(as("MOD"), "lift", BODY).expectStatus().isForbidden();
        verify(holds, never()).hold(anyString(), any(), any());
        verify(holds, never()).lift(anyString(), any(), any());
    }

    @Test
    void tubeUserWithoutMod_is403() {
        post(as("TUBE"), "hold", BODY).expectStatus().isForbidden();
        verify(holds, never()).hold(anyString(), any(), any());
    }

    @Test
    void admin_is403() {
        post(as("ADMIN", "TUBE"), "hold", BODY).expectStatus().isForbidden();
        verify(holds, never()).hold(anyString(), any(), any());
    }

    @Test
    void noToken_is401() {
        post(web, "hold", BODY).expectStatus().isUnauthorized();
        verify(holds, never()).hold(anyString(), any(), any());
    }

    @Test
    void blankPath_is400() {
        post(as("MOD", "TUBE"), "hold", "{\"path\":\"\"}").expectStatus().isBadRequest();
        verify(holds, never()).hold(anyString(), any(), any());
    }
}
