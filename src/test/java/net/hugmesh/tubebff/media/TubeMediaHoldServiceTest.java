package net.hugmesh.tubebff.media;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.test.context.ActiveProfiles;
import net.hugmesh.commons.testsupport.PostgresTestSupport;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.tubebff.support.PostgresSliceTestConfig;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The moderator per-video hold (hugmesh-tube-bff-api#9) against the real changelog on
 * Postgres: placing, re-placing, lifting and reading a hold; the brand boundary; and the
 * moderator's own video.
 */
@DataR2dbcTest
@Import(PostgresSliceTestConfig.class)
@ActiveProfiles("test")
class TubeMediaHoldServiceTest extends PostgresTestSupport {

    @Autowired TubeMediaHoldR2dbcRepository repo;

    private TubeMediaHoldService holds;

    private static final AtomicInteger SEQ = new AtomicInteger();

    /** A path unique to the test, so rows other tests leave behind cannot match. */
    private static String video(String brand, String owner) {
        return "/" + brand + "/" + owner + "/videos/v" + SEQ.incrementAndGet() + ".mp4";
    }

    private static Authentication mod(String subject, String brand) {
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "none").subject(subject)
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
        return new JwtAuthenticationToken(jwt, List.of(
                new SimpleGrantedAuthority("ROLE_USER"), new SimpleGrantedAuthority("ROLE_MOD"),
                new SimpleGrantedAuthority("ROLE_TUBE"), new SimpleGrantedAuthority("DOMAIN_" + brand)));
    }

    private static Authentication superadmin(String subject) {
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "none").subject(subject)
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
        return new JwtAuthenticationToken(jwt, List.of(
                new SimpleGrantedAuthority("ROLE_USER"), new SimpleGrantedAuthority("ROLE_SUPERADMIN"),
                new SimpleGrantedAuthority("DOMAIN_default")));
    }

    @BeforeEach
    void setUp() {
        holds = new TubeMediaHoldService(repo);
    }

    @Test
    void hold_thenTheVideoIsHeld_andOnlyThatVideo() {
        String held = video("brandx", "alice");
        String other = video("brandx", "alice");

        TubeMediaHoldService.HoldResult r = holds.hold(held, "report 42", mod("mod-1", "brandx")).block();

        assertThat(r.created()).isTrue();
        assertThat(r.hold().state()).isEqualTo(TubeMediaHold.STATE_ACTIVE);
        assertThat(r.hold().ownerSubject()).isEqualTo("alice");
        assertThat(r.hold().domain()).isEqualTo("brandx");
        assertThat(r.hold().heldBySubject()).isEqualTo("mod-1");
        assertThat(r.hold().reason()).isEqualTo("report 42");
        assertThat(holds.isHeld("brandx", held).block()).isTrue();
        assertThat(holds.isHeld("brandx", other).block()).isFalse();
    }

    @Test
    void holdingAHeldVideo_isANoOp_keepingTheFirstHold() {
        String path = video("brandx", "alice");
        TubeMediaHold first = holds.hold(path, "first", mod("mod-1", "brandx")).block().hold();

        TubeMediaHoldService.HoldResult again = holds.hold(path, "second", mod("mod-2", "brandx")).block();

        assertThat(again.created()).isFalse();
        assertThat(again.hold().id()).isEqualTo(first.id());
        assertThat(again.hold().heldBySubject()).isEqualTo("mod-1");
        assertThat(again.hold().reason()).isEqualTo("first");
    }

    @Test
    void lift_releasesTheVideo_andKeepsTheRowAsTheAudit() {
        String path = video("brandx", "alice");
        TubeMediaHold placed = holds.hold(path, "held", mod("mod-1", "brandx")).block().hold();

        TubeMediaHold lifted = holds.lift(path, "reviewed", mod("mod-2", "brandx")).block();

        assertThat(lifted.id()).isEqualTo(placed.id());
        assertThat(lifted.state()).isEqualTo(TubeMediaHold.STATE_LIFTED);
        assertThat(lifted.liftedBySubject()).isEqualTo("mod-2");
        assertThat(lifted.liftReason()).isEqualTo("reviewed");
        assertThat(lifted.liftedAt()).isNotNull();
        assertThat(holds.isHeld("brandx", path).block()).isFalse();
        assertThat(repo.findById(placed.id()).block()).isNotNull();
    }

    @Test
    void reHoldAfterALift_isANewRow() {
        String path = video("brandx", "alice");
        TubeMediaHold first = holds.hold(path, "1", mod("mod-1", "brandx")).block().hold();
        holds.lift(path, "ok", mod("mod-1", "brandx")).block();

        TubeMediaHoldService.HoldResult second = holds.hold(path, "2", mod("mod-1", "brandx")).block();

        assertThat(second.created()).isTrue();
        assertThat(second.hold().id()).isNotEqualTo(first.id());
        assertThat(holds.isHeld("brandx", path).block()).isTrue();
    }

    @Test
    void liftingAVideoThatIsNotHeld_is404() {
        String path = video("brandx", "alice");
        assertThatThrownBy(() -> holds.lift(path, "x", mod("mod-1", "brandx")).block())
                .isInstanceOf(ApiException.class).hasMessageContaining("no hold");
    }

    @Test
    void aModeratorCannotHoldAnotherBrandsVideo() {
        String path = video("brandy", "carol");
        assertThatThrownBy(() -> holds.hold(path, "x", mod("mod-1", "brandx")).block())
                .isInstanceOf(ApiException.class).hasMessageContaining("not in the moderator's brand");
        assertThat(holds.isHeld("brandy", path).block()).isFalse();
    }

    @Test
    void aModeratorCannotLiftAnotherBrandsHold() {
        String path = video("brandy", "carol");
        holds.hold(path, "held", mod("mod-y", "brandy")).block();
        assertThatThrownBy(() -> holds.lift(path, "x", mod("mod-1", "brandx")).block())
                .isInstanceOf(ApiException.class).hasMessageContaining("not in the moderator's brand");
        assertThat(holds.isHeld("brandy", path).block()).isTrue();
    }

    @Test
    void theSamePathInAnotherBrand_isNotHeld() {
        String path = video("brandx", "alice");
        holds.hold(path, "held", mod("mod-1", "brandx")).block();
        assertThat(holds.isHeld("brandy", path).block()).isFalse();
    }

    @Test
    void aModeratorCannotHoldTheirOwnVideo() {
        String path = video("brandx", "mod-1");
        assertThatThrownBy(() -> holds.hold(path, "x", mod("mod-1", "brandx")).block())
                .isInstanceOf(ApiException.class).hasMessageContaining("own video");
    }

    @Test
    void superadminCanHoldAnyBrandsVideo() {
        String path = video("brandy", "carol");
        assertThat(holds.hold(path, "x", superadmin("root")).block().created()).isTrue();
        assertThat(holds.isHeld("brandy", path).block()).isTrue();
    }

    @Test
    void aMalformedPath_is400() {
        for (String bad : List.of("/brandx/alice", "/brandx/../alice/v.mp4", "brandx/alice/v.mp4", "/brandx//alice/v.mp4")) {
            assertThatThrownBy(() -> holds.hold(bad, "x", mod("mod-1", "brandx")).block())
                    .as(bad).isInstanceOf(ApiException.class).hasMessageContaining("path is invalid");
        }
    }
}
