package net.hugmesh.tubebff.google;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.context.ActiveProfiles;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.testsupport.PostgresTestSupport;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.tubebff.support.PostgresSliceTestConfig;

import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link VideoImportService} over the real link, subscription and import tables and a fake
 * {@link GoogleApiClient} (hugmesh-generator#1669 item 2):
 *
 * <ul>
 *   <li><b>Import</b>: liked videos and own uploads, across pages, in YouTube's order.</li>
 *   <li><b>Re-sync</b>: a video no longer liked or uploaded leaves; one still there is
 *       refreshed in place, never doubled.</li>
 *   <li><b>No channel</b>: an account with no YouTube channel has no uploads.</li>
 *   <li><b>Part-way failure</b>: nothing is swept when a walk fails.</li>
 *   <li><b>Bounded</b>: at most {@link VideoImportService#MAX_PAGES} pages per source.</li>
 *   <li><b>Deny / re-consent</b>: no link is a 409; a dead token is a 403 and stores nothing.</li>
 *   <li><b>Unlink + owner scope</b>: removing touches only the member's own rows.</li>
 * </ul>
 */
@DataR2dbcTest
@Import({PostgresSliceTestConfig.class, TubeGoogleLinkRepository.class, TubeSubscriptionRepository.class})
@ActiveProfiles("test")
class VideoImportServiceTest extends PostgresTestSupport {

    @Autowired TubeGoogleLinkRepository links;
    @Autowired TubeSubscriptionRepository subs;
    @Autowired TubeImportedVideoR2dbcRepository imports;

    private FakeGoogleApiClient google;
    private TokenCipher cipher;
    private VideoImportService service;

    private static final DomainRegistry MULTI = new DomainRegistry(
            "https://id.brandx.example",
            "https://id.brandx.example=brandx,https://id.brandy.example=brandy");
    private static final String ISS_X = "https://id.brandx.example";
    private static final String ISS_Y = "https://id.brandy.example";

    private static final AtomicInteger SEQ = new AtomicInteger();
    private String user(String tag) { return "import-" + tag + "-" + SEQ.incrementAndGet(); }

    @BeforeEach
    void setUp() {
        google = new FakeGoogleApiClient();
        cipher = new TokenCipher(props());
        PersonalOwner owner = new PersonalOwner(MULTI);
        SubscriptionsSyncService tokens = new SubscriptionsSyncService(google, cipher, links, subs, owner);
        service = new VideoImportService(google, tokens, imports, owner);
    }

    private void seedLink(String domain, String subject) {
        links.insert(domain, subject, cipher.encrypt("refresh-token-xyz"), "v1",
                "https://www.googleapis.com/auth/youtube.readonly").block();
    }

    private static GoogleApiClient.Video video(String id) {
        return new GoogleApiClient.Video(id, "Title " + id, "UCother", "Other", "https://i/" + id + ".jpg");
    }

    private static GoogleApiClient.VideosPage page(String next, String... ids) {
        return new GoogleApiClient.VideosPage(List.of(ids).stream().map(VideoImportServiceTest::video).toList(), next);
    }

    private List<String> ids(String domain, String subject, String source) {
        return imports.listForOwner(domain, subject)
                .filter(v -> v.source().equals(source))
                .map(TubeImportedVideo::videoId)
                .collectList().block();
    }

    @Nested
    class Import {

        @Test
        void importsLikedAndUploads_acrossPages_inYoutubesOrder() {
            String u = user("both");
            seedLink("brandx", u);
            google.likedPages.put(null, page("L2", "like-1", "like-2"));
            google.likedPages.put("L2", page(null, "like-3"));
            google.uploadsPlaylist = "UUme";
            google.uploadPages.put(null, page(null, "mine-1", "mine-2"));

            VideoImportService.Result r = service.resync(principal(ISS_X, u)).block();

            assertThat(r).isEqualTo(new VideoImportService.Result(3, 2));
            assertThat(ids("brandx", u, "liked")).containsExactly("like-1", "like-2", "like-3");
            assertThat(ids("brandx", u, "upload")).containsExactly("mine-1", "mine-2");
            TubeImportedVideo first = imports.listForOwner("brandx", u).blockFirst();
            assertThat(first.title()).isEqualTo("Title like-1");
            assertThat(first.thumbnailUrl()).isEqualTo("https://i/like-1.jpg");
        }

        @Test
        void resync_dropsWhatIsGone_andRefreshesWhatStays_withoutDoubling() {
            String u = user("resync");
            seedLink("brandx", u);
            google.likedPages.put(null, page(null, "a", "b", "c"));
            google.uploadsPlaylist = "UUme";
            google.uploadPages.put(null, page(null, "up-1", "up-2"));
            service.resync(principal(ISS_X, u)).block();

            // On YouTube since then: "a" un-liked, "d" liked, "up-2" deleted.
            google.likedPages.put(null, page(null, "d", "c", "b"));
            google.uploadPages.put(null, page(null, "up-1"));
            VideoImportService.Result r = service.resync(principal(ISS_X, u)).block();

            assertThat(r).isEqualTo(new VideoImportService.Result(3, 1));
            assertThat(ids("brandx", u, "liked")).containsExactly("d", "c", "b");
            assertThat(ids("brandx", u, "upload")).containsExactly("up-1");
            assertThat(imports.listForOwner("brandx", u).count().block()).isEqualTo(4L);
        }

        @Test
        void anAccountWithNoChannel_hasNoUploads_andOldOnesLeave() {
            String u = user("nochan");
            seedLink("brandx", u);
            google.uploadsPlaylist = "UUme";
            google.uploadPages.put(null, page(null, "up-1"));
            service.resync(principal(ISS_X, u)).block();

            google.uploadsPlaylist = null;   // the channel is gone
            VideoImportService.Result r = service.resync(principal(ISS_X, u)).block();

            assertThat(r.uploads()).isZero();
            assertThat(ids("brandx", u, "upload")).isEmpty();
        }

        @Test
        void aWalkThatFailsPartWay_sweepsNothingOfThatSource() {
            String u = user("partway");
            seedLink("brandx", u);
            google.likedPages.put(null, page(null, "a"));
            google.uploadsPlaylist = "UUme";
            google.uploadPages.put(null, page(null, "up-1"));
            service.resync(principal(ISS_X, u)).block();

            google.failUploads = true;
            assertThatThrownBy(() -> service.resync(principal(ISS_X, u)).block())
                    .hasMessageContaining("quotaExceeded");

            assertThat(ids("brandx", u, "upload")).containsExactly("up-1");
            assertThat(ids("brandx", u, "liked")).containsExactly("a");
        }

        @Test
        void eachSourceIsBoundedToMaxPages() {
            String u = user("bounded");
            seedLink("brandx", u);
            for (int i = 0; i < VideoImportService.MAX_PAGES + 5; i++) {
                google.likedPages.put(i == 0 ? null : "p" + i, page("p" + (i + 1), "v" + i));
            }

            VideoImportService.Result r = service.resync(principal(ISS_X, u)).block();

            assertThat(r.liked()).isEqualTo(VideoImportService.MAX_PAGES);
            assertThat(google.likedCalls.get()).isEqualTo(VideoImportService.MAX_PAGES);
        }
    }

    @Nested
    class Deny {

        @Test
        void noLiveLink_is409() {
            assertThatThrownBy(() -> service.resync(principal(ISS_X, user("nolink"))).block())
                    .isInstanceOf(ApiException.class)
                    .satisfies(e -> assertThat(((ApiException) e).status().value()).isEqualTo(409));
        }

        @Test
        void aDeadToken_is403_marksReauth_andStoresNothing() {
            String u = user("dead");
            seedLink("brandx", u);
            google.failRefresh = true;
            google.likedPages.put(null, page(null, "a"));

            assertThatThrownBy(() -> service.resync(principal(ISS_X, u)).block())
                    .isInstanceOf(ApiException.class)
                    .satisfies(e -> assertThat(((ApiException) e).status().value()).isEqualTo(403));
            assertThat(links.findLive("brandx", u).block().reauthRequired()).isTrue();
            assertThat(imports.listForOwner("brandx", u).collectList().block()).isEmpty();
            assertThat(google.likedCalls.get()).isZero();
        }
    }

    @Nested
    class UnlinkAndScope {

        @Test
        void removeAll_removesOnlyTheMembersOwnRows() {
            String u = user("unlink");
            String other = user("other");
            seedLink("brandx", u);
            seedLink("brandx", other);
            seedLink("brandy", u);
            google.likedPages.put(null, page(null, "a", "b"));
            service.resync(principal(ISS_X, u)).block();
            service.resync(principal(ISS_X, other)).block();
            service.resync(principal(ISS_Y, u)).block();

            Long removed = service.removeAll(principal(ISS_X, u)).block();

            assertThat(removed).isEqualTo(2L);
            assertThat(service.list(principal(ISS_X, u)).collectList().block()).isEmpty();
            assertThat(ids("brandx", other, "liked")).containsExactly("a", "b");
            assertThat(ids("brandy", u, "liked")).containsExactly("a", "b");
        }

        @Test
        void list_isOwnerAndBrandScoped() {
            String u = user("scope");
            seedLink("brandx", u);
            google.likedPages.put(null, page(null, "a"));
            service.resync(principal(ISS_X, u)).block();

            assertThat(service.list(principal(ISS_X, u)).map(TubeImportedVideo::videoId).collectList().block())
                    .containsExactly("a");
            assertThat(service.list(principal(ISS_Y, u)).collectList().block()).isEmpty();
        }
    }

    // ── helpers ────────────────────────────────────────────────────────────
    private static Authentication principal(String issuer, String subject) {
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "none")
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(3600))
                .subject(subject).claim("iss", issuer).issuer(issuer)
                .claim("roles", List.of("tube")).build();
        return new UsernamePasswordAuthenticationToken(jwt, "n/a", List.of(
                new SimpleGrantedAuthority("ROLE_USER"), new SimpleGrantedAuthority("ROLE_TUBE")));
    }

    private static TubeGoogleProperties props() {
        TubeGoogleProperties p = new TubeGoogleProperties();
        p.setDek(b64(seq(0, 32)));
        p.setStateHmacKey(b64(seq(64, 24)));
        return p;
    }

    private static byte[] seq(int start, int len) {
        byte[] b = new byte[len];
        for (int i = 0; i < len; i++) b[i] = (byte) (start + i);
        return b;
    }

    private static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }
}
