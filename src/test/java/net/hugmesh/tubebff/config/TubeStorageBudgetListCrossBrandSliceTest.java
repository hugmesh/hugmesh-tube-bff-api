package net.hugmesh.tubebff.config;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Flux;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.tubebff.download.StorageUsage;
import net.hugmesh.tubebff.download.StorageUsageService;
import net.hugmesh.tubebff.download.TubeStorageBudgetController;
import net.hugmesh.tubebff.security.PrincipalDomain;
import net.hugmesh.tubebff.testsupport.TestIssuer;
import net.hugmesh.tubebff.web.ApiExceptionHandler;

import java.time.Instant;
import java.util.List;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The admin read surface for storage budgets (hugmesh-tube-bff-api#10):
 * {@code GET /bff/tube/admin/storage-budget}, driven by real per-brand JWTs through the
 * production filter chain and the per-brand resolver.
 *
 * <ul>
 *   <li><b>Role gate:</b> a brand ADMIN and a SUPERADMIN read; a plain user and a tube
 *       moderator get 403; no token and a token from an unknown issuer get 401.</li>
 *   <li><b>Tenancy:</b> the brand listed is the issuer-derived one. A brand-X admin's call
 *       reads brand X only, a brand-Y admin's reads brand Y only, and a SUPERADMIN is pinned
 *       to the platform default domain (this plane is per-brand, as for the budget write).
 *       Nothing in the request can choose the brand.</li>
 * </ul>
 */
class TubeStorageBudgetListCrossBrandSliceTest extends MultiIssuerControllerSliceSupport {

    private static final String PATH = "/bff/tube/admin/storage-budget";

    private TestIssuer brandX;
    private TestIssuer brandY;
    private TestIssuer rogue;
    private StorageUsageService usage;
    private WebTestClient client;

    @BeforeEach
    void setUp() {
        brandX = new TestIssuer();
        brandY = new TestIssuer();
        rogue = new TestIssuer();
        DomainRegistry registry = new DomainRegistry(
                brandX.issuerUri(),
                brandX.issuerUri() + "=brandx," + brandY.issuerUri() + "=brandy");

        usage = mock(StorageUsageService.class);
        when(usage.defaultBudgetBytes()).thenReturn(1_000L);
        when(usage.listForDomain("brandx")).thenReturn(Flux.just(
                new StorageUsage("brandx", "alice", 10L, 1_000L, Instant.EPOCH),
                new StorageUsage("brandx", "bob", 2_000L, 1_500L, Instant.EPOCH)));
        when(usage.listForDomain("brandy")).thenReturn(Flux.just(
                new StorageUsage("brandy", "carol", 5L, 1_000L, Instant.EPOCH)));
        when(usage.listForDomain(DomainRegistry.DEFAULT_DOMAIN)).thenReturn(Flux.empty());

        TubeStorageBudgetController controller =
                new TubeStorageBudgetController(usage, new PrincipalDomain(registry));
        client = sliceClient(registry, new Object[]{new ApiExceptionHandler()}, controller);
    }

    @AfterEach
    void tearDown() {
        brandX.close();
        brandY.close();
        rogue.close();
    }

    private WebTestClient.ResponseSpec get(String token) {
        return client.get().uri(PATH).headers(h -> h.setBearerAuth(token)).exchange();
    }

    @Test
    void brandXAdmin_listsBrandXRowsOnly() {
        get(brandX.mint("admin-x", List.of("admin")))
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.domain").isEqualTo("brandx")
                .jsonPath("$.defaultBudgetBytes").isEqualTo(1_000)
                .jsonPath("$.usages.length()").isEqualTo(2)
                .jsonPath("$.usages[0].userSubject").isEqualTo("alice")
                .jsonPath("$.usages[1].userSubject").isEqualTo("bob")
                .jsonPath("$.usages[1].usedBytes").isEqualTo(2_000)
                .jsonPath("$.usages[1].budgetBytes").isEqualTo(1_500);
        verify(usage).listForDomain("brandx");
        verify(usage, never()).listForDomain("brandy");
        verify(usage, never()).listForDomain(DomainRegistry.DEFAULT_DOMAIN);
    }

    @Test
    void brandYAdmin_listsBrandYRowsOnly() {
        get(brandY.mint("admin-y", List.of("admin")))
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.domain").isEqualTo("brandy")
                .jsonPath("$.usages.length()").isEqualTo(1)
                .jsonPath("$.usages[0].userSubject").isEqualTo("carol");
        verify(usage).listForDomain("brandy");
        verify(usage, never()).listForDomain("brandx");
    }

    @Test
    void aQueryParameterCannotChooseTheBrand() {
        String token = brandX.mint("admin-x", List.of("admin"));
        client.get().uri(PATH + "?domain=brandy").headers(h -> h.setBearerAuth(token)).exchange()
                .expectStatus().isOk()
                .expectBody().jsonPath("$.domain").isEqualTo("brandx");
        verify(usage, never()).listForDomain("brandy");
    }

    @Test
    void superadmin_isPinnedToTheDefaultDomain() {
        get(brandX.mint("root", List.of("superadmin")))
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.domain").isEqualTo(DomainRegistry.DEFAULT_DOMAIN)
                .jsonPath("$.usages.length()").isEqualTo(0);
        verify(usage).listForDomain(DomainRegistry.DEFAULT_DOMAIN);
        verify(usage, never()).listForDomain("brandx");
    }

    @Test
    void plainUser_is403() {
        get(brandX.mint("alice", List.of())).expectStatus().isForbidden();
        verify(usage, never()).listForDomain(anyString());
    }

    @Test
    void tubeModerator_is403() {
        get(brandX.mint("mod-1", List.of("mod", "tube"))).expectStatus().isForbidden();
        verify(usage, never()).listForDomain(anyString());
    }

    @Test
    void noToken_is401() {
        client.get().uri(PATH).exchange().expectStatus().isUnauthorized();
        verify(usage, never()).listForDomain(anyString());
    }

    @Test
    void unknownIssuer_is401_evenWithAdminRoles() {
        get(rogue.mint("mallory", List.of("superadmin", "admin"))).expectStatus().isUnauthorized();
        verify(usage, never()).listForDomain(anyString());
    }
}
