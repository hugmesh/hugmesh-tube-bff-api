package net.hugmesh.tubebff.google;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import net.hugmesh.tubebff.access.TubeAccessGuard;

/**
 * The imported-videos surface, {@code /bff/tube/imports/**} (hugmesh-generator#1669 item
 * 2): the member's liked videos and own uploads brought in from their connected YouTube,
 * and the Re-sync that refreshes them.
 *
 * <p>Same two gates as {@link TubeSubscriptionsController}: {@link
 * TubeAccessGuard#assertCanUse} first, then owner-scope through {@link PersonalOwner}
 * inside {@link VideoImportService}. A member only ever sees or refreshes their own.
 */
@Tag(name = "Tube Imports", description = "The member's liked videos and own uploads imported "
        + "from their connected YouTube. Refreshed when Google is connected and on Re-sync; "
        + "removed when Google is disconnected. Use-gated + owner-scoped.")
@RestController
@RequestMapping("/bff/tube/imports")
public class TubeImportsController {

    private static final String AUTHENTICATED = "isAuthenticated()";

    private final TubeAccessGuard useGate;
    private final VideoImportService imports;

    public TubeImportsController(TubeAccessGuard useGate, VideoImportService imports) {
        this.useGate = useGate;
        this.imports = imports;
    }

    /**
     * The member's imported videos from the local store; no call to Google.
     *
     * @param auth the authenticated principal
     * @return liked videos and own uploads, each newest first
     */
    @Operation(operationId = "listImportedVideos",
            summary = "The current user's imported YouTube videos (liked and own uploads), from "
            + "the local store with no call to Google. Use-gated + owner-scoped.")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Liked videos and own uploads (empty before the first import)"),
        @ApiResponse(responseCode = "401", description = "Missing or invalid JWT"),
        @ApiResponse(responseCode = "403", description = "No active tube_access grant or brand unresolvable"),
        @ApiResponse(responseCode = "500", description = "Unexpected server error")
    })
    @PreAuthorize(AUTHENTICATED)
    @GetMapping
    public Mono<TubeGoogleDto.ImportedVideoList> list(Authentication auth) {
        return useGate.assertCanUse(auth)
                .thenMany(Flux.defer(() -> imports.list(auth)))   // gated
                .collectList()
                .map(TubeGoogleDto.ImportedVideoList::of);
    }

    /**
     * Re-sync: read the member's liked videos and own uploads from YouTube again, add the
     * new ones and drop the ones no longer there.
     *
     * @param auth the authenticated principal
     * @return the counts after the refresh
     */
    @Operation(operationId = "resyncImportedVideos",
            summary = "Re-sync the current user's liked videos and own uploads from YouTube: new ones "
            + "are added, ones no longer liked or uploaded are removed. A failed refresh marks "
            + "reauth_required and STOPS. Use-gated + owner-scoped.")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Re-sync done; returns how many of each there are now"),
        @ApiResponse(responseCode = "401", description = "Missing or invalid JWT"),
        @ApiResponse(responseCode = "403", description = "No tube_access grant, brand unresolvable, or reauth_required"),
        @ApiResponse(responseCode = "409", description = "No live Google connection (connect first)"),
        @ApiResponse(responseCode = "502", description = "Google API call failed"),
        @ApiResponse(responseCode = "500", description = "Unexpected server error")
    })
    @PreAuthorize(AUTHENTICATED)
    @PostMapping("/sync")
    public Mono<ResponseEntity<TubeGoogleDto.ImportResult>> resync(Authentication auth) {
        return useGate.assertCanUse(auth)
                .then(Mono.defer(() -> imports.resync(auth)))   // gated
                .map(r -> ResponseEntity.ok(new TubeGoogleDto.ImportResult(r.liked(), r.uploads())));
    }
}
