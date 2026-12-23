package net.hugmesh.tubebff.media;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * The moderator hold surface (hugmesh-tube-bff-api#9), the effector mod-bff's
 * {@code tube.hide} action calls with the moderator's own forwarded bearer. A hold stops
 * one video playing for everyone, its owner included, until a moderator lifts it.
 *
 * <p>Gated to a tube moderator ({@code ROLE_MOD} and {@code ROLE_TUBE}) or SUPERADMIN, at
 * the path ({@code /bff/tube/mod/**} admits MOD | SUPERADMIN in
 * {@link net.hugmesh.tubebff.config.SecurityConfig}) and here. A moderator acts only on
 * their own brand's videos (see {@link TubeMediaHoldService}).
 */
@Tag(name = "Tube Media Hold (moderator)", description = "A tube moderator (MOD and TUBE) "
        + "or SUPERADMIN holds or lifts one video; a held video is signed and served for "
        + "no one, its owner included. Own brand only, SUPERADMIN any brand.")
@RestController
@RequestMapping("/bff/tube/mod/media")
@Validated
public class TubeMediaModController {

    /** TUBE_MOD: a tube moderator (MOD and TUBE), or SUPERADMIN. */
    public static final String TUBE_MOD = "(hasRole('MOD') and hasRole('TUBE')) or hasRole('SUPERADMIN')";

    private final TubeMediaHoldService holds;

    public TubeMediaModController(TubeMediaHoldService holds) {
        this.holds = holds;
    }

    /**
     * Hold one video. {@code 201} when this call placed the hold, {@code 200} when a hold was
     * already in force (idempotent).
     */
    @Operation(operationId = "holdMedia",
            summary = "Hold one video: it is signed and served for no one, the owner included, "
            + "until lifted. Tube moderator (MOD and TUBE) or SUPERADMIN; own brand only. "
            + "201 when placed, 200 when already held.")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "A hold was already in force"),
        @ApiResponse(responseCode = "201", description = "The hold was placed"),
        @ApiResponse(responseCode = "400", description = "Path is not /<domain>/<owner>/..."),
        @ApiResponse(responseCode = "401", description = "Missing or invalid JWT"),
        @ApiResponse(responseCode = "403", description = "Not a tube moderator, another brand's video, or the moderator's own video"),
        @ApiResponse(responseCode = "500", description = "Unexpected server error")
    })
    @PreAuthorize(TUBE_MOD)
    @PostMapping("/hold")
    public Mono<ResponseEntity<TubeMediaHoldDto.Hold>> hold(
            @Valid @RequestBody TubeMediaHoldDto.HoldRequest body, Authentication auth) {
        return holds.hold(body.path(), body.reason(), auth)
                .map(r -> ResponseEntity.status(r.created() ? HttpStatus.CREATED : HttpStatus.OK)
                        .body(TubeMediaHoldDto.Hold.of(r.hold())));
    }

    /** Lift the hold on one video. {@code 404} when none is in force. */
    @Operation(operationId = "liftMediaHold",
            summary = "Lift the hold on one video. Tube moderator (MOD and TUBE) or SUPERADMIN; "
            + "own brand only. 404 when no hold is in force.")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "The lifted hold"),
        @ApiResponse(responseCode = "400", description = "Path is not /<domain>/<owner>/..."),
        @ApiResponse(responseCode = "401", description = "Missing or invalid JWT"),
        @ApiResponse(responseCode = "403", description = "Not a tube moderator, or another brand's video"),
        @ApiResponse(responseCode = "404", description = "No hold is in force on that video"),
        @ApiResponse(responseCode = "500", description = "Unexpected server error")
    })
    @PreAuthorize(TUBE_MOD)
    @PostMapping("/lift")
    public Mono<TubeMediaHoldDto.Hold> lift(
            @Valid @RequestBody TubeMediaHoldDto.HoldRequest body, Authentication auth) {
        return holds.lift(body.path(), body.reason(), auth).map(TubeMediaHoldDto.Hold::of);
    }
}
