package net.hugmesh.tubebff.config;

import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.ImportRuntimeHints;
import net.hugmesh.tubebff.access.TubeAccess;
import net.hugmesh.tubebff.access.TubeAccessDto;
import net.hugmesh.tubebff.download.DownloadJob;
import net.hugmesh.tubebff.download.StorageUsage;
import net.hugmesh.tubebff.download.TubeDownloadDto;
import net.hugmesh.tubebff.download.TubeSubscription;
import net.hugmesh.tubebff.media.TubeMediaHold;
import net.hugmesh.tubebff.media.TubeMediaHoldDto;
import net.hugmesh.tubebff.google.TubeGoogleDto;
import net.hugmesh.tubebff.google.TubeGoogleLink;
import net.hugmesh.tubebff.google.TubeImportedVideo;

/**
 * GraalVM native-image / AOT reachability hints for the bits the static analyzer
 * cannot see through on its own — mirrors hugmesh-owncast-bff-api / wiki-bff /
 * forum-bff / user-bff / federation-api {@code NativeHintsConfig}.
 *
 * <p>Spring Boot's own AOT processing covers the framework surface (the WebFlux
 * codecs, the reactive OAuth2 resource-server JWT pipeline, R2DBC, and the Jackson
 * auto-configuration). What it cannot always infer:
 *
 * <ul>
 *   <li><b>JSON-bound DTOs / entities</b> reached reflectively through Jackson — the
 *       records crossing the HTTP boundary ({@link TubeAccessDto} nested records) and
 *       the persistence entity ({@link TubeAccess}). They need explicit binding hints
 *       so their canonical constructors/accessors survive native image.</li>
 *   <li><b>The springdoc Swagger UI webjar resources</b> — native-image strips
 *       classpath resources by default; the bundled assets 404 without an explicit
 *       resource-include pattern. The raw {@code /v3/api-docs} JSON (what
 *       ng-openapi-gen + the docs pipeline consume) is bean-produced and unaffected.</li>
 * </ul>
 */
@Configuration(proxyBeanMethods = false)
@ImportRuntimeHints(NativeHintsConfig.Hints.class)
public class NativeHintsConfig {

    static class Hints implements RuntimeHintsRegistrar {
        @Override
        public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
            hints.reflection()
                    .registerType(TubeAccessDto.Access.class, dtoCategories())
                    .registerType(TubeAccessDto.AccessList.class, dtoCategories())
                    .registerType(TubeAccessDto.GrantOrBan.class, dtoCategories())
                    .registerType(TubeAccessDto.Timeout.class, dtoCategories())
                    .registerType(TubeAccess.class, dtoCategories())
                    // PR3 — the Google-connect / subscriptions JSON DTOs + link entity.
                    .registerType(TubeGoogleDto.AuthorizeUrl.class, dtoCategories())
                    .registerType(TubeGoogleDto.ConnectStatus.class, dtoCategories())
                    .registerType(TubeGoogleDto.Subscription.class, dtoCategories())
                    .registerType(TubeGoogleDto.SubscriptionList.class, dtoCategories())
                    .registerType(TubeGoogleDto.SyncResult.class, dtoCategories())
                    .registerType(TubeGoogleDto.LikedVideo.class, dtoCategories())
                    .registerType(TubeGoogleDto.LikedVideos.class, dtoCategories())
                    .registerType(TubeGoogleDto.ImportedVideo.class, dtoCategories())
                    .registerType(TubeGoogleDto.ImportedVideoList.class, dtoCategories())
                    .registerType(TubeGoogleDto.ImportResult.class, dtoCategories())
                    .registerType(TubeImportedVideo.class, dtoCategories())
                    .registerType(TubeGoogleLink.class, dtoCategories())
                    // PR4 — the download work-queue + content model JSON/entity records.
                    .registerType(TubeDownloadDto.Job.class, dtoCategories())
                    .registerType(TubeDownloadDto.JobList.class, dtoCategories())
                    .registerType(TubeDownloadDto.ClaimRequest.class, dtoCategories())
                    .registerType(TubeDownloadDto.ReportRequest.class, dtoCategories())
                    .registerType(TubeDownloadDto.BudgetRequest.class, dtoCategories())
                    .registerType(TubeDownloadDto.Usage.class, dtoCategories())
                    .registerType(TubeDownloadDto.UsageList.class, dtoCategories())
                    .registerType(DownloadJob.class, dtoCategories())
                    .registerType(StorageUsage.class, dtoCategories())
                    .registerType(TubeSubscription.class, dtoCategories())
                    // #9 — the moderator per-video hold.
                    .registerType(TubeMediaHoldDto.HoldRequest.class, dtoCategories())
                    .registerType(TubeMediaHoldDto.Hold.class, dtoCategories())
                    .registerType(TubeMediaHold.class, dtoCategories());

            hints.resources()
                    .registerPattern("META-INF/resources/webjars/swagger-ui/*")
                    .registerPattern("META-INF/resources/webjars/swagger-ui/**");
        }

        private static MemberCategory[] dtoCategories() {
            return new MemberCategory[] {
                    MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
                    MemberCategory.INVOKE_DECLARED_METHODS,
                    // DECLARED_FIELDS is deprecated for removal; ACCESS_DECLARED_FIELDS is its
                    // supported successor with the same declared-field reflective-access semantics.
                    MemberCategory.ACCESS_DECLARED_FIELDS,
            };
        }
    }
}
