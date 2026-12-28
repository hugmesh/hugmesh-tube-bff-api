package net.hugmesh.tubebff.google;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** What {@link DefaultGoogleApiClient} asks YouTube for, and how it reads the answers. */
class DefaultGoogleApiClientTest {

    private final AtomicReference<ClientRequest> asked = new AtomicReference<>();

    private DefaultGoogleApiClient answering(HttpStatus status, String json) {
        return new DefaultGoogleApiClient(WebClient.builder().exchangeFunction(request -> {
            asked.set(request);
            return Mono.just(ClientResponse.create(status)
                    .header("Content-Type", MediaType.APPLICATION_JSON_VALUE).body(json).build());
        }).build(), new TubeGoogleProperties());
    }

    @Test
    void latestUpload_readsTheFirstEntryOfTheUploadsPlaylist() {
        GoogleApiClient.Video video = answering(HttpStatus.OK, """
                {"items":[{"snippet":{"title":"Soup","channelId":"UCabc","channelTitle":"Cooking",
                 "resourceId":{"videoId":"aaaaaaaaaaa"},"thumbnails":{"default":{"url":"https://i/d.jpg"}}}}]}""")
                .latestUpload("token", "UCabc").block();
        assertThat(asked.get().url().getQuery()).contains("playlistId=UUabc").contains("maxResults=1");
        assertThat(video).isEqualTo(new GoogleApiClient.Video(
                "aaaaaaaaaaa", "Soup", "UCabc", "Cooking", "https://i/d.jpg"));
    }

    @Test
    void latestUpload_noneForAnEmptyOrOddChannel() {
        assertThat(answering(HttpStatus.OK, "{\"items\":[]}").latestUpload("t", "UCabc").blockOptional()).isEmpty();
        assertThat(answering(HttpStatus.OK, "{}").latestUpload("t", "odd").blockOptional()).isEmpty();
    }

    @Test
    void liked_readsAPage_andAsksForTheNextOneByItsToken() {
        GoogleApiClient.VideosPage page = answering(HttpStatus.OK, """
                {"nextPageToken":"N","items":[{"id":"aaaaaaaaaaa","snippet":{"title":"Soup","channelId":"UCabc",
                 "channelTitle":"Cooking","thumbnails":{"medium":{"url":"https://i/m.jpg"}}}},{"snippet":{}}]}""")
                .listLiked("token", "a&b=c").block();
        assertThat(asked.get().url().getRawQuery()).contains("myRating=like").contains("pageToken=a%26b%3Dc");
        assertThat(asked.get().headers().getFirst("Authorization")).isEqualTo("Bearer token");
        assertThat(page.nextPageToken()).isEqualTo("N");
        assertThat(page.items()).containsExactly(new GoogleApiClient.Video(
                "aaaaaaaaaaa", "Soup", "UCabc", "Cooking", "https://i/m.jpg"));
    }

    @Test
    void myUploadsPlaylist_readsTheChannelsUploadsList() {
        String id = answering(HttpStatus.OK, """
                {"items":[{"contentDetails":{"relatedPlaylists":{"likes":"LL","uploads":"UUabc"}}}]}""")
                .myUploadsPlaylist("token").block();
        assertThat(asked.get().url().getPath()).endsWith("/channels");
        assertThat(asked.get().url().getQuery()).contains("mine=true").contains("part=contentDetails");
        assertThat(id).isEqualTo("UUabc");
    }

    @Test
    void myUploadsPlaylist_noneWithoutAChannel() {
        assertThat(answering(HttpStatus.OK, "{}").myUploadsPlaylist("t").blockOptional()).isEmpty();
        assertThat(answering(HttpStatus.OK, "{\"items\":[{\"contentDetails\":{}}]}")
                .myUploadsPlaylist("t").blockOptional()).isEmpty();
    }

    @Test
    void listPlaylist_readsAPage_skipsGoneVideos_andPassesTheTokens() {
        GoogleApiClient.VideosPage page = answering(HttpStatus.OK, """
                {"nextPageToken":"N","items":[{"snippet":{"title":"Mine","channelId":"UCabc",
                 "channelTitle":"Me","resourceId":{"videoId":"bbbbbbbbbbb"},
                 "thumbnails":{"medium":{"url":"https://i/m.jpg"}}}},{"snippet":{"title":"Deleted video"}}]}""")
                .listPlaylist("token", "UUabc", "a&b").block();
        assertThat(asked.get().url().getRawQuery()).contains("playlistId=UUabc").contains("maxResults=50")
                .contains("pageToken=a%26b");
        assertThat(page.nextPageToken()).isEqualTo("N");
        assertThat(page.items()).containsExactly(new GoogleApiClient.Video(
                "bbbbbbbbbbb", "Mine", "UCabc", "Me", "https://i/m.jpg"));
    }

    @Test
    void refusals_sayWhatToDo() {
        assertThatThrownBy(() -> answering(HttpStatus.FORBIDDEN,
                "{\"error\":{\"errors\":[{\"reason\":\"accessNotConfigured\"}]}}").listLiked("t", null).block())
                .hasMessageContaining("switched off");
        assertThatThrownBy(() -> answering(HttpStatus.FORBIDDEN,
                "{\"error\":{\"errors\":[{\"reason\":\"quotaExceeded\"}]}}").listSubscriptions("t", null).block())
                .hasMessageContaining("tomorrow");
        assertThatThrownBy(() -> answering(HttpStatus.INTERNAL_SERVER_ERROR, "").listLiked("t", null).block())
                .hasMessageContaining("did not answer");
    }
}
