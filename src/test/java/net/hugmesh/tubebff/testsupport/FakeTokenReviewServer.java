package net.hugmesh.tubebff.testsupport;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import reactor.core.publisher.Mono;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;

/**
 * A stand-in for the Kubernetes API server's TokenReview endpoint, on a random local port
 * (plain http). Each known token maps to a service-account user name; any other token is
 * answered {@code authenticated: false}, as the real API server answers a token it did not
 * issue (a Casdoor JWT, a forged string). The audiences in the answer are the requested ones
 * unless {@link #audiencesOverride} is set, so a test can simulate a token minted for
 * another audience.
 */
public final class FakeTokenReviewServer implements AutoCloseable {

    /** One request the server saw: its Authorization header and its raw JSON body. */
    public record Seen(String path, String authorization, String body) { }

    private static final Pattern TOKEN = Pattern.compile("\"token\"\\s*:\\s*\"([^\"]*)\"");
    private static final Pattern AUDIENCES = Pattern.compile("\"audiences\"\\s*:\\s*\\[([^\\]]*)\\]");

    private final Map<String, String> users = new ConcurrentHashMap<>();
    private final List<Seen> seen = new CopyOnWriteArrayList<>();
    private volatile String audiencesOverride;
    private volatile int status = 200;
    private volatile boolean authenticatedFlag = true;
    private final DisposableServer server;

    public FakeTokenReviewServer() {
        server = HttpServer.create()
                .host("127.0.0.1")
                .port(0)
                .route(r -> r.post("/apis/authentication.k8s.io/v1/tokenreviews", (req, res) ->
                        req.receive().aggregate().asString(StandardCharsets.UTF_8)
                                .defaultIfEmpty("")
                                .flatMap(body -> {
                                    seen.add(new Seen(req.uri(),
                                            req.requestHeaders().get("Authorization"), body));
                                    return Mono.just(answer(body));
                                })
                                .flatMap(json -> res.status(status)
                                        .header("Content-Type", "application/json")
                                        .sendString(Mono.just(json)).then())))
                .bindNow();
    }

    private String answer(String body) {
        Matcher t = TOKEN.matcher(body);
        String token = t.find() ? t.group(1) : "";
        Matcher a = AUDIENCES.matcher(body);
        String audiences = audiencesOverride != null ? audiencesOverride : (a.find() ? a.group(1) : "");
        String user = users.get(token);
        if (user == null) {
            return "{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"TokenReview\","
                    + "\"status\":{\"authenticated\":false,\"error\":\"invalid bearer token\"}}";
        }
        return "{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"TokenReview\","
                + "\"status\":{\"authenticated\":" + authenticatedFlag + ",\"user\":{\"username\":\"" + user + "\","
                + "\"groups\":[\"system:serviceaccounts\"]},\"audiences\":[" + audiences + "]}}";
    }

    /** Make {@code token} a valid token of service-account user {@code username}. */
    public FakeTokenReviewServer issue(String token, String username) {
        users.put(token, username);
        return this;
    }

    /** Answer every authenticated review with these audiences (a JSON list body, e.g.
     *  {@code "\"https://kubernetes.default.svc\""}) instead of the requested ones. */
    public void audiencesOverride(String jsonListBody) {
        this.audiencesOverride = jsonListBody;
    }

    /** Answer a known token with {@code authenticated} set to this, keeping its user and
     *  audiences, so a test can prove the flag itself is checked. */
    public void authenticatedFlag(boolean value) {
        this.authenticatedFlag = value;
    }

    /** Answer with this HTTP status (e.g. 403 when the BFF lacks RBAC). */
    public void status(int status) {
        this.status = status;
    }

    public String baseUrl() {
        return "http://127.0.0.1:" + server.port();
    }

    public List<Seen> seen() {
        return seen;
    }

    @Override
    public void close() {
        server.disposeNow();
    }
}
