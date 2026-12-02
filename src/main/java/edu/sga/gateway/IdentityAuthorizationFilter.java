package edu.sga.gateway;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

@Component
public class IdentityAuthorizationFilter implements GlobalFilter, Ordered {
    private final WebClient webClient = WebClient.builder().build();
    private final String identityServiceUrl;
    private final String serviceToken;

    public IdentityAuthorizationFilter(
            @Value("${IDENTITY_SERVICE_URL:http://identity-service:3000}") String identityServiceUrl,
            @Value("${SERVICE_API_TOKEN:}") String serviceToken) {
        this.identityServiceUrl = identityServiceUrl;
        this.serviceToken = serviceToken;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String path = exchange.getRequest().getURI().getPath();
        boolean peopleRoute = "/v1/people".equals(path) || path.startsWith("/v1/people/");
        boolean academicRoute = "/v1/academic".equals(path) || path.startsWith("/v1/academic/");
        if (!peopleRoute && !academicRoute) return chain.filter(exchange);

        String cookie = exchange.getRequest().getHeaders().getFirst(HttpHeaders.COOKIE);
        if (cookie == null || cookie.isBlank() || serviceToken.length() < 32) return reject(exchange, HttpStatus.UNAUTHORIZED);

        WebClient.RequestHeadersSpec<?> authorization = webClient.get()
                .uri(identityServiceUrl + "/v1/identity/internal/session/role")
                .header(HttpHeaders.COOKIE, cookie).header("X-SGA-Service-Token", serviceToken);
        String method = exchange.getRequest().getMethod() == null ? "GET" : exchange.getRequest().getMethod().name();
        boolean write = !List.of("GET", "HEAD", "OPTIONS").contains(method);
        if (write) {
            HttpHeaders headers = exchange.getRequest().getHeaders();
            authorization = authorization.header("X-SGA-Write-Request", "true");
            String csrf = headers.getFirst("X-CSRF-Token");
            String origin = headers.getFirst(HttpHeaders.ORIGIN);
            String forwardedHost = headers.getFirst("X-Forwarded-Host");
            String forwardedProto = headers.getFirst("X-Forwarded-Proto");
            String nativeClient = headers.getFirst("X-SGA-Native-Client");
            if (csrf != null) authorization = authorization.header("X-CSRF-Token", csrf);
            if (origin != null) authorization = authorization.header(HttpHeaders.ORIGIN, origin);
            if (forwardedHost != null) authorization = authorization.header("X-Forwarded-Host", forwardedHost);
            if (forwardedProto != null) authorization = authorization.header("X-Forwarded-Proto", forwardedProto);
            if (nativeClient != null) authorization = authorization.header("X-SGA-Native-Client", nativeClient);
        }

        return authorization
                .exchangeToMono(response -> {
                    if (!response.statusCode().is2xxSuccessful()) return Mono.just(Map.of("_status", response.statusCode().value()));
                    return response.bodyToMono(Map.class).defaultIfEmpty(Map.of());
                })
                .timeout(Duration.ofSeconds(3))
                .flatMap(body -> {
                    if (body.containsKey("_status")) {
                        int statusCode = (Integer) body.get("_status");
                        if (statusCode == 401) return reject(exchange, HttpStatus.UNAUTHORIZED);
                        if (statusCode == 403) return reject(exchange, HttpStatus.FORBIDDEN);
                        return reject(exchange, HttpStatus.SERVICE_UNAVAILABLE);
                    }
                    String role = String.valueOf(body.get("role"));
                    String expectedRole = expectedRole(path);
                    if (!expectedRole.equals(role)) return reject(exchange, HttpStatus.FORBIDDEN);
                    String personId = String.valueOf(body.get("personId"));
                    ServerWebExchange authorized = exchange.mutate().request(request -> request.headers(headers -> {
                        headers.remove("X-SGA-Authorized-Role");
                        headers.remove("X-SGA-Authorized-Person");
                        headers.set("X-SGA-Authorized-Role", role);
                        headers.set("X-SGA-Authorized-Person", personId);
                    })).build();
                    return chain.filter(authorized);
                })
                .onErrorResume(exception -> reject(exchange, HttpStatus.SERVICE_UNAVAILABLE));
    }

    private Mono<Void> reject(ServerWebExchange exchange, HttpStatus status) {
        exchange.getResponse().setStatusCode(status);
        return exchange.getResponse().setComplete();
    }

    static String expectedRole(String path) {
        if (path.startsWith("/v1/academic/teacher/")) return "DOCENTE";
        if (path.startsWith("/v1/academic/student/")) return "ESTUDIANTE";
        return "ADMINISTRADOR";
    }

    @Override
    public int getOrder() { return Ordered.HIGHEST_PRECEDENCE; }
}
