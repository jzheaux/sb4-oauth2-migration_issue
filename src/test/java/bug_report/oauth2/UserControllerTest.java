package bug_report.oauth2;

import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockAuthentication;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.config.EnableWebFlux;

import reactor.core.publisher.Mono;

class UserControllerTest {

    private WebTestClient webTestClient;

    @EnableWebFlux
    @EnableWebFluxSecurity
    @Configuration
    static class TestConfig {

        @Bean
        public SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http) {
            return http
                .authorizeExchange(ex -> ex
                    .pathMatchers("/public/**").permitAll()
                    .anyExchange().authenticated())
                .exceptionHandling(ex -> ex
                    .authenticationEntryPoint((exchange, denied) -> {
                        exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                        return exchange.getResponse().setComplete();
                    }))
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .build();
        }

        @Bean
        public UserController userController() {
            return new UserController();
        }
    }

    @RestController
    static class UserController {

        @GetMapping("/me")
        public Mono<Map<String, Object>> me(@AuthenticationPrincipal OAuth2User user) {
            return Mono.just(Map.of(
                "name", user.getAttribute("name"),
                "email", user.getAttribute("email")
            ));
        }

        @GetMapping("/public/health")
        public Mono<Map<String, String>> health() {
            return Mono.just(Map.of("status", "UP"));
        }
    }

    @BeforeEach
    void setUp() {
        ApplicationContext context =
            new AnnotationConfigApplicationContext(TestConfig.class);

        webTestClient = WebTestClient
            .bindToApplicationContext(context)
            .apply(springSecurity())
            .configureClient()
            .build();
    }

    // Helper: build an OAuth2AuthenticationToken manually
    private static OAuth2AuthenticationToken oauth2Auth(OAuth2User user) {
        return new OAuth2AuthenticationToken(
            user,
            user.getAuthorities(),
            "test-registration-id"  // clientRegistrationId
        );
    }

    @Test
    void getMe_withCustomOAuth2User_returns200() {
        OAuth2User customUser = new DefaultOAuth2User(
            List.of(new SimpleGrantedAuthority("ROLE_USER")),
            Map.of("sub", "12345", "name", "Bob", "email", "bob@test.com"),
            "name");

        webTestClient
            .mutateWith(mockAuthentication(oauth2Auth(customUser)))
            .get().uri("/me")
            .exchange()
            .expectStatus().isOk()
            .expectBody()
            .jsonPath("$.name").isEqualTo("Bob")
            .jsonPath("$.email").isEqualTo("bob@test.com");
    }

    @Test
    void getMe_withAdmin_returns200() {
        OAuth2User admin = new DefaultOAuth2User(
            List.of(new SimpleGrantedAuthority("ROLE_ADMIN")),
            Map.of("sub", "99", "name", "Admin", "email", "admin@test.com"),
            "name");

        webTestClient
            .mutateWith(mockAuthentication(oauth2Auth(admin)))
            .get().uri("/me")
            .exchange()
            .expectStatus().isOk()
            .expectBody()
            .jsonPath("$.name").isEqualTo("Admin");
    }

    @Test
    void getMe_unauthenticated_returns401() {
        webTestClient
            .get().uri("/me")
            .exchange()
            .expectStatus().isUnauthorized();
    }

    @Test
    void publicEndpoint_noAuth_returns200() {
        webTestClient
            .get().uri("/public/health")
            .exchange()
            .expectStatus().isOk()
            .expectBody()
            .jsonPath("$.status").isEqualTo("UP");
    }
}