package bug_report.oauth2;

import java.util.Map;

import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryReactiveClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.ReactiveClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers;
import org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.OAuth2LoginMutator;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.authentication.HttpStatusServerEntryPoint;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import reactor.core.publisher.Mono;

@ExtendWith(SpringExtension.class)
@SpringBootTest(
		classes = { TestSecurity_WithOAuth2_asOAuth2User.EmptySpringBootApplication.class,
				TestSecurity_WithOAuth2_asOAuth2User.PivotableSocialWebFluxSecurity.class,
				TestSecurity_WithOAuth2_asOAuth2User.PivotableLoginController.class },
		webEnvironment = SpringBootTest.WebEnvironment.MOCK,
		properties = { "logging.level.org.springframework.security=DEBUG" })
@AutoConfigureWebTestClient(timeout = "PT10M")
public class TestSecurity_WithOAuth2_asOAuth2User {

	@Autowired
	WebTestClient webTestClient;

	private OAuth2LoginMutator prepareLogin() {
		OAuth2LoginMutator oauth2Login;
		{
			oauth2Login = SecurityMockServerConfigurers.mockOAuth2Login();
		}
		return oauth2Login;
	}

	WebTestClient getWebTestClient() {
		return webTestClient.mutateWith(prepareLogin());
	}

	@SpringBootApplication(scanBasePackages = "none")
	public static class EmptySpringBootApplication {

		@Bean
		public ReactiveClientRegistrationRepository clientRegistrationRepository() {
			ClientRegistration registration = ClientRegistration.withRegistrationId("test")
					.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
					.clientId("test-client-id")
					.clientSecret("test-client-secret")
					.redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
					.authorizationUri("https://example.com/authorize")
					.tokenUri("https://example.com/token")
					.userInfoUri("https://example.com/userinfo")
					.userNameAttributeName("sub")
					.build();

			return new InMemoryReactiveClientRegistrationRepository(registration);
		}
	}

	@EnableWebFluxSecurity
	public static class PivotableSocialWebFluxSecurity {
		@Bean
		public SecurityWebFilterChain configureUi(ServerHttpSecurity http, Environment env) {
			return http.csrf(csrf -> csrf.disable())
					.authorizeExchange(
							auth -> auth.pathMatchers("/api/login/v1/**").authenticated().anyExchange().permitAll())
					.oauth2Login(oauth2 -> {
					})
					.exceptionHandling(e -> {
						e.authenticationEntryPoint(
								new HttpStatusServerEntryPoint(HttpStatus.PROXY_AUTHENTICATION_REQUIRED));
					})
					.build();
		}

	}

	@RestController
	@RequestMapping("/api/login/v1")
	public static class PivotableLoginController {

		public static final String P_OAUTH2 = "adhoc.pivotable.login.oauth2.enabled";

		@GetMapping("/json")
		public Mono<? extends Map<String, ?>> loginStatus(@AuthenticationPrincipal OAuth2User oauth2User) {
			return Mono.just(oauth2User.getAttributes());
		}

	}

	@Test
	public void testLoginJson() {
		getWebTestClient()

				.get()
				.uri("/api/login/v1/json")
				.accept(MediaType.APPLICATION_JSON)
				.exchange()

				.expectStatus()
				.isOk()

				.expectBody(Map.class)
				.value(body -> {
					Assertions.assertThat(body).containsEntry("sub", "user").hasSize(1);
				});
	}
}